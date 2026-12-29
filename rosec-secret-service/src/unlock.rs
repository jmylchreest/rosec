/// In-process credential collection and unlock logic.
///
/// Prompting happens inside the daemon — via the client's TTY fd or a
/// `rosec-prompt` dialog — so credentials never cross D-Bus.
use std::collections::HashMap;
use std::os::unix::io::RawFd;
use std::sync::{Arc, Mutex};

use anyhow::{Result, anyhow};
use futures_util::future::join_all;
use tracing::{debug, info};
use zeroize::Zeroizing;

use rosec_core::{Capability, LoginPasswordSlotAction, Provider, ProviderError};

use crate::state::{CallerInfo, ServiceState};
use crate::tty::{TtyField, collect_tty_on_fd, prompt_field_on_fd};

/// Result of a single provider unlock attempt inside [`unlock_all`].
#[derive(Debug)]
pub struct UnlockResult {
    pub provider_id: String,
    pub success: bool,
    /// Human-readable status message (e.g. "unlocked", "wrong password", etc.).
    pub message: String,
}

/// Where credential prompts are rendered.  The unlock walk is the same either
/// way — only the transport differs.
pub enum CredentialSink {
    Tty {
        fd: RawFd,
        /// Read end of a pipe; closing the write end aborts a blocking read.
        cancel_fd: Option<RawFd>,
    },
    Prompt {
        path: String,
        /// A dialog has nowhere to put running commentary, so progress lines
        /// accumulate here and ride along on the next prompt.
        pending: Mutex<String>,
        /// Anything on the session bus can ask for a dialog, so name who did.
        caller: Option<CallerInfo>,
    },
}

impl CredentialSink {
    pub fn tty(fd: RawFd, cancel_fd: Option<RawFd>) -> Self {
        Self::Tty { fd, cancel_fd }
    }

    pub fn prompt(path: String, caller: Option<CallerInfo>) -> Self {
        Self::Prompt {
            path,
            pending: Mutex::new(String::new()),
            caller,
        }
    }

    /// Supplementary detail: printed on a TTY, shown in the dialog body.
    fn notice(&self, s: &str) {
        match self {
            Self::Tty { fd, .. } => print_on_fd(*fd, s),
            Self::Prompt { pending, .. } => {
                if let Ok(mut buf) = pending.lock() {
                    buf.push_str(s);
                }
            }
        }
    }

    /// Text that is also passed to [`collect`](Self::collect) as its title.
    /// Dropped on the dialog path, which would otherwise render it twice.
    fn header(&self, s: &str) {
        if let Self::Tty { fd, .. } = self {
            print_on_fd(*fd, s);
        }
    }

    /// Column-aligned on a TTY; a dialog is proportional, so padding there
    /// only produces ragged lines.
    fn list_item(&self, id: &str, name: &str) {
        let unnamed = name.is_empty() || name == id;
        match self {
            Self::Tty { .. } if unnamed => self.notice(&format!("  {id}\n")),
            Self::Tty { .. } => self.notice(&format!("  {id:<30}  ({name})\n")),
            Self::Prompt { .. } if unnamed => self.notice(&format!("  {id}\n")),
            Self::Prompt { .. } => self.notice(&format!("  {id} ({name})\n")),
        }
    }

    /// Drops blank lines at either end, but never touches a line's indent — a
    /// blanket `trim` eats it off the first line only, leaving a list with its
    /// first entry hanging out to the left.
    fn take_pending(&self) -> String {
        let Self::Prompt { pending, .. } = self else {
            return String::new();
        };
        let raw = pending
            .lock()
            .map(|mut b| std::mem::take(&mut *b))
            .unwrap_or_default();
        let lines: Vec<&str> = raw.lines().collect();
        let first = lines.iter().position(|l| !l.trim().is_empty());
        let last = lines.iter().rposition(|l| !l.trim().is_empty());
        match (first, last) {
            (Some(a), Some(b)) => lines[a..=b].join("\n"),
            _ => String::new(),
        }
    }

    /// `title` is the dialog heading and is ignored on a TTY, where
    /// [`header`](Self::header) has already written it.  Pass `""` when the
    /// field labels alone are clear enough.
    async fn collect(
        &self,
        state: &Arc<ServiceState>,
        title: &str,
        fields: &[TtyField],
    ) -> Result<HashMap<String, Zeroizing<String>>> {
        match self {
            Self::Tty { fd, cancel_fd } => collect_tty_on_fd(*fd, fields, *cancel_fd).await,
            Self::Prompt { path, caller, .. } => {
                let fields_json: Vec<serde_json::Value> =
                    fields.iter().map(field_to_json).collect();
                let message = self.take_pending();
                let title = title.trim().to_string();
                let state = Arc::clone(state);
                let path = path.clone();
                let caller = caller.clone();
                tokio::task::spawn_blocking(move || {
                    state.spawn_prompt_fields(&path, &title, &message, &fields_json, caller)
                })
                .await
                .map_err(|e| anyhow!("prompt task panicked: {e}"))?
                .map_err(|e| anyhow!("{e}"))
            }
        }
    }

    /// For guided forms, dismissing one provider leaves the others available.
    /// On the terminal an empty first field selects the secondary action.
    async fn guided(
        &self,
        state: &Arc<ServiceState>,
        title: &str,
        message: &str,
        fields: &[TtyField],
        buttons: Option<(&str, &str)>,
    ) -> Result<Option<HashMap<String, Zeroizing<String>>>> {
        use crate::state::PromptActions;
        match self {
            Self::Tty { fd, cancel_fd } => {
                if !title.is_empty() {
                    self.header(&format!("\n{title}\n"));
                }
                if !message.is_empty() {
                    self.notice(&format!("{message}\n"));
                }
                let Some((first, rest)) = fields.split_first() else {
                    return Ok(Some(HashMap::new()));
                };
                let hint = if first
                    .placeholder
                    .eq_ignore_ascii_case(&format!("Enter your {}", first.label))
                {
                    ""
                } else {
                    &first.placeholder
                };
                let value =
                    prompt_field_on_fd(*fd, &first.label, hint, &first.kind, *cancel_fd).await?;
                if value.is_empty() {
                    return Ok(None);
                }
                let mut values = HashMap::from([(first.id.clone(), value)]);
                if !rest.is_empty() {
                    values.extend(collect_tty_on_fd(*fd, rest, *cancel_fd).await?);
                }
                Ok(Some(values))
            }
            Self::Prompt { path, caller, .. } => {
                let path = path.clone();
                let caller = caller.clone();
                let title = title.to_owned();
                let message = [self.take_pending(), message.to_owned()]
                    .into_iter()
                    .filter(|line| !line.is_empty())
                    .collect::<Vec<_>>()
                    .join("\n");
                let fields: Vec<_> = fields.iter().map(field_to_json).collect();
                let buttons =
                    buttons.map(|(confirm, cancel)| (confirm.to_owned(), cancel.to_owned()));
                let state = Arc::clone(state);
                tokio::task::spawn_blocking(move || {
                    let actions = match &buttons {
                        Some((confirm, cancel)) => PromptActions::fields(confirm, cancel),
                        None => PromptActions::notice(),
                    };
                    state.spawn_guided_prompt(&path, &title, &message, &fields, caller, actions)
                })
                .await?
                .map_err(Into::into)
            }
        }
    }

    async fn prompt_field(
        &self,
        state: &Arc<ServiceState>,
        label: &str,
        placeholder: &str,
        kind: &str,
    ) -> Result<Zeroizing<String>> {
        match self {
            Self::Tty { fd, cancel_fd } => {
                prompt_field_on_fd(*fd, label, placeholder, kind, *cancel_fd).await
            }
            Self::Prompt { .. } => {
                let field = TtyField {
                    id: "__confirm".to_string(),
                    label: label.to_string(),
                    kind: kind.to_string(),
                    placeholder: placeholder.to_string(),
                };
                // `label` is the field's own label; the notices explain why.
                let map = self
                    .collect(state, "", std::slice::from_ref(&field))
                    .await?;
                Ok(map
                    .get("__confirm")
                    .cloned()
                    .unwrap_or_else(|| Zeroizing::new(String::new())))
            }
        }
    }
}

fn field_to_json(f: &TtyField) -> serde_json::Value {
    serde_json::json!({
        "id": f.id,
        "label": f.label,
        "kind": f.kind,
        "placeholder": f.placeholder,
    })
}

/// Sync the authenticated instance and check that it is still accessible before
/// announcing success. Only the provider-scoped public diagnostic is printable.
async fn finish_primary_unlock(
    state: &Arc<ServiceState>,
    provider: &Arc<dyn Provider>,
) -> Result<Option<String>> {
    let id = provider.id();
    anyhow::ensure!(
        state.provider_is_current(id, provider),
        "Provider was replaced during unlock"
    );
    let sync_failed = provider.capabilities().contains(&Capability::Sync)
        && state
            .try_sync_provider_instance(Arc::clone(provider), false)
            .await
            .is_err();
    let status = state.current_unlock_status(provider).await?;
    let warning = state
        .registry
        .sync_diagnostic(provider)
        .or_else(|| sync_failed.then(|| "sync failed".to_owned()));
    if status.locked {
        return Err(match warning {
            Some(reason) => anyhow!("Provider '{id}' is locked after sync: {reason}"),
            None => anyhow!("Provider '{id}' is locked after authentication"),
        });
    }
    Ok(match (status.cached, warning) {
        (true, Some(reason)) => Some(format!("using cached data; sync warning: {reason}")),
        (false, Some(reason)) => Some(format!("sync warning: {reason}")),
        (true, None) => Some("using cached data".into()),
        (false, None) => None,
    })
}

/// Unlock all locked providers, prompting on `tty_fd`.
///
/// Thin wrapper over [`unlock_all`]; see it for the walk itself.
///
/// `cancel_fd` is the read end of a pipe; closing the write end from outside
/// this function will abort any in-progress blocking TTY read.  Pass `None`
/// if cancellation is not needed.
pub async fn unlock_with_tty(
    state: Arc<ServiceState>,
    tty_fd: RawFd,
    cancel_fd: Option<RawFd>,
) -> Result<Vec<UnlockResult>> {
    unlock_all(state, &CredentialSink::tty(tty_fd, cancel_fd)).await
}

/// Unlock all locked providers, prompting through `sink`.
///
/// Prompt once for local unlock, then attempt primary authentication for providers
/// whose local key was missing, unmatched or expired if online fallback is enabled.
///
/// This function must be called from a Tokio task context.
pub async fn unlock_all(
    state: Arc<ServiceState>,
    sink: &CredentialSink,
) -> Result<Vec<UnlockResult>> {
    unlock_interactive(state, sink, false).await
}

pub(crate) async fn unlock_interactive(
    state: Arc<ServiceState>,
    sink: &CredentialSink,
    local_only: bool,
) -> Result<Vec<UnlockResult>> {
    let providers = state.providers_ordered();
    let mut locked: Vec<_> = Vec::new();

    // Distinct providers can answer independently. Retain configured order
    // for prompts and finish all probes even if one reports an error.
    let statuses = join_all(providers.iter().map(|provider| provider.status())).await;
    let mut results = Vec::new();
    for (provider, status) in providers.into_iter().zip(statuses) {
        match status {
            Ok(status) if status.locked => locked.push(UnlockTarget::new(provider)),
            Ok(_) => {}
            Err(error) => {
                let id = provider.id();
                let message = format!("Status unavailable: {}", error.status_reason());
                if matches!(sink, CredentialSink::Tty { .. }) {
                    sink.notice(&format!("  {id}: {message}\n"));
                }
                results.push(UnlockResult {
                    provider_id: id.to_owned(),
                    success: false,
                    message,
                });
            }
        }
    }
    if locked.is_empty() {
        return Ok(results);
    }

    let enrolled_password = locked.iter().any(|t| t.login);
    let mut needs_password = false;
    for target in &locked {
        let p = &target.provider;
        if target.login
            || crate::daemon::supports_native_local_password(p.as_ref())
            || p.primary_unlock_is_local()
        {
            sink.list_item(p.id(), p.name());
            needs_password = true;
        }
    }
    let password = if needs_password {
        let field = TtyField {
            id: "local".into(),
            label: if enrolled_password {
                "Linux login password"
            } else {
                "Local vault password"
            }
            .into(),
            kind: "password".into(),
            placeholder: String::new(),
        };
        let Some(mut values) = sink
            .guided(
                &state,
                if matches!(sink, CredentialSink::Tty { .. }) {
                    ""
                } else {
                    "Unlock your vaults"
                },
                "Used only on this device.",
                &[field],
                Some(("Unlock", "Cancel")),
            )
            .await?
        else {
            anyhow::bail!("Unlock cancelled");
        };
        Some(
            values
                .remove("local")
                .filter(|p| !p.is_empty())
                .ok_or_else(|| anyhow!("Missing local password"))?,
        )
    } else {
        None
    };
    results.extend(unlock_entered_password(&state, sink, locked, password, local_only).await?);
    Ok(results)
}

/// Keep the password attempts scoped to the same providers we showed the user.
/// The provider still validates authorization and freshness at unlock time.
pub(crate) struct UnlockTarget {
    provider: Arc<dyn Provider>,
    login: bool,
}

impl UnlockTarget {
    pub(crate) fn new(provider: Arc<dyn Provider>) -> Self {
        let login = provider.capabilities().contains(&Capability::LoginPassword)
            && (provider.primary_unlock_is_local() || provider.has_login_password_snapshot())
            && provider.login_password_slot_active().unwrap_or_else(|_| {
                // Preserve the local attempt and its diagnostics on probe errors.
                !matches!(provider.login_password_slot(), Ok(None))
            });
        Self { provider, login }
    }
}

enum Attempt {
    Local(&'static str),
    Skipped(String),
    CreateVault,
    SignIn(String),
}

fn unlock_error(error: ProviderError) -> String {
    match error {
        ProviderError::Other(error) => crate::state::user_facing_hint(&error),
        error => error.to_string(),
    }
}

fn primary_auth_error(provider: &dyn Provider, error: ProviderError) -> String {
    if error.detail().is_none() && matches!(error.kind(), ProviderError::AuthFailed) {
        format!(
            "{}; use the {} for '{}'",
            error,
            provider.password_field().label,
            provider.id()
        )
    } else {
        unlock_error(error)
    }
}

async fn try_entered_password(
    state: &Arc<ServiceState>,
    target: &UnlockTarget,
    password: Option<&Zeroizing<String>>,
    local_only: bool,
) -> Attempt {
    let provider = &target.provider;
    if !state.provider_is_current(provider.id(), provider) {
        return Attempt::Skipped("Provider was replaced during unlock".into());
    }
    let native = crate::daemon::supports_native_local_password(provider.as_ref());
    let miss = if let Some(password) = password
        && target.login
    {
        match provider.unlock_with_login_password(password.clone()).await {
            Ok(()) => {
                return Attempt::Local(if provider.primary_unlock_is_local() {
                    "unlocked with enrolled login password"
                } else {
                    "unlocked from local snapshot with enrolled login password"
                });
            }
            Err(error) if matches!(error.kind(), ProviderError::AuthFailed) => {
                "Enrolled login password did not match".into()
            }
            Err(error) if matches!(error.kind(), ProviderError::NotFound) => {
                if local_only {
                    "No enrolled login password or its unlock data".into()
                } else {
                    String::new()
                }
            }
            Err(error) if matches!(error.kind(), ProviderError::OfflineCacheExpired { .. }) => {
                "Your local password was accepted. The offline vault has expired.".to_owned()
            }
            Err(error) if matches!(error.kind(), ProviderError::LocalUnlockSuspended) => {
                "Login-password unlock is paused for this provider.".to_owned()
            }
            Err(error) => return Attempt::Skipped(unlock_error(error)),
        }
    } else if local_only {
        "No eligible local unlock method".into()
    } else {
        String::new()
    };
    if native || provider.primary_unlock_is_local() {
        if provider.needs_new_password_confirmation() {
            return if local_only {
                Attempt::Skipped("No existing vault key; create the vault with rosec unlock".into())
            } else {
                Attempt::CreateVault
            };
        }
        let Some(password) = password else {
            return Attempt::Skipped(miss);
        };
        let result = if native {
            provider.unlock_with_login_password(password.clone()).await
        } else {
            provider
                .unlock(rosec_core::UnlockInput::Password(password.clone()))
                .await
        };
        return match result {
            Ok(()) if native => Attempt::Local("unlocked with local vault key"),
            Ok(()) => Attempt::Local("unlocked with local provider password"),
            Err(error) => Attempt::Skipped(primary_auth_error(provider.as_ref(), error)),
        };
    }
    if local_only {
        return Attempt::Skipped(miss);
    }
    Attempt::SignIn(miss)
}

pub(crate) async fn unlock_entered_password(
    state: &Arc<ServiceState>,
    sink: &CredentialSink,
    providers: Vec<UnlockTarget>,
    password: Option<Zeroizing<String>>,
    local_only: bool,
) -> Result<Vec<UnlockResult>> {
    // Check local credentials concurrently. Online credentials are collected per provider in config order.
    let attempts = join_all(providers.iter().map(|target| async {
        let timeout = target.provider.unlock_timeout();
        tokio::time::timeout(
            timeout,
            try_entered_password(state, target, password.as_ref(), local_only),
        )
        .await
        .unwrap_or_else(|_| {
            Attempt::Skipped(format!("Unlock timed out after {}s", timeout.as_secs()))
        })
    }))
    .await;
    // Only an explicitly requested Linux password can be used to repair a slot.
    let mut login = password
        .as_ref()
        .filter(|_| matches!(sink, CredentialSink::Tty { .. }) && providers.iter().any(|t| t.login))
        .cloned();
    let mut results = Vec::with_capacity(providers.len());
    for (UnlockTarget { provider, .. }, attempt) in providers.into_iter().zip(attempts) {
        let id = provider.id();
        let outcome: Result<String> = match attempt {
            Attempt::Local(message) => state
                .finish_local_unlock(id, &provider, false)
                .await
                .map(|()| message.to_owned())
                .map_err(Into::into),
            Attempt::Skipped(reason) => Err(anyhow!(reason)),
            Attempt::CreateVault => {
                create_local_vault(state, sink, &provider, password.as_ref()).await
            }
            Attempt::SignIn(reason) => {
                guided_sign_in(
                    state,
                    sink,
                    &provider,
                    &reason,
                    &mut login,
                    verify_linux_password,
                )
                .await
            }
        };
        if let Err(error) = &outcome
            && matches!(sink, CredentialSink::Tty { .. })
        {
            sink.notice(&format!("  {id}: {error}\n"));
        }
        results.push(UnlockResult {
            provider_id: id.to_owned(),
            success: outcome.is_ok(),
            message: outcome.unwrap_or_else(|error| error.to_string()),
        });
    }
    Ok(results)
}

async fn create_local_vault(
    state: &Arc<ServiceState>,
    sink: &CredentialSink,
    provider: &Arc<dyn Provider>,
    password: Option<&Zeroizing<String>>,
) -> Result<String> {
    let password = password.ok_or_else(|| anyhow!("Missing local vault password"))?;
    sink.notice(&format!(
        "Creating vault '{}' with the entered password.\n",
        provider.id()
    ));
    let confirm = sink
        .prompt_field(state, "Confirm unlock password", "", "password")
        .await?;
    anyhow::ensure!(
        &confirm == password,
        "Vault password confirmation did not match"
    );
    let fields = HashMap::from([(provider.password_field().id.to_owned(), password.clone())]);
    submit_provider_credentials(state, provider, fields, None).await?;
    Ok("created and unlocked local vault".into())
}

/// Reuse the provider's primary auth and challenge handling, scoped to credentials
/// entered for this provider. A recovery grant never crosses the daemon boundary.
pub(crate) async fn guided_sign_in(
    state: &Arc<ServiceState>,
    sink: &CredentialSink,
    provider: &Arc<dyn Provider>,
    reason: &str,
    login: &mut Option<Zeroizing<String>>,
    verify: impl AsyncFnOnce(&str) -> Result<()>,
) -> Result<String> {
    use rosec_core::LoginPasswordRecovery;

    let id = provider.id();
    anyhow::ensure!(
        state.provider_is_current(id, provider),
        "Provider was replaced during unlock"
    );
    let recovery = if provider.capabilities().contains(&Capability::LoginPassword) {
        provider.login_password_recovery()?
    } else {
        LoginPasswordRecovery::None
    };
    let name = if provider.name().is_empty() || provider.name() == id {
        id.to_owned()
    } else {
        format!("{} ({id})", provider.name())
    };
    let reason = if matches!(recovery, LoginPasswordRecovery::UnknownSuspended) {
        "Local unlock is paused on this device."
    } else {
        reason
    };
    let mut message = reason.to_owned();
    if let Some(context) = provider.sign_in_context() {
        if !message.is_empty() {
            message.push('\n');
        }
        message.push_str(&context);
    }
    let fields = provider_auth_fields(provider.as_ref());
    let title = match sink {
        CredentialSink::Tty { .. } => format!("Sign in to {name} (Enter to skip)"),
        CredentialSink::Prompt { .. } => format!("Sign in to {name}"),
    };
    let Some(values) = sink
        .guided(
            state,
            &title,
            &message,
            &fields,
            Some(("Sign in", &format!("Skip {id}"))),
        )
        .await?
    else {
        anyhow::bail!("skipped");
    };

    let (_, grant) = auth_provider_with_tty_inner(
        state,
        sink,
        provider,
        Some(values),
        false,
        (!matches!(recovery, LoginPasswordRecovery::None))
            .then_some(LoginPasswordSlotAction::Enroll),
    )
    .await?;
    // Consume the short-lived, revision-bound grant before a further sync can
    // rotate the session. Declining repair preserves the online session.
    let repair = if let Some(grant) = grant {
        match provider.login_password_slot_active() {
            Ok(false) => {
                restore_login_access(state, sink, provider, grant, &recovery, login, verify).await
            }
            Ok(true) => Ok(false),
            Err(error) => Err(error.into()),
        }
    } else {
        Ok(false)
    };
    let warning = finish_primary_unlock(state, provider).await?;
    let mut details = vec!["Vault unlocked.".to_owned()];
    if let Err(error) = &repair {
        details.push(format!("Login-password setup did not complete: {error}"));
    }
    if grant.is_some() {
        match provider.login_password_slot_active() {
            Ok(true) if matches!(repair, Ok(true)) => {
                details.push("Linux login unlock restored.".to_owned())
            }
            Ok(true) => details.push("Linux login unlock ready.".to_owned()),
            Ok(false) if matches!(recovery, LoginPasswordRecovery::Enrolled(_)) => {
                details.push("Linux login unlock paused.".to_owned())
            }
            Ok(false) => {}
            Err(error) => details.push(format!(
                "Could not check login-password access: {}",
                error.kind().status_reason()
            )),
        }
    }
    if let Some(warning) = warning {
        details.push(warning);
    }
    let message = details.join(" ");
    // If the final notice cannot be displayed, the result still reports
    // the successful unlock to the caller.
    if matches!(sink, CredentialSink::Prompt { .. })
        && sink
            .guided(state, &format!("{name} unlocked"), &message, &[], None)
            .await
            .is_err()
    {
        tracing::warn!(provider = id, "could not show unlock confirmation");
    }
    Ok(message)
}

async fn restore_login_access(
    state: &Arc<ServiceState>,
    sink: &CredentialSink,
    provider: &Arc<dyn Provider>,
    grant: u128,
    recovery: &rosec_core::LoginPasswordRecovery,
    login: &mut Option<Zeroizing<String>>,
    verify: impl AsyncFnOnce(&str) -> Result<()>,
) -> Result<bool> {
    use rosec_core::LoginPasswordRecovery;
    let (label, action) = match recovery {
        LoginPasswordRecovery::Enrolled(label) => (label.as_str(), "Restore"),
        LoginPasswordRecovery::UnknownSuspended => ("pam", "Set up"),
        LoginPasswordRecovery::None => return Ok(false),
    };
    let password = if matches!(sink, CredentialSink::Tty { .. }) {
        if let Some(previous) = login.as_ref() {
            // Use the cancellable input path. Only explicit consent permits PAM verification.
            let answer = sink
                .prompt_field(
                    state,
                    &format!("{action} unlock with the Linux login password entered earlier?"),
                    "y/N",
                    "secret",
                )
                .await?;
            if !answer.trim().eq_ignore_ascii_case("y")
                && !answer.trim().eq_ignore_ascii_case("yes")
            {
                return Ok(false);
            }
            previous.clone()
        } else {
            sink.notice(&format!("{action} unlock at Linux login (Enter to skip)\n"));
            let value = sink
                .prompt_field(state, "Linux login password", "", "password")
                .await?;
            if value.is_empty() {
                return Ok(false);
            }
            value
        }
    } else {
        let field = TtyField {
            id: "linux-password".into(),
            label: "Linux login password".into(),
            kind: "password".into(),
            placeholder: String::new(),
        };
        let Some(mut fields) = sink
            .guided(
                state,
                &format!("{} unlocked for this session", provider.id()),
                "To use your Linux login password next time, verify it on this device.",
                &[field],
                Some((
                    &format!("{action} login unlock"),
                    "Keep unlocked for this session",
                )),
            )
            .await?
        else {
            return Ok(false);
        };
        fields
            .remove("linux-password")
            .filter(|p| !p.is_empty())
            .ok_or_else(|| anyhow!("Missing Linux login password"))?
    };
    if let Err(error) = verify(&password).await {
        *login = None;
        return Err(error);
    }
    if matches!(sink, CredentialSink::Tty { .. }) && login.is_none() {
        *login = Some(password.clone());
    }
    anyhow::ensure!(
        state.provider_is_current(provider.id(), provider),
        "Provider was replaced during authentication"
    );
    provider
        .enroll_login_password(grant, password, label.to_owned())
        .await?;
    Ok(true)
}

/// Authenticate a single provider, prompting on `tty_fd`.
///
/// This is the `AuthProviderWithTty` D-Bus method implementation; a thin
/// wrapper over [`auth_provider_via`].
///
/// `cancel_fd` is the read end of a pipe; closing the write end from outside
/// this function will abort any in-progress blocking TTY read.  Pass `None`
/// if cancellation is not needed.
pub async fn auth_provider_with_tty(
    state: Arc<ServiceState>,
    tty_fd: RawFd,
    cancel_fd: Option<RawFd>,
    provider_id: &str,
    force: bool,
) -> Result<()> {
    auth_provider_via(
        state,
        &CredentialSink::tty(tty_fd, cancel_fd),
        provider_id,
        force,
    )
    .await
}

/// Authenticate a single provider, prompting through `sink`.
///
/// Must be called from a Tokio task context.
///
/// When `force` is `true`, the normal unlock attempt is skipped and the
/// registration flow is entered unconditionally.  This allows re-registering
/// provider credentials (e.g. rotating a Bitwarden SM access token or
/// re-registering a Bitwarden PM device) without deleting stored state first.
pub async fn auth_provider_via(
    state: Arc<ServiceState>,
    sink: &CredentialSink,
    provider_id: &str,
    force: bool,
) -> Result<()> {
    let provider = state
        .provider_by_id(provider_id)
        .ok_or_else(|| anyhow!("provider '{provider_id}' not found"))?;
    let (password, _) =
        auth_provider_with_tty_inner(&state, sink, &provider, None, force, None).await?;
    if let Some(notice) = finish_primary_unlock(&state, &provider).await? {
        sink.notice(&format!("  {provider_id}: {notice}\n"));
    }
    // Opportunistically try the same password against other locked providers.
    // Spawn as a detached task so the caller returns immediately — the sweep
    // can take seconds when it triggers full Bitwarden syncs.
    if !password.is_empty() {
        let sweep_state = Arc::clone(&state);
        let sweep_id = provider_id.to_string();
        tokio::spawn(async move {
            sweep_state.opportunistic_sweep(&password, &sweep_id).await;
            debug!("opportunistic sweep complete (from auth_provider_with_tty)");
        });
    }
    Ok(())
}

pub(crate) async fn verify_linux_password(password: &str) -> Result<()> {
    use std::process::Stdio;
    use tokio::io::AsyncWriteExt;

    let path =
        option_env!("ROSEC_PAM_VERIFY_LOGIN_PATH").unwrap_or("/usr/lib/rosec/rosec-verify-login");
    anyhow::ensure!(
        std::path::Path::new(path).is_absolute(),
        "The configured PAM verifier path must be absolute"
    );
    let mut verifier = tokio::process::Command::new(path)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(|_| {
            anyhow!("Cannot start the Linux password verifier. Install the rosec PAM components.")
        })?;
    let status = tokio::time::timeout(std::time::Duration::from_secs(30), async {
        let mut input = verifier
            .stdin
            .take()
            .ok_or_else(|| anyhow!("Missing PAM input pipe"))?;
        input.write_all(password.as_bytes()).await?;
        drop(input);
        Ok::<_, anyhow::Error>(verifier.wait().await?)
    })
    .await
    .map_err(|_| anyhow!("Linux password verification timed out"))??;
    match status.code() {
        Some(0) => Ok(()),
        Some(2) => Err(anyhow!(
            "Cannot use the rosec-enroll PAM service. Check the rosec PAM installation."
        )),
        _ => Err(anyhow!("Linux login password verification failed")),
    }
}

pub(crate) enum CacheSlotChange {
    LoginPassword,
    Remove(String),
    Hardware(zeroize::Zeroizing<[u8; 32]>, rosec_core::HardwareCredential),
}

pub(crate) async fn configure_cache_slot_with_tty(
    state: Arc<ServiceState>,
    tty_fd: RawFd,
    cancel_fd: RawFd,
    provider_id: &str,
    label: String,
    change: CacheSlotChange,
) -> Result<String> {
    let provider = state
        .provider_by_id(provider_id)
        .ok_or_else(|| anyhow!("provider '{provider_id}' not found"))?;
    let capabilities = provider.capabilities();
    if capabilities.contains(&Capability::KeyWrapping)
        || (!capabilities.contains(&Capability::LoginPassword)
            && !matches!(&change, CacheSlotChange::Remove(id)
                if provider.primary_unlock_is_local()
                    && matches!(provider.login_password_slot(), Ok(Some((slot, _))) if &slot == id)))
    {
        return Err(anyhow!(
            "provider '{provider_id}' does not support a host login-password slot"
        ));
    }
    let sink = CredentialSink::tty(tty_fd, Some(cancel_fd));
    let action = if matches!(change, CacheSlotChange::Remove(_)) {
        LoginPasswordSlotAction::Remove
    } else {
        LoginPasswordSlotAction::Enroll
    };
    let (_, authorization) =
        auth_provider_with_tty_inner(&state, &sink, &provider, None, false, Some(action)).await?;
    let authorization = authorization.ok_or_else(|| anyhow!("missing provider authentication"))?;
    if !state.provider_is_current(provider_id, &provider) {
        return Err(anyhow!("provider was replaced during authentication"));
    }
    if let CacheSlotChange::Hardware(secret, credential) = change {
        return Ok(provider
            .enroll_cache_hardware(authorization, secret, label, credential)
            .await?);
    }
    if let CacheSlotChange::Remove(entry_id) = change {
        provider
            .remove_login_password(authorization, &entry_id)
            .await?;
        tokio::spawn(async move {
            if let Err(error) = state.refresh_provider_inventory(&provider).await {
                tracing::warn!(provider = provider.id(), %error, "post-auth cache rebuild failed");
            }
        });
        return Ok(entry_id);
    }
    let password = sink
        .prompt_field(&state, "Linux login password", "", "password")
        .await?;
    verify_linux_password(&password).await?;
    if !state.provider_is_current(provider_id, &provider) {
        return Err(anyhow!("provider was replaced during authentication"));
    }
    provider
        .enroll_login_password(authorization, password, label)
        .await
        .map_err(Into::into)
}

/// Bound an individual provider request, leaving the user unrestricted time
/// to read a prompt, choose a challenge or enter a verification code.
async fn submit_provider_credentials(
    state: &Arc<ServiceState>,
    provider: &Arc<dyn Provider>,
    fields: HashMap<String, Zeroizing<String>>,
    slot_action: Option<LoginPasswordSlotAction>,
) -> Result<Option<u128>, ProviderError> {
    let timeout = provider.unlock_timeout();
    tokio::time::timeout(
        timeout,
        state.try_auth_provider_instance(provider, fields, slot_action),
    )
    .await
    .map_err(|_| {
        ProviderError::Unavailable(format!("Authentication timed out after {timeout:?}"))
    })?
}

/// Collect credentials from the TTY and authenticate `provider_id`.
///
/// If `prefill` is `Some`, the credential prompt is skipped (the password was
/// already collected during the opportunistic sweep); only registration-specific
/// fields are prompted for.
///
/// If `prefill` is `None` and `AuthProvider` returns `registration_required`,
/// the user is asked to confirm their password once (to guard against typos on
/// first-time setup), then registration-specific fields are collected.
///
/// When `force` is `true`, the initial `auth_provider()` call is skipped
/// and the function proceeds directly to the registration flow.  This is used
/// by `rosec provider auth --force` to re-register even when stored credentials
/// already exist (e.g. to replace a rotated SM access token).
///
/// On success, returns the password value used for the unlock so the caller
/// can pass it to `opportunistic_sweep` if desired.
async fn auth_provider_with_tty_inner(
    state: &Arc<ServiceState>,
    sink: &CredentialSink,
    provider: &Arc<dyn Provider>,
    prefill: Option<HashMap<String, Zeroizing<String>>>,
    force: bool,
    slot_action: Option<LoginPasswordSlotAction>,
) -> Result<(Zeroizing<String>, Option<u128>)> {
    let provider_id = provider.id();
    let fields = provider_auth_fields(provider.as_ref());
    let is_token_auth = provider.kind().ends_with("-sm");
    // Prefilled and force-registration flows already handle confirmation.
    let needs_confirmation =
        prefill.is_none() && !force && provider.needs_new_password_confirmation();

    // When force is set, verify the provider actually supports registration
    // before we collect any credentials.
    if force && provider.registration_info().is_none() {
        return Err(anyhow!(
            "provider '{provider_id}' does not support registration; --force is not applicable"
        ));
    }

    let cred_map: HashMap<String, Zeroizing<String>> = if let Some(existing) = prefill {
        // Credentials already collected by the sweep — skip prompting.
        existing
    } else {
        sink.notice("\n");
        let name = provider.name();
        let verb = if is_token_auth {
            "Authenticating"
        } else {
            "Unlocking"
        };
        let title = if name.is_empty() || name == provider_id {
            format!("{verb} {provider_id}")
        } else {
            format!("{verb} {provider_id}  ({name})")
        };
        sink.header(&format!("{title}\n"));

        sink.collect(state, &title, &fields).await?
    };

    // If the provider requires new-password confirmation (e.g. creating a new
    // local vault where nothing is stored yet to verify against), prompt the
    // user to type the password a second time before proceeding.
    if needs_confirmation {
        sink.notice("\n");
        sink.notice("This vault does not exist yet and will be created with this password.\n");
        sink.notice("Please confirm your password:\n\n");
        for field in fields
            .iter()
            .filter(|f| f.kind == "password" || f.kind == "secret")
        {
            let original = cred_map
                .get(&field.id)
                .cloned()
                .unwrap_or_else(|| Zeroizing::new(String::new()));
            loop {
                let confirm_label = format!("Confirm {}", field.label);
                let entry = sink
                    .prompt_field(state, &confirm_label, "", &field.kind)
                    .await?;
                if entry.as_str() == original.as_str() {
                    break;
                }
                sink.notice("Does not match — please try again.\n\n");
            }
        }
    }

    // Try to authenticate.  If the provider requires registration (SM token
    // setup, Bitwarden device registration), collect the extra fields and retry.
    // If the provider requires 2FA, collect the token and retry.
    let auth_result: Option<Result<Option<u128>, ProviderError>> = if force {
        None // skip straight to registration
    } else {
        Some(submit_provider_credentials(state, provider, cred_map.clone(), slot_action).await)
    };

    finish_provider_auth(state, sink, provider, cred_map, auth_result, slot_action).await
}

/// Continue an existing primary authentication challenge using the entered password.
async fn finish_provider_auth(
    state: &Arc<ServiceState>,
    sink: &CredentialSink,
    provider: &Arc<dyn Provider>,
    mut cred_map: HashMap<String, Zeroizing<String>>,
    auth_result: Option<Result<Option<u128>, ProviderError>>,
    slot_action: Option<LoginPasswordSlotAction>,
) -> Result<(Zeroizing<String>, Option<u128>)> {
    let provider_id = provider.id();
    let auth_error = auth_result
        .as_ref()
        .and_then(|r| r.as_ref().err())
        .map(ProviderError::kind);
    let needs_registration =
        auth_result.is_none() || matches!(auth_error, Some(ProviderError::RegistrationRequired));
    let two_fa_methods = match auth_error {
        Some(ProviderError::TwoFactorRequired { methods }) => Some(methods.clone()),
        _ => None,
    };

    let authorization = if let Some(methods) = two_fa_methods {
        // Text and six-digit TOTP prompts are supported.
        // FIDO2 / browser_redirect are deferred.
        let text_methods: Vec<_> = methods
            .iter()
            .filter(|m| matches!(m.prompt_kind.as_str(), "text" | "totp"))
            .collect();

        if text_methods.is_empty() {
            return Err(anyhow!(
                "provider requires 2FA but no supported methods available \
                 (FIDO2/WebAuthn is not yet supported)"
            ));
        }

        // If multiple text methods, let the user choose; if only one, use it.
        let chosen = if text_methods.len() == 1 {
            text_methods[0]
        } else {
            sink.header("\nTwo-factor authentication required.\n");
            sink.notice("Available methods:\n");
            for (i, m) in text_methods.iter().enumerate() {
                sink.notice(&format!("  [{}] {}\n", i + 1, m.label));
            }
            let choice_field = vec![TtyField {
                id: "__2fa_choice".to_string(),
                label: "Choose method".to_string(),
                kind: "text".to_string(),
                placeholder: "1".to_string(),
            }];
            let choice_map = sink
                .collect(
                    state,
                    &format!("{provider_id} — two-factor authentication"),
                    &choice_field,
                )
                .await?;
            let choice_str = choice_map
                .get("__2fa_choice")
                .map(|v| v.as_str())
                .unwrap_or("1");
            let idx: usize = choice_str.parse::<usize>().unwrap_or(1).saturating_sub(1);
            text_methods.get(idx).copied().unwrap_or(text_methods[0])
        };

        sink.notice(&format!("\n{}\n", chosen.label));

        let token_field = vec![TtyField {
            id: "__2fa_token".to_string(),
            label: "Code".to_string(),
            kind: two_factor_field_kind(&chosen.prompt_kind, &chosen.label).to_string(),
            placeholder: String::new(),
        }];
        // The chosen method's label went out through notice() just above, so on
        // the dialog path it arrives as part of the heading.
        let token_map = sink
            .collect(
                state,
                &format!("{provider_id} — two-factor authentication"),
                &token_field,
            )
            .await?;

        // Inject the chosen method + token into cred_map and loop back to
        // try_auth, which will resend the credentials with the 2FA fields.
        cred_map.insert(
            "__2fa_method_id".to_string(),
            Zeroizing::new(chosen.id.clone()),
        );
        if let Some(token_val) = token_map.get("__2fa_token") {
            cred_map.insert("__2fa_token".to_string(), token_val.clone());
        }

        submit_provider_credentials(state, provider, cred_map.clone(), slot_action)
            .await
            .map_err(|e| anyhow!("2FA authentication failed for '{provider_id}': {e}"))?
    } else if needs_registration {
        let reg_info = provider.registration_info().ok_or_else(|| {
            anyhow!("provider reported registration_required but has no registration_info")
        })?;

        sink.notice("\n");
        sink.notice(&format!("{}\n", reg_info.instructions));
        sink.notice("\n");

        // Collect registration-specific fields (e.g. the SM access token).
        let reg_fields: Vec<TtyField> = reg_info
            .fields
            .iter()
            .map(|f| TtyField {
                id: f.id.to_string(),
                label: f.label.to_string(),
                kind: f.kind.to_string(),
                placeholder: f.placeholder.to_string(),
            })
            .collect();

        let reg_extra = sink
            .collect(state, &format!("{provider_id} — registration"), &reg_fields)
            .await?;
        for field in reg_info.fields.iter().filter(|field| field.required) {
            if reg_extra.get(field.id).is_none_or(|value| value.is_empty()) {
                return Err(anyhow!(
                    "{} is required to register '{provider_id}'",
                    field.label
                ));
            }
        }
        cred_map.extend(reg_extra);

        submit_provider_credentials(state, provider, cred_map.clone(), slot_action)
            .await
            .map_err(|e| anyhow!("registration failed for '{provider_id}': {e}"))?
    } else if let Some(result) = auth_result {
        result.map_err(|e| anyhow!("auth failed for '{provider_id}': {e}"))?
    } else {
        None
    };

    // Extract the password value for the caller before dropping cred_map.
    let password = cred_map
        .get(provider.password_field().id)
        .cloned()
        .unwrap_or_else(|| Zeroizing::new(String::new()));

    // cred_map is dropped here; all Zeroizing<String> values are scrubbed.
    drop(cred_map);

    let via = match sink {
        CredentialSink::Tty { .. } => "tty",
        CredentialSink::Prompt { .. } => "prompt",
    };
    info!(provider = %provider_id, via, "provider authenticated");
    Ok((password, authorization))
}

/// Collect auth field descriptors for a provider into `TtyField` structs.
pub(crate) fn provider_auth_fields(provider: &dyn rosec_core::Provider) -> Vec<TtyField> {
    let pw = provider.password_field();
    let pw_id = pw.id;
    let mut fields = vec![TtyField {
        id: pw.id.to_string(),
        label: pw.label.to_string(),
        kind: pw.kind.to_string(),
        placeholder: pw.placeholder.to_string(),
    }];
    // Exclude any auth_fields entry that duplicates the password field
    // (a guest might mistakenly include it).
    fields.extend(
        provider
            .auth_fields()
            .iter()
            .filter(|f| f.id != pw_id)
            .map(|f| TtyField {
                id: f.id.to_string(),
                label: f.label.to_string(),
                kind: f.kind.to_string(),
                placeholder: f.placeholder.to_string(),
            }),
    );
    fields
}

/// Write a string to the fd (best-effort; errors are silently ignored since
/// this is informational output, not credential data).
fn print_on_fd(fd: RawFd, s: &str) {
    let bytes = s.as_bytes();
    unsafe {
        libc::write(fd, bytes.as_ptr().cast(), bytes.len());
    }
}

/// Older Bitwarden guests advertised authenticator codes as plain text.
fn two_factor_field_kind(prompt_kind: &str, label: &str) -> &'static str {
    if prompt_kind == "totp" || (prompt_kind == "text" && label == "Authenticator app (TOTP)") {
        "totp"
    } else {
        "secret"
    }
}

#[cfg(test)]
mod totp_tests {
    use super::two_factor_field_kind;

    #[test]
    fn only_authenticator_codes_use_segmented_entry() {
        assert_eq!(two_factor_field_kind("totp", "Authenticator"), "totp");
        assert_eq!(
            two_factor_field_kind("text", "Authenticator app (TOTP)"),
            "totp"
        );
        for label in [
            "Email code",
            "Email code (a***@example.com)",
            "Duo (passcode)",
            "YubiKey OTP (touch your key)",
            "Recovery code",
        ] {
            assert_eq!(two_factor_field_kind("text", label), "secret");
        }
        assert_eq!(
            two_factor_field_kind("secret", "Authenticator app (TOTP)"),
            "secret"
        );
    }
}
