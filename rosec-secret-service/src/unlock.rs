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

/// Build the success message for a provider unlock, reflecting whether the
/// provider is serving from its offline cache or connected online.
async fn unlock_success_message(state: &ServiceState, provider_id: &str, suffix: &str) -> String {
    let cached = if let Some(p) = state.provider_by_id(provider_id) {
        p.status().await.map(|s| s.cached).unwrap_or(false)
    } else {
        false
    };
    match (cached, suffix.is_empty()) {
        (true, true) => {
            "unlocked (cached — server unreachable, check connectivity or tls_mode)".to_string()
        }
        (true, false) => format!(
            "unlocked (cached, {suffix} — server unreachable, check connectivity or tls_mode)"
        ),
        (false, true) => "unlocked".to_string(),
        (false, false) => format!("unlocked ({suffix})"),
    }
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
/// Implements the opportunistic sweep: if there are multiple locked providers,
/// prompts once and tries the same password against all of them.  Any that
/// fail (wrong password) or require registration are handled individually
/// afterwards.
///
/// This function must be called from a Tokio task context.
pub async fn unlock_all(
    state: Arc<ServiceState>,
    sink: &CredentialSink,
) -> Result<Vec<UnlockResult>> {
    let providers = state.providers_ordered();
    let mut locked: Vec<_> = Vec::new();

    // Distinct providers can answer independently. Retain configured order
    // for prompts and finish all probes even if one reports an error.
    let statuses = join_all(providers.iter().map(|provider| provider.status())).await;
    for (provider, status) in providers.into_iter().zip(statuses) {
        let status = status.map_err(|e| anyhow!("status error for {}: {e}", provider.id()))?;
        if status.locked {
            locked.push(provider);
        }
    }

    if locked.is_empty() {
        return Ok(Vec::new());
    }

    let mut results: Vec<UnlockResult> = Vec::new();

    // Single-provider fast path — go straight to targeted auth.
    if locked.len() == 1 {
        let provider = &locked[0];
        let id = provider.id().to_string();
        auth_provider_with_tty_inner(&state, sink, provider, None, false, None).await?;
        // Sync immediately so on_sync_succeeded callbacks fire (e.g. SSH rebuild).
        if let Err(e) = state.try_sync_provider(&id).await {
            debug!(provider = %id, "post-unlock sync failed: {e}");
        }
        let message = unlock_success_message(&state, &id, "").await;
        results.push(UnlockResult {
            provider_id: id.clone(),
            success: true,
            message,
        });
        // auth_provider_with_tty_inner -> auth_provider already called
        // mark_provider_unlocked + touch_activity, so no need to repeat here.
        return Ok(results);
    }

    // Multiple providers — print a header listing them all, then prompt once.
    sink.notice("\n");
    sink.header(&format!("Unlocking {} providers:\n", locked.len()));
    for b in &locked {
        sink.list_item(b.id(), b.name());
    }

    // Use the first provider's password field descriptor as representative for
    // the TTY prompt (label, hidden flag, etc.).
    let first_fields = provider_auth_fields(locked[0].as_ref());
    let pw_field = first_fields
        .first()
        .ok_or_else(|| anyhow!("provider returned no auth fields"))?;

    let collected = sink
        .collect(
            &state,
            &format!("Unlocking {} providers", locked.len()),
            std::slice::from_ref(pw_field),
        )
        .await?;

    // Extract the raw password value.  The collected map is keyed by the first
    // provider's field ID, but other providers may use a different field name
    // (e.g. "unlock_password" vs "password").  We must re-map the value to each
    // provider's own password_field().id — the same approach opportunistic_sweep() uses.
    let raw_password: Zeroizing<String> = collected
        .values()
        .next()
        .cloned()
        .ok_or_else(|| anyhow!("no password value collected"))?;

    // Track which providers need a registration flow (password already collected).
    let mut need_registration: Vec<(String, Zeroizing<String>)> = Vec::new();
    // Track which providers need 2FA (password already collected).
    let mut need_2fa: Vec<(String, Zeroizing<String>)> = Vec::new();
    // Track which providers had a plain auth failure (wrong password etc).
    let mut need_individual: Vec<String> = Vec::new();

    // Phase 1: try the password against all locked providers **in parallel**,
    // each bounded by its own `unlock_timeout`.  This avoids one slow provider
    // (e.g. slow readiness probes / API) blocking the rest.
    let futures = locked.iter().map(|provider| {
        let id = provider.id().to_string();
        let pw_field_id = provider.password_field().id.to_string();
        let timeout = provider.unlock_timeout();
        let state = Arc::clone(&state);
        let password = raw_password.clone();
        async move {
            let mut fields_for_provider = HashMap::new();
            fields_for_provider.insert(pw_field_id, password);
            let result =
                tokio::time::timeout(timeout, state.try_auth_provider(&id, fields_for_provider))
                    .await;
            match result {
                Ok(inner) => (id, inner),
                Err(_elapsed) => (
                    id,
                    Err(ProviderError::Unavailable(format!(
                        "unlock timed out after {}s",
                        timeout.as_secs()
                    ))),
                ),
            }
        }
    });

    let outcomes = join_all(futures).await;

    for (id, result) in outcomes {
        match result {
            Ok(()) => {
                // Sync immediately so on_sync_succeeded callbacks fire.
                if let Err(e) = state.try_sync_provider(&id).await {
                    debug!(provider = %id, "post-unlock sync failed: {e}");
                }
                let message = unlock_success_message(&state, &id, "").await;
                results.push(UnlockResult {
                    provider_id: id.clone(),
                    success: true,
                    message,
                });
            }
            Err(error) if matches!(error.kind(), ProviderError::RegistrationRequired) => {
                debug!(provider = %id, "registration required after opportunistic unlock");
                need_registration.push((id, raw_password.clone()));
            }
            Err(error) if matches!(error.kind(), ProviderError::TwoFactorRequired { .. }) => {
                debug!(provider = %id, "2FA required after opportunistic unlock");
                need_2fa.push((id, raw_password.clone()));
            }
            Err(error) if error.detail().is_some() => {
                let message = error.to_string();
                sink.notice(&format!("  {id}: {message}\n"));
                results.push(UnlockResult {
                    provider_id: id,
                    success: false,
                    message,
                });
            }
            Err(ProviderError::AuthFailed) => {
                sink.notice(&format!("  {id}: wrong password (skipped)\n"));
                results.push(UnlockResult {
                    provider_id: id.clone(),
                    success: false,
                    message: "wrong password".to_string(),
                });
            }
            Err(ProviderError::Unavailable(ref reason)) => {
                sink.notice(&format!("  {id}: {reason}\n"));
                results.push(UnlockResult {
                    provider_id: id.clone(),
                    success: false,
                    message: reason.clone(),
                });
            }
            Err(ProviderError::NotFound) => {
                sink.notice(&format!(
                    "  {id}: not available — run `rosec provider auth {id}` to initialise\n"
                ));
                results.push(UnlockResult {
                    provider_id: id.clone(),
                    success: false,
                    message: "unavailable".to_string(),
                });
            }
            Err(ProviderError::Other(ref e)) => {
                let hint = crate::state::user_facing_hint(e);
                sink.notice(&format!("  {id}: {hint}\n"));
                results.push(UnlockResult {
                    provider_id: id.clone(),
                    success: false,
                    message: hint,
                });
            }
            Err(e) => {
                debug!(provider = %id, "opportunistic unlock failed: {e}");
                need_individual.push(id);
            }
        }
    }

    // Handle providers that need registration (password already collected).
    for (id, password) in need_registration {
        let provider = state
            .provider_by_id(&id)
            .ok_or_else(|| anyhow!("provider '{id}' not found"))?;
        let pw_field_id = provider.password_field().id.to_string();
        // Build prefill map using this provider's own password field name.
        let mut prefill = HashMap::new();
        prefill.insert(pw_field_id, password);
        auth_provider_with_tty_inner(&state, sink, &provider, Some(prefill), false, None).await?;
        if let Err(e) = state.try_sync_provider(&id).await {
            debug!(provider = %id, "post-unlock sync failed: {e}");
        }
        let message = unlock_success_message(&state, &id, "registered").await;
        results.push(UnlockResult {
            provider_id: id.clone(),
            success: true,
            message,
        });
    }

    // Handle providers that need 2FA (password already collected — only prompt
    // for the 2FA code, not the master password again).
    for (id, password) in need_2fa {
        let provider = state
            .provider_by_id(&id)
            .ok_or_else(|| anyhow!("provider '{id}' not found"))?;
        let pw_field_id = provider.password_field().id.to_string();
        let name = provider.name();
        // Print a header so the user knows which provider needs 2FA.
        sink.notice("\n");
        if name.is_empty() || name == id {
            sink.notice(&format!("Unlocking {id}\n"));
        } else {
            sink.notice(&format!("Unlocking {id}  ({name})\n"));
        }
        let mut prefill = HashMap::new();
        prefill.insert(pw_field_id, password);
        auth_provider_with_tty_inner(&state, sink, &provider, Some(prefill), false, None).await?;
        if let Err(e) = state.try_sync_provider(&id).await {
            debug!(provider = %id, "post-unlock sync failed: {e}");
        }
        let message = unlock_success_message(&state, &id, "2FA").await;
        results.push(UnlockResult {
            provider_id: id.clone(),
            success: true,
            message,
        });
    }

    // Handle providers that need a fresh individual prompt.
    for id in need_individual {
        let provider = state
            .provider_by_id(&id)
            .ok_or_else(|| anyhow!("provider '{id}' not found"))?;
        auth_provider_with_tty_inner(&state, sink, &provider, None, false, None).await?;
        if let Err(e) = state.try_sync_provider(&id).await {
            debug!(provider = %id, "post-unlock sync failed: {e}");
        }
        let message = unlock_success_message(&state, &id, "").await;
        results.push(UnlockResult {
            provider_id: id.clone(),
            success: true,
            message,
        });
    }

    // mark_provider_unlocked + touch_activity are already called inside
    // auth_provider for each successful provider unlock, so no need
    // for a separate mark_unlocked() call here.

    Ok(results)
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
    // auth_provider (called by auth_provider_with_tty_inner) already
    // called mark_provider_unlocked + touch_activity.
    // Sync immediately so on_sync_succeeded callbacks fire (e.g. SSH rebuild).
    if let Err(e) = state.try_sync_provider(provider_id).await {
        debug!(provider = %provider_id, "post-unlock sync failed: {e}");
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

pub(crate) async fn configure_login_password_with_tty(
    state: Arc<ServiceState>,
    tty_fd: RawFd,
    cancel_fd: RawFd,
    provider_id: &str,
    label: String,
    remove: Option<String>,
) -> Result<String> {
    let provider = state
        .provider_by_id(provider_id)
        .ok_or_else(|| anyhow!("provider '{provider_id}' not found"))?;
    let capabilities = provider.capabilities();
    if capabilities.contains(&Capability::KeyWrapping)
        || !capabilities.contains(&Capability::LoginPassword)
    {
        return Err(anyhow!(
            "provider '{provider_id}' does not support a host login-password slot"
        ));
    }
    let sink = CredentialSink::tty(tty_fd, Some(cancel_fd));
    let action = if remove.is_some() {
        LoginPasswordSlotAction::Remove
    } else {
        LoginPasswordSlotAction::Enroll
    };
    let (_, authorization) =
        auth_provider_with_tty_inner(&state, &sink, &provider, None, false, Some(action)).await?;
    let authorization = authorization.ok_or_else(|| anyhow!("missing online authentication"))?;
    if let Some(entry_id) = remove {
        if !state.provider_is_current(provider_id, &provider) {
            return Err(anyhow!("provider was replaced during authentication"));
        }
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

    let mut cred_map: HashMap<String, Zeroizing<String>> = if let Some(existing) = prefill {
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
        Some(
            state
                .try_auth_provider_instance(provider, cred_map.clone(), slot_action)
                .await,
        )
    };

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

        state
            .try_auth_provider_instance(provider, cred_map.clone(), slot_action)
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

        state
            .try_auth_provider_instance(provider, cred_map.clone(), slot_action)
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
