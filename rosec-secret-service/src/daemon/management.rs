use std::os::fd::{AsRawFd, FromRawFd};
use std::sync::Arc;
use std::time::SystemTime;

use futures_util::StreamExt as _;
use rosec_core::config::ProviderClass;
use rosec_core::{Capability, Provider, ProviderError};
use zbus::OwnedFd;
use zbus::fdo::Error as FdoError;
use zbus::interface;
use zbus::message::Header;

use super::log_dbus_caller;
use crate::state::{ServiceState, require_capability};
use crate::unlock::{
    CredentialSink, auth_provider_with_tty, configure_cache_slot_with_tty, unlock_interactive,
};

pub struct RosecManagement {
    pub(super) state: Arc<ServiceState>,
}

impl RosecManagement {
    pub fn new(state: Arc<ServiceState>) -> Self {
        Self { state }
    }

    async fn unlock_pam_provider(
        &self,
        provider_id: String,
        pipe_fd: OwnedFd,
        allow_remote: bool,
    ) -> Result<bool, FdoError> {
        let permit = credential_pipe_permit()?;
        let state = Arc::clone(&self.state);
        self.state
            .run_on_tokio(async move {
                let _permit = permit;
                // Resolve the current policy and provider after the credential arrives.
                let password = read_pipe_password(pipe_fd, "PAM unlock", PIPE_READ_TIMEOUT).await?;
                let provider = state.provider_by_id(&provider_id).ok_or_else(|| {
                    FdoError::Failed(format!("provider '{provider_id}' not found"))
                })?;
                let policy = state.live_config().service.pam_allowed_providers;
                if policy.is_empty() {
                    return Ok(false);
                }
                let base = base_provider_class(provider.as_ref());
                let Ok(enrolled) = provider_is_enrolled(provider.as_ref()) else {
                    // Never try the Linux password as a primary credential if a slot may own it.
                    return Ok(false);
                };
                if !(policy.contains(&base)
                    || enrolled && policy.contains(&ProviderClass::Enrolled))
                {
                    return Ok(false);
                }
                if !enrolled
                    && ((base == ProviderClass::Remote && !allow_remote)
                        || (base != ProviderClass::NativeVault
                            && provider.needs_new_password_confirmation()))
                {
                    return Ok(false);
                }
                if enrolled {
                    provider.unlock_with_login_password(password).await
                } else {
                    provider
                        .unlock(rosec_core::UnlockInput::Password(password))
                        .await
                }
                .map_err(|error| FdoError::Failed(error.kind().status_reason().to_owned()))?;
                state
                    .finish_local_unlock(&provider_id, &provider, enrolled)
                    .await?;
                Ok(true)
            })
            .await?
    }

    async fn tty_unlock(
        &self,
        tty_fd: OwnedFd,
        header: Header<'_>,
        local_only: bool,
    ) -> Result<Vec<UnlockResultEntry>, FdoError> {
        // Duplicate the tty fd so it survives the move into the Tokio task.
        use std::os::unix::io::AsRawFd as _;
        let raw: libc::c_int = unsafe { libc::dup(tty_fd.as_raw_fd()) };
        if raw < 0 {
            return Err(FdoError::Failed(format!(
                "dup(tty_fd) failed: {}",
                std::io::Error::last_os_error()
            )));
        }

        // Create a cancellation pipe.  The read end is passed into the auth
        // task; closing the write end from this side triggers poll() in
        // read_hidden() to return POLLHUP and abort the blocking read.
        let (cancel_r, cancel_w) = make_cancel_pipe()?;

        let state = Arc::clone(&self.state);
        let handle = self.state.spawn_on_tokio(async move {
            let sink = CredentialSink::tty(raw, Some(cancel_r));
            let res = unlock_interactive(state, &sink, local_only).await;
            // Close our dup'd fds after the unlock completes (whether success
            // or failure) so no fd leaks occur.
            unsafe {
                libc::close(raw);
                libc::close(cancel_r);
            }
            res
        });

        // Race the auth task against peer-disconnect.  If the caller exits
        // before the task finishes, signal the cancel pipe and abort the task
        // so its spawn_blocking thread unblocks via poll().
        let conn = self.state.conn();
        let result = wait_for_task_or_peer_exit(
            handle,
            cancel_w,
            header.sender().map(|s| s.as_str().to_string()),
            &conn,
        )
        .await;

        match result {
            Ok(Ok(results)) => Ok(results
                .into_iter()
                .map(|r| UnlockResultEntry {
                    provider_id: r.provider_id,
                    success: r.success,
                    message: r.message,
                })
                .collect()),
            Ok(Err(e)) => Err(FdoError::Failed(format!("unlock_with_tty error: {e}"))),
            Err(e) => Err(e),
        }
    }

    async fn prompt_unlock(
        &self,
        header: Header<'_>,
        local_only: bool,
    ) -> Result<Vec<UnlockResultEntry>, FdoError> {
        // Anything on the session bus can call this, and a dialog carries no
        // evidence of who asked for it — so name the caller on every prompt.
        let caller = crate::prompt::resolve_caller_info(&header, &self.state.conn()).await;

        // One path for the whole walk, so CancelPrompt works as it does for
        // the spec Prompt flow.
        let prompt_path = self.state.allocate_prompt("");
        let state = Arc::clone(&self.state);
        let path_for_task = prompt_path.clone();
        let handle = self.state.spawn_on_tokio(async move {
            let sink = CredentialSink::prompt(path_for_task, caller);
            unlock_interactive(state, &sink, local_only).await
        });

        let result = handle
            .await
            .map_err(|e| FdoError::Failed(format!("unlock task panicked: {e}")))?;
        self.state.finish_prompt(&prompt_path);

        match result {
            Ok(results) => Ok(results
                .into_iter()
                .map(|r| UnlockResultEntry {
                    provider_id: r.provider_id,
                    success: r.success,
                    message: r.message,
                })
                .collect()),
            Err(e) => Err(FdoError::Failed(format!("unlock_with_prompt error: {e}"))),
        }
    }

    async fn provider_status_entries(
        &self,
        include_diagnostics: bool,
    ) -> Result<Vec<(ProviderListEntry, String, String)>, FdoError> {
        let providers = self.state.providers_ordered();
        let (providers, statuses) = self
            .state
            .run_on_tokio(async move {
                // Collect in provider order and let every status call finish.
                let statuses =
                    futures_util::future::join_all(providers.iter().map(|p| p.status())).await;
                (providers, statuses)
            })
            .await?;
        let mut entries = Vec::with_capacity(providers.len());
        for (p, status) in providers.into_iter().zip(statuses) {
            let id = p.id().to_string();
            let name = p.name().to_string();
            let kind = p.kind().to_string();
            let capabilities: Vec<String> =
                p.capabilities().iter().map(|c| format!("{c:?}")).collect();
            let (status, state_message) = match status {
                Ok(status) => (
                    Some(status),
                    p.status_message().unwrap_or_default().to_owned(),
                ),
                Err(error) if include_diagnostics => (
                    None,
                    format!("status unavailable ({})", error.status_reason()),
                ),
                Err(error) => {
                    return Err(FdoError::Failed(format!("status error for {id}: {error}")));
                }
            };
            let status = status.as_ref();
            let last_cache_write = status
                .and_then(|s| s.last_cache_write)
                .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_secs());
            let last_sync = status
                .and_then(|s| s.last_sync)
                .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_secs());
            entries.push((
                ProviderListEntry {
                    id,
                    name,
                    kind,
                    locked: status.is_none_or(|s| s.locked),
                    cached: status.is_some_and(|s| s.cached),
                    offline_cache: status.is_some_and(|s| s.offline_cache),
                    last_cache_write,
                    last_sync,
                    capabilities,
                },
                state_message,
                if include_diagnostics {
                    self.state.registry.sync_diagnostic(&p).unwrap_or_default()
                } else {
                    String::new()
                },
            ));
        }
        Ok(entries)
    }

    fn hardware_provider(&self, id: &str) -> Result<Arc<dyn Provider>, FdoError> {
        let provider = self
            .state
            .provider_by_id(id)
            .ok_or_else(|| FdoError::Failed(format!("provider '{id}' not found")))?;
        if !provider.capabilities().contains(&Capability::LoginPassword) {
            require_capability(provider.as_ref(), Capability::KeyWrapping)?;
        }
        Ok(provider)
    }

    fn provider_with_capability(
        &self,
        provider_id: &str,
        capability: Capability,
    ) -> Result<Arc<dyn Provider>, FdoError> {
        let provider = self
            .state
            .provider_by_id(provider_id)
            .ok_or_else(|| FdoError::Failed(format!("provider '{provider_id}' not found")))?;
        require_capability(provider.as_ref(), capability)?;
        Ok(provider)
    }
}

fn password_operation_error(provider_id: &str, action: &str, error: ProviderError) -> FdoError {
    match error {
        ProviderError::NotSupported => {
            FdoError::NotSupported(format!("provider '{provider_id}' cannot {action}"))
        }
        _ => FdoError::Failed(format!(
            "could not {action} for provider '{provider_id}': {error}"
        )),
    }
}

#[interface(name = "org.rosec.Daemon")]
impl RosecManagement {
    fn status(&self, #[zbus(header)] header: Header<'_>) -> Result<DaemonStatus, FdoError> {
        log_dbus_caller("management", "Status", &header);
        let cache_size = self
            .state
            .cache
            .items
            .lock()
            .map(|items| items.len())
            .unwrap_or(0);

        Ok(DaemonStatus {
            cache_size: cache_size as u32,
        })
    }

    /// Rebuild the item cache from whatever the providers currently hold in memory.
    ///
    /// Triggers a background sync for every unlocked provider so that
    /// `on_sync_succeeded` callbacks (e.g. SSH key rebuild) fire even when the
    /// caller only asks for a cache refresh.  Uses `try_sync_provider` so
    /// concurrent in-flight syncs are skipped rather than serialised.
    async fn refresh(&self, #[zbus(header)] header: Header<'_>) -> Result<u32, FdoError> {
        log_dbus_caller("management", "Refresh", &header);

        self.state.sync_unlocked_providers().await;

        Ok(self.state.refresh_cache().await? as u32)
    }

    /// Pull fresh data from the remote server for a specific provider, then
    /// rebuild the item cache.
    ///
    /// Returns the number of items visible after the sync.
    /// Returns a D-Bus error if the provider is not found, is locked, or the
    /// network request fails.
    async fn sync_provider(
        &self,
        provider_id: &str,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<u32, FdoError> {
        log_dbus_caller("management", "SyncProvider", &header);
        self.state.sync_provider(provider_id).await
    }

    /// Return the full list of configured providers with kind and lock state.
    ///
    /// Lock state is derived from cached item metadata — an unlocked provider
    /// has at least one item without the locked flag set (or the cache is
    /// non-empty), while a locked provider has no accessible items.
    async fn provider_list(
        &self,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<Vec<ProviderListEntry>, FdoError> {
        log_dbus_caller("management", "ProviderList", &header);
        Ok(self
            .provider_status_entries(false)
            .await?
            .into_iter()
            .map(|(entry, _, _)| entry)
            .collect())
    }

    async fn provider_list_with_status(
        &self,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<Vec<(ProviderListEntry, String)>, FdoError> {
        log_dbus_caller("management", "ProviderListWithStatus", &header);
        Ok(self
            .provider_status_entries(false)
            .await?
            .into_iter()
            .map(|(entry, status, _)| (entry, status))
            .collect())
    }

    async fn provider_list_with_diagnostics(
        &self,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<Vec<(ProviderListEntry, String, String)>, FdoError> {
        log_dbus_caller("management", "ProviderListWithDiagnostics", &header);
        self.provider_status_entries(true).await
    }

    /// Return runtime classes by provider ID, with confirmed enrollment first.
    fn provider_classes(&self) -> std::collections::HashMap<String, Vec<String>> {
        self.state
            .providers_ordered()
            .iter()
            .map(|provider| {
                let mut classes = Vec::new();
                if matches!(provider_is_enrolled(provider.as_ref()), Ok(true)) {
                    classes.push(ProviderClass::Enrolled.as_str().to_owned());
                }
                classes.push(base_provider_class(provider.as_ref()).as_str().to_owned());
                (provider.id().to_owned(), classes)
            })
            .collect()
    }

    /// Return the credential fields required by a provider.
    ///
    /// The list always starts with the password field (`provider.password_field()`)
    /// followed by any additional fields declared by `provider.auth_fields()`.
    ///
    /// Each element is a tuple `(id, label, kind, placeholder, required)` where
    /// `kind` is one of `"text"`, `"password"`, or `"secret"`.
    /// Returns at least one element (the password field) if the provider is found.
    fn get_auth_fields(
        &self,
        provider_id: &str,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<Vec<AuthFieldInfo>, FdoError> {
        log_dbus_caller("management", "GetAuthFields", &header);

        let provider = match self.state.provider_by_id(provider_id) {
            Some(b) => b,
            None => {
                return Err(FdoError::Failed(format!(
                    "provider '{provider_id}' not found"
                )));
            }
        };

        let field_to_info = |f: &rosec_core::AuthField| AuthFieldInfo {
            id: f.id.to_string(),
            label: f.label.to_string(),
            kind: f.kind.to_string(),
            placeholder: f.placeholder.to_string(),
            required: f.required,
        };

        // Always emit the password field first, then any additional auth fields.
        let pw = provider.password_field();
        let mut fields = vec![field_to_info(&pw)];
        fields.extend(provider.auth_fields().iter().map(field_to_info));

        Ok(fields)
    }

    /// Return registration info for a provider that requires device/API-key registration.
    ///
    /// Returns `(instructions, fields)` where `fields` has the same element layout
    /// as `GetAuthFields`.  Returns a D-Bus error with message `"no_registration_required"`
    /// if the provider does not support registration.
    fn get_registration_info(
        &self,
        provider_id: &str,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(String, Vec<AuthFieldInfo>), FdoError> {
        log_dbus_caller("management", "GetRegistrationInfo", &header);

        let provider = match self.state.provider_by_id(provider_id) {
            Some(b) => b,
            None => {
                return Err(FdoError::Failed(format!(
                    "provider '{provider_id}' not found"
                )));
            }
        };

        let info = provider
            .registration_info()
            .ok_or_else(|| FdoError::Failed("no_registration_required".to_string()))?;

        let fields = info
            .fields
            .iter()
            .map(|f| AuthFieldInfo {
                id: f.id.to_string(),
                label: f.label.to_string(),
                kind: f.kind.to_string(),
                placeholder: f.placeholder.to_string(),
                required: f.required,
            })
            .collect();

        Ok((info.instructions.to_string(), fields))
    }

    /// Unlock all locked providers using credentials prompted on the caller's TTY.
    ///
    /// The caller opens `/dev/tty` and passes the file descriptor via D-Bus
    /// fd-passing (SCM_RIGHTS, type signature `h`).  `dbus-monitor` sees only
    /// the fd number — never any credential.  All prompting happens inside the
    /// daemon process via the received fd.
    ///
    /// Returns a list of `(provider_id, success, message)` tuples — one per
    /// provider that was locked at the time of the call.
    async fn unlock_with_tty(
        &self,
        tty_fd: OwnedFd,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<Vec<UnlockResultEntry>, FdoError> {
        log_dbus_caller("management", "UnlockWithTty", &header);

        self.tty_unlock(tty_fd, header, false).await
    }

    /// Use only local keys and fresh enrolled snapshots.
    async fn unlock_local_with_tty(
        &self,
        tty_fd: OwnedFd,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<Vec<UnlockResultEntry>, FdoError> {
        log_dbus_caller("management", "UnlockLocalWithTty", &header);
        self.tty_unlock(tty_fd, header, true).await
    }

    /// Unlock every locked provider, prompting in `rosec-prompt` dialogs.
    ///
    /// Same walk and same return as `UnlockWithTty`, but needs no controlling
    /// terminal — usable from keybindings and systemd units.
    async fn unlock_with_prompt(
        &self,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<Vec<UnlockResultEntry>, FdoError> {
        log_dbus_caller("management", "UnlockWithPrompt", &header);

        self.prompt_unlock(header, false).await
    }

    /// Render the local-only unlock prompt graphically.
    async fn unlock_local_with_prompt(
        &self,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<Vec<UnlockResultEntry>, FdoError> {
        log_dbus_caller("management", "UnlockLocalWithPrompt", &header);
        self.prompt_unlock(header, true).await
    }

    /// Authenticate a specific provider using credentials prompted on the caller's TTY.
    ///
    /// Like `UnlockWithTty` but targets a single provider by ID.  Used by
    /// `rosec provider auth` and `rosec provider add`.
    ///
    /// Credentials are prompted in-process on the fd received via fd-passing;
    /// they never appear in any D-Bus message payload.
    async fn auth_provider_with_tty(
        &self,
        provider_id: String,
        tty_fd: OwnedFd,
        force: bool,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(), FdoError> {
        log_dbus_caller("management", "AuthProviderWithTty", &header);

        use std::os::unix::io::AsRawFd as _;
        let raw: libc::c_int = unsafe { libc::dup(tty_fd.as_raw_fd()) };
        if raw < 0 {
            return Err(FdoError::Failed(format!(
                "dup(tty_fd) failed: {}",
                std::io::Error::last_os_error()
            )));
        }

        let (cancel_r, cancel_w) = make_cancel_pipe()?;

        let state = Arc::clone(&self.state);
        let handle = self.state.spawn_on_tokio(async move {
            let res = auth_provider_with_tty(state, raw, Some(cancel_r), &provider_id, force).await;
            unsafe {
                libc::close(raw);
                libc::close(cancel_r);
            }
            res
        });

        let conn = self.state.conn();
        let result = wait_for_task_or_peer_exit(
            handle,
            cancel_w,
            header.sender().map(|s| s.as_str().to_string()),
            &conn,
        )
        .await;

        match result {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(FdoError::Failed(format!(
                "auth_provider_with_tty error: {e}"
            ))),
            Err(e) => Err(e),
        }
    }

    /// Authenticate a provider by reading a password from a pipe fd.
    ///
    /// The caller creates a pipe, writes the password to the write end (then
    /// closes it), and passes the read end via D-Bus fd-passing (SCM_RIGHTS).
    /// The daemon reads the password from the pipe, wraps it in `Zeroizing`,
    /// and calls `auth_provider`.
    ///
    /// Use this for deliberate authentication with the provider's own password.
    /// PAM uses `UnlockPamFromPipe` for the Linux login password.
    ///
    /// **Security model**: The D-Bus session bus is per-user (kernel-enforced
    /// UID check on socket connect), so only processes running as the same
    /// user can call this method.  The password travels through a kernel pipe
    /// (SCM_RIGHTS fd-passing), never as a D-Bus message string payload,
    /// making it invisible to `dbus-monitor`.
    ///
    /// Returns `true` on success.  Returns a D-Bus error if the provider is not
    /// found, the password is wrong, or reading from the pipe fails.
    async fn auth_provider_from_pipe(
        &self,
        provider_id: String,
        pipe_fd: OwnedFd,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<bool, FdoError> {
        log_dbus_caller("management", "AuthProviderFromPipe", &header);

        let permit = credential_pipe_permit()?;
        let state = Arc::clone(&self.state);
        self.state
            .run_on_tokio(async move {
                let _permit = permit;
                let password = read_pipe_password(pipe_fd, "auth", PIPE_READ_TIMEOUT).await?;

                // Look up the password field ID for this provider.
                let provider = state.provider_by_id(&provider_id).ok_or_else(|| {
                    FdoError::Failed(format!("provider '{provider_id}' not found"))
                })?;
                let pw_field_id = provider.password_field().id.to_string();

                let mut fields = std::collections::HashMap::new();
                fields.insert(pw_field_id, password);

                state.auth_provider(&provider_id, fields).await?;
                Ok(true)
            })
            .await?
    }

    /// Report the management route and host slot independently of ProviderList.
    fn password_management(
        &self,
        provider_id: String,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<rosec_core::PasswordManagementStatus, FdoError> {
        log_dbus_caller("management", "PasswordManagement", &header);
        let provider = self
            .state
            .provider_by_id(&provider_id)
            .ok_or_else(|| FdoError::Failed(format!("provider '{provider_id}' not found")))?;
        if provider
            .capabilities()
            .contains(&rosec_core::Capability::KeyWrapping)
        {
            return Ok(("native".into(), Vec::new(), false));
        }
        if provider.capabilities().contains(&Capability::LoginPassword) {
            let slot = provider
                .login_password_slot()
                .map_err(local_password_error)?;
            return Ok((
                "login-password".into(),
                slot.into_iter().collect(),
                provider.has_login_password_snapshot(),
            ));
        }
        // The live database may no longer have a password factor. An old
        // wrapper can still be removed after fresh primary authentication.
        if provider.primary_unlock_is_local()
            && let Ok(Some(slot)) = provider.login_password_slot()
        {
            return Ok(("remove-login-password".into(), vec![slot], false));
        }
        Ok(("unsupported".into(), Vec::new(), false))
    }

    /// Run primary authentication and administer one host-managed slot.
    async fn configure_login_password(
        &self,
        provider_id: String,
        tty_fd: OwnedFd,
        label: String,
        remove_id: String,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<String, FdoError> {
        log_dbus_caller("management", "ConfigureLoginPassword", &header);
        if label.len() > 256 || remove_id.len() > 64 {
            return Err(FdoError::InvalidArgs(
                "Invalid password slot label or ID".into(),
            ));
        }
        let (cancel_r, cancel_w) = make_cancel_pipe()?;
        // SAFETY: make_cancel_pipe returns an owned descriptor.
        let cancel_r = unsafe { std::os::fd::OwnedFd::from_raw_fd(cancel_r) };
        let state = Arc::clone(&self.state);
        let handle = self.state.spawn_on_tokio(async move {
            let change = if remove_id.is_empty() {
                crate::unlock::CacheSlotChange::LoginPassword
            } else {
                crate::unlock::CacheSlotChange::Remove(remove_id)
            };
            configure_cache_slot_with_tty(
                state,
                tty_fd.as_raw_fd(),
                cancel_r.as_raw_fd(),
                &provider_id,
                label,
                change,
            )
            .await
        });
        let conn = self.state.conn();
        wait_for_task_or_peer_exit(
            handle,
            cancel_w,
            header.sender().map(|s| s.as_str().to_string()),
            &conn,
        )
        .await?
        .map_err(|error| FdoError::Failed(error.to_string()))
    }

    async fn enroll_cache_hardware(
        &self,
        provider_id: String,
        tty_fd: OwnedFd,
        secret_fd: OwnedFd,
        params: (String, Vec<u8>, Vec<u8>),
        #[zbus(header)] header: Header<'_>,
    ) -> Result<String, FdoError> {
        let (label, credential_id, salt) = params;
        let credential = rosec_core::HardwareCredential {
            credential_id,
            salt: salt
                .try_into()
                .map_err(|_| FdoError::InvalidArgs("expected 32-byte salt".into()))?,
        };
        credential.validate().map_err(local_password_error)?;
        if label.is_empty() || label.len() > 256 {
            return Err(FdoError::InvalidArgs("Invalid security key label".into()));
        }
        self.provider_with_capability(&provider_id, Capability::LoginPassword)?;
        self.provider_with_capability(&provider_id, Capability::OfflineCache)?;
        let permit = credential_pipe_permit()?;
        let (cancel_r, cancel_w) = make_cancel_pipe()?;
        // SAFETY: make_cancel_pipe transfers ownership of the descriptor.
        let cancel_r = unsafe { std::os::fd::OwnedFd::from_raw_fd(cancel_r) };
        let state = Arc::clone(&self.state);
        let handle = self.state.spawn_on_tokio(async move {
            let secret = {
                let _permit = permit;
                let bytes =
                    read_pipe_bytes(secret_fd, "hardware secret", PIPE_READ_TIMEOUT).await?;
                zeroize::Zeroizing::new(*hardware_secret(&bytes)?)
            };
            configure_cache_slot_with_tty(
                state,
                tty_fd.as_raw_fd(),
                cancel_r.as_raw_fd(),
                &provider_id,
                label,
                crate::unlock::CacheSlotChange::Hardware(secret, credential),
            )
            .await
        });
        wait_for_task_or_peer_exit(
            handle,
            cancel_w,
            header.sender().map(|s| s.as_str().to_string()),
            &self.state.conn(),
        )
        .await?
        .map_err(|error| FdoError::Failed(error.to_string()))
    }

    /// Consume a PAM credential through a strictly local provider path.
    async fn unlock_local_from_pipe(
        &self,
        provider_id: String,
        pipe_fd: OwnedFd,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<bool, FdoError> {
        log_dbus_caller("management", "UnlockLocalFromPipe", &header);
        self.unlock_pam_provider(provider_id, pipe_fd, false).await
    }

    /// Consume a PAM credential under the configured provider policy.
    async fn unlock_pam_from_pipe(
        &self,
        provider_id: String,
        pipe_fd: OwnedFd,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<bool, FdoError> {
        log_dbus_caller("management", "UnlockPamFromPipe", &header);
        self.unlock_pam_provider(provider_id, pipe_fd, true).await
    }

    /// Rewrap an enrolled login password through PAM, including while locked.
    async fn change_login_password_from_pipes(
        &self,
        provider_id: String,
        old_password_fd: OwnedFd,
        new_password_fd: OwnedFd,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(), FdoError> {
        log_dbus_caller("management", "ChangeLoginPasswordFromPipes", &header);
        let permit = credential_pipe_permit()?;
        let state = Arc::clone(&self.state);
        self.state
            .run_on_tokio(async move {
                let _permit = permit;
                let provider = state.provider_by_id(&provider_id).ok_or_else(|| {
                    FdoError::Failed(format!("provider '{provider_id}' not found"))
                })?;
                let native = supports_native_local_password(provider.as_ref());
                if native
                    && provider
                        .status()
                        .await
                        .map_err(local_password_error)?
                        .locked
                {
                    return Err(FdoError::Failed("Provider is locked".into()));
                }
                if !native
                    && (!provider.capabilities().contains(&Capability::LoginPassword)
                        || provider
                            .login_password_slot()
                            .map_err(local_password_error)?
                            .is_none())
                {
                    return Err(FdoError::NotSupported("No enrolled login password".into()));
                }
                let (old, new) = tokio::try_join!(
                    read_pipe_password(old_password_fd, "old login password", PIPE_READ_TIMEOUT),
                    read_pipe_password(new_password_fd, "new login password", PIPE_READ_TIMEOUT),
                )?;
                if !state.provider_is_current(&provider_id, &provider) {
                    return Err(FdoError::Failed(
                        "Provider was replaced during password change".into(),
                    ));
                }
                if native {
                    provider
                        .change_password(old, new)
                        .await
                        .map_err(local_password_error)
                } else {
                    state
                        .rotate_cached_login_password(
                            &provider,
                            old,
                            new,
                            crate::unlock::verify_linux_password,
                        )
                        .await
                }
            })
            .await?
    }

    /// Add a password (wrapping entry) to a local vault provider.
    ///
    /// The provider must be unlocked.  The new password wraps the same vault key
    /// that existing entries protect, enabling multi-password unlock.
    ///
    /// `password` is the raw password bytes (caller collects from the user).
    /// `label` is an optional human-readable name for the entry (e.g. "login",
    /// "pam", "backup").
    ///
    /// Returns the wrapping entry ID on success.
    ///
    /// # Security
    ///
    /// The incoming `Vec<u8>` is wrapped in `Zeroizing` at the D-Bus boundary
    /// so the password bytes are scrubbed on drop.
    async fn add_password(
        &self,
        provider_id: String,
        current_password: Vec<u8>,
        password: Vec<u8>,
        label: String,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<String, FdoError> {
        log_dbus_caller("management", "AddPassword", &header);

        // Wrap in Zeroizing at the D-Bus boundary so the password is scrubbed on drop.
        let password = zeroize::Zeroizing::new(password);
        let current_password = zeroize::Zeroizing::new(current_password);

        let provider = self.provider_with_capability(&provider_id, Capability::KeyWrapping)?;

        let label = if label.is_empty() {
            return Err(FdoError::Failed("password label cannot be empty".into()));
        } else {
            label
        };

        self.state
            .run_on_tokio(async move {
                provider
                    .add_password(&current_password, &password, label)
                    .await
                    .map_err(|e| {
                        password_operation_error(&provider_id, "add an unlock password", e)
                    })
            })
            .await?
    }

    /// Public credential handles and salts are needed before the vault is unlocked.
    async fn hardware_entries(
        &self,
        provider_id: String,
    ) -> Result<Vec<(String, Vec<u8>, Vec<u8>)>, FdoError> {
        Ok(self
            .hardware_entries_with_labels(provider_id)
            .await?
            .into_iter()
            .map(|(id, _, credential, salt)| (id, credential, salt))
            .collect())
    }

    async fn hardware_entries_with_labels(
        &self,
        provider_id: String,
    ) -> Result<Vec<(String, String, Vec<u8>, Vec<u8>)>, FdoError> {
        let provider = self.hardware_provider(&provider_id)?;
        self.state
            .run_on_tokio(async move {
                Ok(provider
                    .hardware_entries()
                    .await
                    .map_err(local_password_error)?
                    .into_iter()
                    .map(|(id, label, c)| (id, label, c.credential_id, c.salt.to_vec()))
                    .collect())
            })
            .await?
    }

    /// Management inventory excludes key material and retains suspended enrollments.
    async fn cache_hardware_enrollments(
        &self,
        provider_id: String,
    ) -> Result<Vec<(String, String, bool)>, FdoError> {
        let provider = self.provider_with_capability(&provider_id, Capability::LoginPassword)?;
        self.state
            .run_on_tokio(async move {
                provider
                    .cache_hardware_enrollments()
                    .await
                    .map_err(local_password_error)
            })
            .await?
    }

    async fn add_hardware_entry(
        &self,
        provider_id: String,
        current_fd: OwnedFd,
        secret_fd: OwnedFd,
        label: String,
        credential_id: Vec<u8>,
        salt: Vec<u8>,
    ) -> Result<String, FdoError> {
        let provider = self.provider_with_capability(&provider_id, Capability::KeyWrapping)?;
        let credential = rosec_core::HardwareCredential {
            credential_id,
            salt: salt
                .try_into()
                .map_err(|_| FdoError::InvalidArgs("expected 32-byte salt".into()))?,
        };
        credential.validate().map_err(local_password_error)?;
        if label.len() > 256 {
            return Err(FdoError::InvalidArgs("label too long".into()));
        }
        let permit = credential_pipe_permit()?;
        self.state
            .run_on_tokio(async move {
                let _permit = permit;
                let (current, secret) = tokio::try_join!(
                    read_pipe_bytes(current_fd, "current password", PIPE_READ_TIMEOUT),
                    read_pipe_bytes(secret_fd, "hardware secret", PIPE_READ_TIMEOUT)
                )?;
                provider
                    .add_hardware_entry(&current, hardware_secret(&secret)?, label, credential)
                    .await
                    .map_err(local_password_error)
            })
            .await?
    }

    async fn unlock_hardware_entry(
        &self,
        provider_id: String,
        entry: String,
        secret_fd: OwnedFd,
    ) -> Result<(), FdoError> {
        let provider = self.hardware_provider(&provider_id)?;
        let state = Arc::clone(&self.state);
        let permit = credential_pipe_permit()?;
        self.state
            .run_on_tokio(async move {
                let _permit = permit;
                let secret =
                    read_pipe_bytes(secret_fd, "hardware secret", PIPE_READ_TIMEOUT).await?;
                provider
                    .unlock_hardware_entry(&entry, hardware_secret(&secret)?)
                    .await
                    .map_err(local_password_error)?;
                state
                    .finish_local_unlock(&provider_id, &provider, false)
                    .await
            })
            .await?
    }

    /// Remove a password (wrapping entry) from a local vault provider by entry ID.
    ///
    /// The provider must be unlocked and must have at least 2 wrapping entries
    /// (the last entry cannot be removed).
    async fn remove_password(
        &self,
        provider_id: String,
        current_password: Vec<u8>,
        entry_id: String,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(), FdoError> {
        log_dbus_caller("management", "RemovePassword", &header);
        let current_password = zeroize::Zeroizing::new(current_password);

        let provider = self.provider_with_capability(&provider_id, Capability::KeyWrapping)?;

        self.state
            .run_on_tokio(async move {
                provider
                    .remove_password(&current_password, &entry_id)
                    .await
                    .map_err(|e| {
                        password_operation_error(&provider_id, "remove an unlock password", e)
                    })
            })
            .await?
    }

    /// Remove a native wrapping entry using a recovery password passed by pipe.
    async fn remove_password_from_pipe(
        &self,
        provider_id: String,
        current_fd: OwnedFd,
        entry_id: String,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(), FdoError> {
        log_dbus_caller("management", "RemovePasswordFromPipe", &header);
        let provider = self.provider_with_capability(&provider_id, Capability::KeyWrapping)?;
        let permit = credential_pipe_permit()?;
        self.state
            .run_on_tokio(async move {
                let _permit = permit;
                let current = read_pipe_bytes(current_fd, "current", PIPE_READ_TIMEOUT).await?;
                provider
                    .remove_password(&current, &entry_id)
                    .await
                    .map_err(|error| {
                        password_operation_error(&provider_id, "remove an unlock password", error)
                    })
            })
            .await?
    }

    /// List all wrapping entries (passwords) for a local vault provider.
    ///
    /// Returns `Vec<(entry_id, label)>` where `label` is empty if none was set.
    /// The provider must be unlocked.
    async fn list_passwords(
        &self,
        provider_id: String,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<Vec<PasswordEntry>, FdoError> {
        log_dbus_caller("management", "ListPasswords", &header);

        let provider = self.provider_with_capability(&provider_id, Capability::KeyWrapping)?;

        let entries =
            self.state
                .run_on_tokio(async move {
                    provider.list_passwords().await.map_err(|e| {
                        password_operation_error(&provider_id, "list unlock passwords", e)
                    })
                })
                .await??;

        Ok(entries
            .into_iter()
            .map(|(id, label)| PasswordEntry {
                id,
                label: label.unwrap_or_default(),
            })
            .collect())
    }

    /// Cancel an active prompt subprocess by its D-Bus object path.
    ///
    /// Used by the `rosec` CLI (and other clients) to cleanly cancel a running
    /// `rosec-prompt` child when the user presses Ctrl+C.  After killing the
    /// child, cancellation emits `Completed(true, "")` before removing the object.
    ///
    /// Returns `true` if a matching prompt was found and cancelled, `false` if
    /// the path was not in the active-prompt registry (already completed or invalid).
    fn cancel_prompt(
        &self,
        prompt_path: zbus::ObjectPath<'_>,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<bool, FdoError> {
        log_dbus_caller("management", "CancelPrompt", &header);
        if !self.state.prompts.contains_path(prompt_path.as_str()) {
            return Ok(false);
        }
        let owner = crate::session::SessionOwner::from_request(conn, &header)
            .map_err(|e| FdoError::AccessDenied(e.to_string()))?;
        self.state.prompts.authorize(prompt_path.as_str(), &owner)?;
        Ok(self.state.cancel_prompt(prompt_path.as_str()))
    }

    /// Change the unlock password for a provider.
    ///
    /// The caller creates two pipes:
    /// - `old_password_fd`: write end has the current password, read end passed here
    /// - `new_password_fd`: write end has the new password, read end passed here
    ///
    /// Both fds are passed via D-Bus fd-passing (SCM_RIGHTS, type signature `h`).
    /// `dbus-monitor` sees only fd numbers — never any credential.
    ///
    /// Requires `Capability::PasswordChange`. Returns a D-Bus error if the old
    /// password is wrong or the provider is locked.
    async fn change_provider_password(
        &self,
        provider_id: String,
        old_password_fd: OwnedFd,
        new_password_fd: OwnedFd,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(), FdoError> {
        log_dbus_caller("management", "ChangeProviderPassword", &header);

        let provider = self.provider_with_capability(&provider_id, Capability::PasswordChange)?;
        let permit = credential_pipe_permit()?;
        self.state
            .run_on_tokio(async move {
                let _permit = permit;
                let (old_password, new_password) = tokio::try_join!(
                    read_pipe_password(old_password_fd, "old", PIPE_READ_TIMEOUT),
                    read_pipe_password(new_password_fd, "new", PIPE_READ_TIMEOUT),
                )?;

                provider
                    .change_password(old_password, new_password)
                    .await
                    .map_err(|e| {
                        password_operation_error(&provider_id, "change the unlock password", e)
                    })
            })
            .await?
    }
}

fn base_provider_class(provider: &dyn Provider) -> ProviderClass {
    if supports_native_local_password(provider) {
        ProviderClass::NativeVault
    } else if provider.primary_unlock_is_local() {
        ProviderClass::Local
    } else {
        ProviderClass::Remote
    }
}

fn provider_is_enrolled(provider: &dyn Provider) -> Result<bool, ProviderError> {
    use rosec_core::LoginPasswordRecovery;
    // An owner can still record an enrollment after the wrapper disappears.
    // Only verified absence permits PAM to try the primary credential.
    match provider.login_password_recovery() {
        Ok(LoginPasswordRecovery::Enrolled(_)) => {
            rosec_core::require(provider, Capability::LoginPassword)?;
            Ok(true)
        }
        Ok(LoginPasswordRecovery::UnknownSuspended) => Err(ProviderError::LocalUnlockSuspended),
        Ok(LoginPasswordRecovery::None) => Ok(false),
        Err(ProviderError::NotSupported)
            if !provider.capabilities().contains(&Capability::LoginPassword) =>
        {
            Ok(false)
        }
        Err(error) => Err(error),
    }
}

pub(crate) fn supports_native_local_password(provider: &dyn rosec_core::Provider) -> bool {
    provider.kind() == "local"
        && provider
            .capabilities()
            .contains(&rosec_core::Capability::KeyWrapping)
}

fn local_password_error(error: rosec_core::ProviderError) -> FdoError {
    FdoError::Failed(error.to_string())
}

const PIPE_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
const MAX_PASSWORD_BYTES: usize = 4096;
static CREDENTIAL_PIPE_REQUESTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(32);

fn credential_pipe_permit() -> Result<tokio::sync::SemaphorePermit<'static>, FdoError> {
    CREDENTIAL_PIPE_REQUESTS.try_acquire().map_err(|_| {
        FdoError::LimitsExceeded("too many concurrent credential pipe requests".into())
    })
}

/// Reopen the pipe via procfs to acquire an independent file description.
/// Setting O_NONBLOCK on a dup would let the sender unset it again.
fn nonblocking_pipe(fd: OwnedFd) -> std::io::Result<std::fs::File> {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::fs::{FileTypeExt as _, OpenOptionsExt as _};

    let file = std::fs::File::from(std::os::fd::OwnedFd::from(fd));
    let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
    if flags < 0 {
        return Err(std::io::Error::last_os_error());
    }
    if flags & (libc::O_ACCMODE | libc::O_PATH) != libc::O_RDONLY
        || !file.metadata()?.file_type().is_fifo()
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "expected a read-only pipe descriptor",
        ));
    }
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(format!("/proc/self/fd/{}", file.as_raw_fd()))
}

async fn read_pipe_password(
    fd: OwnedFd,
    name: &str,
    timeout: std::time::Duration,
) -> Result<zeroize::Zeroizing<String>, FdoError> {
    let bytes = read_pipe_bytes(fd, name, timeout).await?;
    let bytes = bytes.as_slice();
    let bytes = bytes.strip_suffix(&[0]).unwrap_or(bytes);
    let bytes = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    if bytes.is_empty() {
        return Err(FdoError::Failed(format!("{name} password is empty")));
    }
    let password = std::str::from_utf8(bytes)
        .map_err(|_| FdoError::Failed(format!("{name} password is not valid UTF-8")))?;
    Ok(zeroize::Zeroizing::new(password.to_owned()))
}

fn hardware_secret(bytes: &[u8]) -> Result<&[u8; 32], FdoError> {
    bytes
        .try_into()
        .map_err(|_| FdoError::InvalidArgs("expected 32-byte hardware secret".into()))
}

async fn read_pipe_bytes(
    fd: OwnedFd,
    name: &str,
    timeout: std::time::Duration,
) -> Result<zeroize::Zeroizing<Vec<u8>>, FdoError> {
    use std::io::Read as _;

    let read_error = |e| FdoError::Failed(format!("read from {name} pipe failed: {e}"));
    let file = nonblocking_pipe(fd).map_err(read_error)?;
    // SAFETY: AsyncFd owns the file and its descriptor is stable until drop.
    let pipe = unsafe { tokio::io::unix::AsyncFd::register(file) }
        .map_err(|e| FdoError::Failed(format!("register {name} password pipe: {e}")))?;
    let mut buf = zeroize::Zeroizing::new(vec![0u8; MAX_PASSWORD_BYTES + 1]);
    let count = tokio::time::timeout(timeout, async {
        let mut used = 0;
        loop {
            let mut ready = pipe.readable().await.map_err(read_error)?;
            match ready.try_io(|inner| inner.get_ref().read(&mut buf[used..])) {
                Ok(Ok(0)) => return Ok(used),
                Ok(Ok(count)) => {
                    used += count;
                    if used > MAX_PASSWORD_BYTES {
                        return Err(FdoError::LimitsExceeded(format!(
                            "{name} password pipe exceeds {MAX_PASSWORD_BYTES} bytes"
                        )));
                    }
                }
                Ok(Err(e)) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Ok(Err(e)) => return Err(read_error(e)),
                Err(_) => continue,
            }
        }
    })
    .await
    .map_err(|_| FdoError::Failed(format!("{name} password pipe read timed out")))??;

    buf.truncate(count);
    Ok(buf)
}

/// Create a `(read_fd, write_fd)` pipe used to signal cancellation.
///
/// The read end is passed into the auth task where `read_hidden()` polls it
/// alongside the tty fd.  Closing (or writing to) the write end causes the
/// `poll()` inside `read_hidden()` to return `POLLHUP`/`POLLIN` and the
/// blocking read is abandoned cleanly.
///
/// Both fds are set close-on-exec to prevent leaking into child processes.
fn make_cancel_pipe() -> Result<(libc::c_int, libc::c_int), FdoError> {
    let mut fds: [libc::c_int; 2] = [-1, -1];
    // SAFETY: fds is a valid two-element array; pipe2 fills [read, write].
    let ret = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
    if ret < 0 {
        return Err(FdoError::Failed(format!(
            "pipe2 failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok((fds[0], fds[1]))
}

/// Race `task_handle` against a D-Bus `NameOwnerChanged` watch for `peer_name`.
///
/// If the task completes first, the cancel write-fd is closed (no-op for the
/// task which already finished) and the task result is returned.
///
/// If the peer disappears (client exited) before the task finishes:
///   1. The cancel write-fd is closed; this causes `POLLHUP` on the read end,
///      unblocking any `poll()` inside `read_hidden()`.
///   2. The task handle is aborted so Tokio drops it promptly.
///   3. An `FdoError::Failed("peer disconnected")` is returned.
///
/// If no `peer_name` is available (e.g. the message had no sender), the task
/// is awaited without any peer-disconnect supervision.
async fn wait_for_task_or_peer_exit<T: Send + 'static>(
    task_handle: tokio::task::JoinHandle<T>,
    cancel_write_fd: libc::c_int,
    peer_name: Option<String>,
    conn: &zbus::Connection,
) -> Result<T, FdoError> {
    // RAII wrapper: close the write end of the cancel pipe when this guard is
    // dropped, regardless of which branch of the select! wins.  Closing the
    // write end is a no-op (EBADF) if the task already finished and we close
    // it normally — libc::close on an already-closed fd returns an error we
    // intentionally ignore.
    struct CancelPipeGuard(libc::c_int);
    impl Drop for CancelPipeGuard {
        fn drop(&mut self) {
            if self.0 >= 0 {
                unsafe { libc::close(self.0) };
            }
        }
    }
    let _guard = CancelPipeGuard(cancel_write_fd);

    let Some(peer) = peer_name else {
        // No peer name — just await the task.
        return task_handle
            .await
            .map_err(|e| FdoError::Failed(format!("tokio task panicked: {e}")));
    };

    // Subscribe to NameOwnerChanged for the caller's unique name.  When the
    // new-owner field is empty the name has been released (process exited).
    let dbus_proxy = match zbus::fdo::DBusProxy::new(conn).await {
        Ok(p) => p,
        Err(_) => {
            // Can't set up the watch — fall back to plain await.
            return task_handle
                .await
                .map_err(|e| FdoError::Failed(format!("tokio task panicked: {e}")));
        }
    };
    let mut noc_stream = match dbus_proxy.receive_name_owner_changed().await {
        Ok(s) => s,
        Err(_) => {
            return task_handle
                .await
                .map_err(|e| FdoError::Failed(format!("tokio task panicked: {e}")));
        }
    };

    // Pin the task handle so we can poll it without consuming it, enabling us
    // to call abort() on the abort handle if the peer disconnects.
    let abort_handle = task_handle.abort_handle();
    tokio::pin!(task_handle);

    tokio::select! {
        // Task finished normally.
        join_result = &mut task_handle => {
            join_result.map_err(|e| FdoError::Failed(format!("tokio task panicked: {e}")))
        }
        // Watch NameOwnerChanged for this peer.
        _ = async {
            loop {
                let Some(signal) = noc_stream.next().await else { break };
                let args = match signal.args() {
                    Ok(a) => a,
                    Err(_) => continue,
                };
                // new_owner is empty when the name is released.
                if args.name.as_str() == peer && args.new_owner.as_deref().unwrap_or("").is_empty() {
                    break;
                }
            }
        } => {
            // Peer disconnected.
            // 1. Abort the Tokio task (drops the async future and its
            //    spawn_blocking continuations as soon as the blocking thread
            //    yields or finishes).
            abort_handle.abort();
            // 2. The _guard Drop (below) will close cancel_write_fd, which
            //    triggers POLLHUP on the read end inside read_hidden() so the
            //    spawn_blocking thread exits without waiting for user input.
            Err(FdoError::Failed("peer disconnected — TTY auth cancelled".to_string()))
        }
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, zbus::Type)]
pub struct DaemonStatus {
    pub cache_size: u32,
}

/// A provider list entry returned by `ProviderList`.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, zbus::Type)]
pub struct ProviderListEntry {
    pub id: String,
    pub name: String,
    /// The provider type string (e.g. `"bitwarden-pm"`, `"bitwarden-sm"`).
    pub kind: String,
    pub locked: bool,
    /// True when in-memory data has not been confirmed against the remote
    /// (offline unlock or failed sync). Data-quality signal.
    pub cached: bool,
    /// Whether offline caching is active for this provider (both
    /// `Capability::OfflineCache` declared and host config enabled).
    pub offline_cache: bool,
    /// When the cache file was last written to disk (epoch seconds, 0 = never).
    pub last_cache_write: u64,
    /// When this provider last synced successfully (epoch seconds, 0 = never).
    pub last_sync: u64,
    /// Capabilities declared by this provider (e.g. `["Sync", "Write", "Ssh"]`).
    pub capabilities: Vec<String>,
}

/// A single auth-field descriptor returned by `GetAuthFields`.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, zbus::Type)]
pub struct AuthFieldInfo {
    pub id: String,
    pub label: String,
    /// One of "text", "password", or "secret".
    pub kind: String,
    pub placeholder: String,
    pub required: bool,
}

/// Result entry returned by `UnlockWithTty`.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, zbus::Type)]
pub struct UnlockResultEntry {
    pub provider_id: String,
    pub success: bool,
    /// Human-readable status message (e.g. "unlocked", "wrong password").
    pub message: String,
}

/// A wrapping entry (password) descriptor returned by `ListPasswords`.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, zbus::Type)]
pub struct PasswordEntry {
    /// Unique entry ID (UUID).
    pub id: String,
    /// Human-readable label (empty if none was set).
    pub label: String,
}

#[cfg(test)]
mod credential_pipe_tests {
    use super::*;
    use std::io::Write as _;
    use std::time::Duration;

    #[tokio::test]
    async fn completed_pipe_preserves_password_protocol() {
        let (read, mut write) = std::io::pipe().unwrap();
        write.write_all(b"fixture\n\0").unwrap();
        drop(write);
        let read = OwnedFd::from(std::os::fd::OwnedFd::from(read));
        let password = read_pipe_password(read, "fixture", Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(password.as_str(), "fixture");
    }

    #[tokio::test]
    async fn timeout_cancels_pending_pipe_read() {
        // A concurrent fork inherits read descriptors until exec, even with
        // close-on-exec. Isolate this test so BrokenPipe checks only our reader.
        const CHILD: &str = "ROSEC_CREDENTIAL_PIPE_TEST_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "daemon::management::credential_pipe_tests::timeout_cancels_pending_pipe_read",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .status()
                .unwrap();
            assert!(status.success());
            return;
        }
        let (read, mut write) = std::io::pipe().unwrap();
        let read = OwnedFd::from(std::os::fd::OwnedFd::from(read));
        let error = read_pipe_password(read, "fixture", Duration::from_millis(20))
            .await
            .unwrap_err();
        assert!(error.to_string().contains("timed out"));
        assert_eq!(
            write.write_all(b"x").unwrap_err().kind(),
            std::io::ErrorKind::BrokenPipe
        );
    }

    #[tokio::test]
    async fn oversized_credentials_fail_with_a_limit_error() {
        let (read, mut write) = std::io::pipe().unwrap();
        let writer = std::thread::spawn(move || write.write_all(&[b'a'; MAX_PASSWORD_BYTES + 1]));
        let read = OwnedFd::from(std::os::fd::OwnedFd::from(read));
        let result = read_pipe_password(read, "fixture", Duration::from_secs(1)).await;
        writer.join().unwrap().unwrap();
        assert!(matches!(result, Err(FdoError::LimitsExceeded(_))));
    }
}
