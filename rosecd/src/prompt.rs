//! Shared confirmation and account-selection prompts for SSH and passkeys.

use rosec_core::config::{PromptConfig, SandboxConfig};
use rosec_core::prompt::{self, PROMPT_RESPONSE_TIMEOUT};
use serde_json::Value;
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _};
use tokio::time::{Instant, timeout_at};
use tracing::warn;
use zeroize::Zeroizing;

pub(crate) struct DaemonPrompt {
    conn: Option<zbus::Connection>,
    program: String,
    builtin: bool,
    sandbox: SandboxConfig,
    theme: Value,
}

impl DaemonPrompt {
    pub(crate) fn from_config(
        config: &PromptConfig,
        sandbox: SandboxConfig,
        conn: Option<zbus::Connection>,
    ) -> Option<Self> {
        let (program, builtin) = prompt::resolve_program(config)?;
        Some(Self {
            conn,
            program,
            builtin,
            sandbox,
            theme: serde_json::to_value(&config.theme).unwrap_or_default(),
        })
    }

    pub(crate) async fn confirm_request(&self, request: Value) -> bool {
        let Some(response) = self.run(request, true).await else {
            return false;
        };
        // Built-in confirmation emits an empty JSON object. Custom confirmation
        // helpers signal approval with their exit status alone.
        !self.builtin
            || serde_json::from_slice::<serde_json::Map<String, Value>>(&response)
                .is_ok_and(|fields| fields.is_empty())
    }

    pub(crate) async fn reply(&self, request: Value) -> Option<Zeroizing<Vec<u8>>> {
        self.run(request, false).await
    }

    async fn run(&self, mut request: Value, confirmation: bool) -> Option<Zeroizing<Vec<u8>>> {
        let deadline = Instant::now() + PROMPT_RESPONSE_TIMEOUT;
        request["theme"] = self.theme.clone();
        let result = timeout_at(deadline, self.invoke(&request, deadline, confirmation)).await;
        match result {
            Ok(Ok(reply)) => Some(reply),
            Ok(Err(error)) => {
                warn!(%error, "prompt failed or was dismissed");
                None
            }
            Err(_) => {
                warn!("prompt timed out");
                None
            }
        }
    }

    async fn invoke(
        &self,
        request: &Value,
        deadline: Instant,
        confirmation: bool,
    ) -> std::io::Result<Zeroizing<Vec<u8>>> {
        use std::io::Error;

        let target = rosec_secret_service::prompt_env::resolve_prompt_target(self.conn.as_ref())
            .await
            .ok_or_else(|| Error::other("no display or TTY for prompt"))?;
        let mut command = tokio::process::Command::from(target.command(
            &self.program,
            self.builtin,
            &self.sandbox,
        )?);
        let channel = prompt::prepare_response_channel(command.as_std_mut(), self.builtin)?;
        let mut child = command.kill_on_drop(true).spawn()?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| Error::other("missing prompt stdout"))?;
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| Error::other("missing prompt stdin"))?;
        let wait = async move {
            stdin.write_all(&serde_json::to_vec(request)?).await?;
            drop(stdin);
            if child.wait().await?.success() {
                Ok(())
            } else {
                Err(Error::other("prompt cancelled"))
            }
        };
        if let Some((reader, writer)) = channel {
            drop(writer);
            // Older built-in helpers emit the same acknowledgement on stdout.
            let responses = prompt::read_response_channels(
                reader,
                std::fs::File::from(stdout.into_owned_fd()?),
            )?;
            wait.await?;
            return tokio::task::spawn_blocking(move || {
                responses.read(deadline.saturating_duration_since(Instant::now()))
            })
            .await?;
        }
        if confirmation {
            // Keep stdout piped for custom helpers. A descendant retaining the
            // pipe must not hold up the parent's exit-status acknowledgement.
            let mut output = stdout;
            let mut sink = tokio::io::sink();
            tokio::pin!(wait);
            tokio::select! {
                status = &mut wait => status?,
                _ = tokio::io::copy(&mut output, &mut sink) => wait.await?,
            }
            return Ok(Zeroizing::new(Vec::new()));
        }

        let read_selection = async move {
            let mut reply = Zeroizing::new(Vec::new());
            let mut reader = tokio::io::BufReader::new(
                stdout.take(prompt::MAX_PROMPT_RESPONSE_BYTES as u64 + 1),
            );
            reader.read_until(b'\n', &mut reply).await?;
            if reply.len() > prompt::MAX_PROMPT_RESPONSE_BYTES {
                return Err(Error::other("prompt reply exceeded the maximum size"));
            }
            Ok(reply)
        };
        let ((), reply) = tokio::try_join!(wait, read_selection)?;
        Ok(reply)
    }
}

#[cfg(test)]
pub(crate) fn run_with_test_display(name: &str) -> bool {
    if std::env::var_os("ROSEC_TEST_CONFIRM_CHILD").is_some() {
        return false;
    }
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", name])
        .env("ROSEC_TEST_CONFIRM_CHILD", "1")
        .env("DISPLAY", ":test")
        .status()
        .unwrap();
    assert!(status.success());
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use rosec_uhid::ctap2::engine::{ConfirmAction, UserGesture};
    use std::os::unix::fs::PermissionsExt;

    #[tokio::test]
    async fn headless_ssh_and_passkey_requests_deny_without_spawning() {
        if std::env::var_os("ROSEC_HEADLESS_TEST").is_none() {
            let status = std::process::Command::new("setsid")
                .arg("--wait")
                .arg(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "prompt::tests::headless_ssh_and_passkey_requests_deny_without_spawning",
                ])
                .env("ROSEC_HEADLESS_TEST", "1")
                .env_remove("DISPLAY")
                .env_remove("WAYLAND_DISPLAY")
                .status()
                .unwrap();
            assert!(status.success());
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let helper = dir.path().join("helper");
        std::fs::write(&helper, "#!/bin/sh\ntouch \"$0.ran\"\n").unwrap();
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o700)).unwrap();
        let config = PromptConfig {
            backend: helper.to_str().unwrap().into(),
            ..Default::default()
        };
        let prompt = DaemonPrompt::from_config(&config, Default::default(), None).unwrap();
        assert!(!crate::ssh::confirm_sign(&prompt, "fixture", "fixture").await);
        assert!(
            !prompt
                .confirm(ConfirmAction::Authenticate, "example.org", "fixture")
                .await
        );
        assert!(!helper.with_extension("ran").exists());
    }

    #[tokio::test]
    async fn builtin_confirmation_requires_an_explicit_acknowledgement_and_success() {
        if run_with_test_display(
            "prompt::tests::builtin_confirmation_requires_an_explicit_acknowledgement_and_success",
        ) {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let helper = dir.path().join("prompt");
        let prompt = DaemonPrompt {
            conn: None,
            program: helper.to_string_lossy().into_owned(),
            builtin: true,
            sandbox: Default::default(),
            theme: Value::Null,
        };
        for (script, approved) in [
            ("exit 0", false),
            ("echo '{}' >&3", true),
            ("echo '{}'", true),
            ("echo invalid >&3", false),
            ("echo '[]' >&3", false),
            ("echo '{\"cancelled\":true}' >&3", false),
            ("echo '{}' >&3; exit 1", false),
        ] {
            std::fs::write(&helper, format!("#!/bin/sh\ncat >/dev/null\n{script}\n")).unwrap();
            std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o700)).unwrap();
            assert_eq!(
                crate::ssh::confirm_sign(&prompt, "fingerprint", "key").await,
                approved,
                "{script}"
            );
            assert_eq!(
                prompt
                    .confirm(ConfirmAction::Authenticate, "example.org", "alice")
                    .await,
                approved,
                "{script}"
            );
        }
    }
}
