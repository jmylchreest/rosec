//! Graphical hardware unlock. Only the protocol parameters go in the request
//! file. The PIN, prompt replies and derived secret travel through private pipes.
use super::*;
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;
use tokio::process::{Child, Command as AsyncCommand};

#[derive(Debug)]
pub(super) struct Cancelled;
impl std::fmt::Display for Cancelled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Unlock cancelled")
    }
}
impl std::error::Error for Cancelled {}

async fn window(mut request: Value) -> Result<Child> {
    ensure!(
        crate::totp::has_display(),
        "graphical unlock requires a display"
    );
    request["theme"] = serde_json::to_value(crate::load_config()?.prompt.theme)?;
    let path = rosec_core::prompt::resolve_sibling_binary("rosec-prompt")
        .unwrap_or_else(|| "/usr/bin/rosec-prompt".into());
    let mut child = AsyncCommand::new(path)
        .kill_on_drop(true)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .context("open rosec-prompt")?;
    child
        .stdin
        .take()
        .context("missing prompt input")?
        .write_all(&serde_json::to_vec(&request)?)
        .await?;
    Ok(child)
}

async fn response(request: Value, field: &str) -> Result<Zeroizing<String>> {
    let output = window(request).await?.wait_with_output().await?;
    let bytes = Zeroizing::new(output.stdout);
    if output.status.code() == Some(1) || (output.status.success() && bytes.is_empty()) {
        return Err(Cancelled.into());
    }
    ensure!(
        output.status.success(),
        "rosec-prompt exited with {}",
        output.status
    );
    let mut fields: std::collections::HashMap<String, String> = serde_json::from_slice(&bytes)?;
    fields
        .remove(field)
        .map(Zeroizing::new)
        .context("missing prompt response")
}

pub(super) async fn select(title: &str, labels: &[String]) -> Result<usize> {
    let options: Vec<_> = labels
        .iter()
        .enumerate()
        .map(|(i, label)| json!({"id":i.to_string(),"primary":label}))
        .collect();
    let reply = response(
        json!({"title":title,"select":{"options":options}}),
        "selected",
    )
    .await?;
    let index = reply.parse::<usize>()?;
    ensure!(index < labels.len(), "invalid prompt selection");
    Ok(index)
}

pub(super) async fn assertion(
    title: &str,
    device: &Path,
    request: &str,
) -> Result<Zeroizing<Vec<u8>>> {
    let pin = response(json!({"title":title,"fields":[{"id":"pin","label":"Security key PIN","kind":"password"}],"confirm_label":"Continue"}),"pin").await?;
    ensure!(
        (4..=63).contains(&pin.len()) && !pin.contains(['\n', '\r', '\0']),
        "invalid security key PIN length or characters"
    );

    // libfido2 reads the CTAP request from -i. In a new session its
    // readpassphrase() uses stdin (no controlling terminal), keeping the PIN
    // out of argv, the environment, and the filesystem.
    let mut input = tempfile::NamedTempFile::new()?;
    input.write_all(request.as_bytes())?;
    let mut cmd = AsyncCommand::new("/usr/bin/fido2-assert");
    cmd.args(["-G", "-h", "-p", "-v", "-i"])
        .arg(input.path())
        .arg(device)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    // SAFETY: setsid is async-signal-safe and touches no Rust state after fork.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() < 0 {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(())
            }
        });
    }
    let wait = window(json!({"title":title, "message":"Touch your security key to unlock.", "wait_for_touch":true,"confirm_mode":true})).await?;
    run_with_pin(cmd, wait, pin).await
}

async fn run_with_pin(
    mut cmd: AsyncCommand,
    mut wait: Child,
    pin: Zeroizing<String>,
) -> Result<Zeroizing<Vec<u8>>> {
    let mut child = cmd.spawn().context("start FIDO2 assertion")?;
    let mut stdin = child.stdin.take().context("missing PIN pipe")?;
    stdin.write_all(pin.as_bytes()).await?;
    stdin.write_all(b"\n").await?;
    drop(stdin);
    drop(pin);
    tokio::select! {
        biased;
        status = wait.wait() => {
            let status = status?;
            // Closing the window normally or pressing Cancel dismisses the operation.
            ensure!(status.success() || status.code() == Some(1), "rosec-prompt exited with {status}");
            Err(Cancelled.into())
        }
        result = child.wait_with_output() => {
            let output = result?;
            let bytes = Zeroizing::new(output.stdout);
            let _ = wait.kill().await;
            ensure!(output.status.success(), "Security key assertion failed: {}", String::from_utf8_lossy(&output.stderr).trim());
            Ok(bytes)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn touch_completion_receives_pin_only_through_stdin() {
        let mut cmd = AsyncCommand::new("/bin/cat");
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true);
        let wait = AsyncCommand::new("/bin/sleep")
            .arg("20")
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let result = run_with_pin(cmd, wait, Zeroizing::new("fixture".into()))
            .await
            .unwrap();
        assert_eq!(&result[..], b"fixture\n");
    }

    #[tokio::test]
    async fn touch_window_error_is_reported_to_the_caller() {
        let mut cmd = AsyncCommand::new("/bin/sleep");
        cmd.arg("20").stdin(Stdio::piped()).kill_on_drop(true);
        let wait = AsyncCommand::new("/bin/sh")
            .args(["-c", "exit 2"])
            .spawn()
            .unwrap();
        let error = run_with_pin(cmd, wait, Zeroizing::new("fixture".into()))
            .await
            .unwrap_err();
        assert!(error.to_string().contains("rosec-prompt exited"));
        assert!(!error.is::<Cancelled>());
    }

    #[tokio::test]
    async fn cancelling_touch_window_stops_pending_assertion() {
        let mut cmd = AsyncCommand::new("/bin/sleep");
        cmd.arg("20")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true);
        let wait = AsyncCommand::new("/bin/false").spawn().unwrap();
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            run_with_pin(cmd, wait, Zeroizing::new("fixture".into())),
        )
        .await
        .unwrap();
        assert!(result.unwrap_err().is::<Cancelled>());
    }
}
