use std::os::unix::process::CommandExt as _;
use std::process::{Command, Stdio};

#[test]
fn prompt_and_screenshot_helper_fail_closed_without_private_channel() {
    let prompt = env!("CARGO_BIN_EXE_rosec-prompt");
    for args in [Vec::<&str>::new(), vec!["--screenshot-helper"]] {
        let mut command = Command::new(prompt);
        command
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env(rosec_core::prompt::PROMPT_RESPONSE_ENV, "3");
        // SAFETY: close is async-signal-safe and ensures the child has no
        // inherited response capability, regardless of the test runner.
        unsafe {
            command.pre_exec(|| {
                libc::close(rosec_core::prompt::PROMPT_RESPONSE_FD);
                Ok(())
            });
        }

        let output = command.output().unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
    }
}
