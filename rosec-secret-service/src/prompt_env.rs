//! Resolve interactive prompt destinations at request time.
use rosec_core::config::{PromptConfig, SandboxConfig};
use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};

pub(crate) struct PromptEnv {
    pub cfg: PromptConfig,
    pub launch: Option<(String, bool, PromptTarget)>,
}

pub struct PromptTarget(Target);

enum Target {
    Display(Vec<(std::ffi::OsString, std::ffi::OsString)>),
    Terminal(rosec_core::tty::PromptTerminal),
}

pub(crate) fn open_terminal() -> io::Result<File> {
    OpenOptions::new().read(true).write(true).open("/dev/tty")
}
/// Discover `WAYLAND_DISPLAY` / `DISPLAY` from the systemd user manager's
/// environment via the session D-Bus bus.
///
/// The compositor (sway, Hyprland, GNOME Shell, …) typically calls
/// `systemctl --user import-environment WAYLAND_DISPLAY DISPLAY` during
/// startup.  When rosecd is D-Bus-activated before those vars are in its
/// own process environment, this function retrieves them so they can be
/// injected into child processes (e.g. `rosec-prompt`).
///
/// Returns an empty vec on any error (not on the session bus, systemd not
/// reachable, vars not present).  This is intentionally best-effort.
async fn discover_display_env_from_systemd(conn: &zbus::Connection) -> Vec<(String, String)> {
    /// Display-related variable names to look for.
    const DISPLAY_VARS: &[&str] = &["WAYLAND_DISPLAY", "DISPLAY"];

    let result = async {
        let reply = conn
            .call_method(
                Some("org.freedesktop.systemd1"),
                "/org/freedesktop/systemd1",
                Some("org.freedesktop.DBus.Properties"),
                "Get",
                &("org.freedesktop.systemd1.Manager", "Environment"),
            )
            .await?;
        // The reply body is a VARIANT wrapping an array of strings (as).
        let body = reply.body();
        let variant: zbus::OwnedVariant = body.deserialize()?;
        let env_strings: Vec<String> = variant.try_into().unwrap_or_default();
        Ok::<Vec<String>, zbus::Error>(env_strings)
    }
    .await;

    let env_strings = match result {
        Ok(v) => v,
        Err(e) => {
            tracing::debug!("failed to query systemd user manager environment: {e}");
            return Vec::new();
        }
    };

    env_strings
        .iter()
        .filter_map(|entry| {
            let (key, value) = entry.split_once('=')?;
            if DISPLAY_VARS.contains(&key) && !value.is_empty() {
                Some((key.to_string(), value.to_string()))
            } else {
                None
            }
        })
        .collect()
}

pub async fn resolve_prompt_target(conn: Option<&zbus::Connection>) -> Option<PromptTarget> {
    let mut display: Vec<_> = ["WAYLAND_DISPLAY", "DISPLAY"]
        .into_iter()
        .filter_map(|key| {
            std::env::var_os(key)
                .filter(|value| !value.is_empty())
                .map(|value| (key.into(), value))
        })
        .collect();
    if display.is_empty()
        && let Some(conn) = conn
        && let Ok(entries) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            discover_display_env_from_systemd(conn),
        )
        .await
    {
        display.extend(entries.into_iter().map(|(k, v)| (k.into(), v.into())));
    }
    if display.is_empty() {
        open_terminal()
            .and_then(rosec_core::tty::PromptTerminal::new)
            .ok()
            .map(|file| PromptTarget(Target::Terminal(file)))
    } else {
        Some(PromptTarget(Target::Display(display)))
    }
}

impl PromptTarget {
    /// Configure the command before attaching the private response channel.
    pub fn command(
        &self,
        program: &str,
        builtin: bool,
        sandbox: &SandboxConfig,
    ) -> io::Result<Command> {
        let mut cmd = Command::new(program);
        if builtin {
            cmd.env_clear();
            // Clipboard helpers are external programs, including on NixOS.
            cmd.env(
                "PATH",
                "/run/current-system/sw/bin:/usr/local/bin:/usr/bin:/bin",
            );
            for key in [
                "HOME",
                "LANG",
                "LANGUAGE",
                "LC_ALL",
                "LC_CTYPE",
                "LC_MESSAGES",
                "LC_NUMERIC",
                "XDG_RUNTIME_DIR",
                "XDG_DATA_HOME",
                "XDG_DATA_DIRS",
                "XDG_CACHE_HOME",
                "XDG_CONFIG_HOME",
                "XDG_CONFIG_DIRS",
                "XDG_CURRENT_DESKTOP",
                "XDG_SESSION_TYPE",
                "DBUS_SESSION_BUS_ADDRESS",
                "XAUTHORITY",
                "FONTCONFIG_FILE",
                "FONTCONFIG_PATH",
                "XCURSOR_THEME",
                "XCURSOR_SIZE",
                "XCURSOR_PATH",
                "AT_SPI_BUS_ADDRESS",
                "XKB_CONFIG_ROOT",
                "LOCPATH",
                "TZ",
            ] {
                if let Some(value) = std::env::var_os(key) {
                    cmd.env(key, value);
                }
            }
        }
        cmd.envs(rosec_core::sandbox::spawn::sandbox_env_for_subprocess(
            sandbox,
        ));
        cmd.stdin(Stdio::piped()).stdout(Stdio::piped());
        match &self.0 {
            Target::Display(env) => {
                cmd.envs(env.iter().map(|(k, v)| (k, v)));
            }
            Target::Terminal(tty) => {
                cmd.arg("--tty");
                if builtin {
                    cmd.arg("--tty-on-stderr").stderr(tty.file().try_clone()?);
                }
            }
        }
        if builtin || matches!(self.0, Target::Display(_)) {
            // SAFETY: setsid is async-signal-safe.
            unsafe {
                cmd.pre_exec(|| {
                    if libc::setsid() < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        }
        Ok(cmd)
    }
}

pub(crate) fn resolve_prompt_env(
    prompts: &crate::prompt_manager::PromptManager,
    handle: &tokio::runtime::Handle,
    conn: &zbus::Connection,
) -> PromptEnv {
    let cfg = prompts.config();
    let launch = rosec_core::prompt::resolve_program(&cfg).and_then(|(program, builtin)| {
        handle
            .block_on(resolve_prompt_target(Some(conn)))
            .map(|target| (program, builtin, target))
    });
    PromptEnv { cfg, launch }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn killing_a_terminal_helper_restores_echo() {
        let (mut master, mut slave) = (-1, -1);
        // SAFETY: openpty writes two fresh descriptors on success.
        assert_eq!(
            unsafe {
                libc::openpty(
                    &mut master,
                    &mut slave,
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    std::ptr::null(),
                )
            },
            0
        );
        let (_master, slave) = unsafe { (File::from_raw_fd(master), File::from_raw_fd(slave)) };
        let echo = || {
            let mut term = std::mem::MaybeUninit::uninit();
            assert_eq!(
                unsafe { libc::tcgetattr(slave.as_raw_fd(), term.as_mut_ptr()) },
                0
            );
            unsafe { term.assume_init().c_lflag & libc::ECHO != 0 }
        };
        assert!(echo());
        let dir = tempfile::tempdir().unwrap();
        let helper = dir.path().join("helper");
        std::fs::write(
            &helper,
            "#!/bin/sh\nstty -echo <&2 || exit 1\nprintf R\nexec sleep 10\n",
        )
        .unwrap();
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o700)).unwrap();
        let target = PromptTarget(Target::Terminal(
            rosec_core::tty::PromptTerminal::new(slave.try_clone().unwrap()).unwrap(),
        ));
        let mut child = target
            .command(helper.to_str().unwrap(), true, &Default::default())
            .unwrap()
            .spawn()
            .unwrap();
        let mut ready = [0];
        child.stdout.take().unwrap().read_exact(&mut ready).unwrap();
        assert_eq!(ready, *b"R");
        assert!(!echo());
        child.kill().unwrap();
        child.wait().unwrap();
        drop(target);
        assert!(echo());
    }
}
