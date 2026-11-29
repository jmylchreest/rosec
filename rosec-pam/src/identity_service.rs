//! On-demand system-bus verifier for non-dumpable daemons. Its only input
//! is the session broker's process FD. It returns the device and inode of a verified daemon.
use anyhow::{Context as _, Result, ensure};
use std::os::{fd::AsRawFd as _, unix::fs::MetadataExt as _};
use std::time::Duration;

const NAME: &str = "org.rosec.PamIdentity1";
const PATH: &str = "/org/rosec/PamIdentity1";
// The helper's session environment must never select the system verifier.
const SYSTEM_BUS: &str = "unix:path=/run/dbus/system_bus_socket";

#[derive(Debug)]
pub(super) struct VerificationFailure;
impl std::fmt::Display for VerificationFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("verify PAM credential recipient")
    }
}

pub(super) async fn identify(process: zbus::OwnedFd) -> Result<(u64, u64)> {
    let connection = zbus::connection::Builder::address(SYSTEM_BUS)
        .method_timeout(Duration::from_secs(2))
        .build()
        .await?;
    let verifier = zbus::Proxy::new(&connection, NAME, PATH, NAME).await?;
    // System bus policy reserves NAME for root, including during activation.
    let reply = verifier.call_method("Identify", &(process,)).await?;
    let header = reply.header();
    let sender = header.sender().context("missing verifier reply sender")?;
    let uid = zbus::fdo::DBusProxy::new(&connection)
        .await?
        .get_connection_unix_user(sender.clone().into())
        .await?;
    ensure!(uid == 0, "PAM verifier must be owned by root");
    Ok(reply.body().deserialize()?)
}

struct IdentityService;

#[zbus::interface(name = "org.rosec.PamIdentity1")]
impl IdentityService {
    async fn identify(
        &self,
        process: zbus::OwnedFd,
        #[zbus(header)] header: zbus::message::Header<'_>,
        #[zbus(connection)] conn: &zbus::Connection,
    ) -> zbus::fdo::Result<(u64, u64)> {
        let sender = header
            .sender()
            .context("missing system bus sender")
            .map_err(|e| zbus::fdo::Error::AccessDenied(e.to_string()))?;
        let uid = zbus::fdo::DBusProxy::new(conn)
            .await?
            .get_connection_unix_user(sender.clone().into())
            .await?;
        let identity = process_executable(&process, uid)
            .map_err(|_| zbus::fdo::Error::AccessDenied("cannot identify daemon process".into()))?;
        if !super::daemon_identity::matches_installed_daemon(identity).unwrap_or(false) {
            return Err(zbus::fdo::Error::AccessDenied(
                "untrusted daemon executable".into(),
            ));
        }
        Ok(identity)
    }
}

fn process_executable(process: &zbus::OwnedFd, caller_uid: u32) -> Result<(u64, u64)> {
    let fd = process.as_raw_fd();
    // Reject other descriptor types before reading their type-specific fdinfo.
    ensure!(
        std::fs::read_link(format!("/proc/self/fd/{fd}"))?
            == std::path::Path::new("anon_inode:[pidfd]"),
        "expected a Linux pidfd"
    );
    let fdinfo = format!("/proc/self/fdinfo/{fd}");
    let read_pid = || -> Result<u32> {
        std::fs::read_to_string(&fdinfo)?
            .lines()
            .find_map(|line| line.strip_prefix("Pid:"))
            .context("pidfd has no PID")?
            .trim()
            .parse()
            .context("process has exited or is outside the PID namespace")
    };
    let pid = read_pid()?;
    let dir = std::path::PathBuf::from(format!("/proc/{pid}"));
    ensure!(
        dir.metadata()?.uid() == caller_uid,
        "process is owned by a different user"
    );
    let running = dir.join("exe").metadata()?;
    // Re-read *the same pidfd* after the proc lookup. Once its process exits
    // it cannot refer to a new process, even if that one reuses the PID.
    ensure!(read_pid()? == pid, "process exited during verification");
    Ok((running.dev(), running.ino()))
}

pub(super) fn run() -> Result<()> {
    ensure!(
        unsafe { libc::geteuid() } == 0,
        "system activation requires root"
    );
    // D-Bus can activate us directly on systems without a service manager.
    // Narrow the privileges before creating any runtime threads.
    use rustix::thread::{CapabilitySet, CapabilitySets, set_capabilities, set_no_new_privs};
    set_no_new_privs(true)?;
    set_capabilities(
        None,
        CapabilitySets {
            effective: CapabilitySet::SYS_PTRACE,
            permitted: CapabilitySet::SYS_PTRACE,
            inheritable: CapabilitySet::empty(),
        },
    )?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let connection = zbus::connection::Builder::address(SYSTEM_BUS)
                .name(NAME)
                .serve_at(PATH, IdentityService)
                .build()
                .await?;
            while tokio::time::timeout(Duration::from_secs(30), connection.monitor_activity())
                .await
                .is_ok()
            {}
            Ok(())
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::{FromRawFd as _, OwnedFd};

    #[test]
    fn rejects_regular_file_before_inspecting_it() {
        let file = std::fs::File::open("/dev/null").unwrap();
        let descriptor = zbus::OwnedFd::from(OwnedFd::from(file));
        assert!(process_executable(&descriptor, unsafe { libc::getuid() }).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn identifies_only_a_live_process_owned_by_the_caller() {
        let mut child = std::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .unwrap();
        // pidfd_open returns a new owned descriptor on success.
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, child.id(), 0) };
        assert!(fd >= 0);
        let descriptor = zbus::OwnedFd::from(unsafe { OwnedFd::from_raw_fd(fd as i32) });
        let uid = unsafe { libc::getuid() };
        let exe = std::fs::metadata(format!("/proc/{}/exe", child.id())).unwrap();
        assert_eq!(
            process_executable(&descriptor, uid).unwrap(),
            (exe.dev(), exe.ino())
        );
        assert!(process_executable(&descriptor, uid.wrapping_add(1)).is_err());
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(process_executable(&descriptor, uid).is_err());
    }
}
