//! The PAM module creates this private channel as root before setuid.
//! The peer credential is captured by the kernel when the socketpair is made.
use anyhow::{Context as _, Result, ensure};
use nix::sys::socket::{ControlMessage, MsgFlags, SockType, getsockopt, recv, sendmsg, sockopt};
use std::io::IoSlice;
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};

pub(super) fn identify(process: &zbus::OwnedFd) -> Result<(u64, u64)> {
    // Duplicate the module's fixed fd. A directly invoked helper might have
    // no fd 3, and repeated startup probes each need their own owned handle.
    let fd = unsafe { libc::fcntl(3, libc::F_DUPFD_CLOEXEC, 4) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error()).context("open PAM verifier channel");
    }
    let channel = unsafe { OwnedFd::from_raw_fd(fd) };
    ensure!(
        getsockopt(&channel, sockopt::SockType)? == SockType::SeqPacket
            && getsockopt(&channel, sockopt::PeerCredentials)?.uid() == 0,
        "expected a private verifier channel created by root"
    );
    let timeout = nix::sys::time::TimeVal::new(2, 0);
    nix::sys::socket::setsockopt(&channel, sockopt::ReceiveTimeout, &timeout)?;
    nix::sys::socket::setsockopt(&channel, sockopt::SendTimeout, &timeout)?;
    let fds = [process.as_raw_fd()];
    sendmsg::<()>(
        fd,
        &[IoSlice::new(&[0])],
        &[ControlMessage::ScmRights(&fds)],
        MsgFlags::MSG_NOSIGNAL,
        None,
    )?;
    let mut reply = [0u8; 16];
    if recv(fd, &mut reply, MsgFlags::MSG_TRUNC) != Ok(reply.len()) {
        // A delayed reply must never be matched to a different bus owner on
        // a later startup probe. Invalidate the shared socket on failure.
        let _ = nix::sys::socket::shutdown(fd, nix::sys::socket::Shutdown::Both);
        anyhow::bail!("incomplete PAM identity reply");
    }
    let (dev, ino) = reply.split_at(8);
    Ok((
        u64::from_ne_bytes(dev.try_into()?),
        u64::from_ne_bytes(ino.try_into()?),
    ))
}
