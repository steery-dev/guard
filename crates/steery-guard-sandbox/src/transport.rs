//! Length-prefixed 64 KiB framed `AF_UNIX` transport with `SCM_RIGHTS` read-only FD passing
//! and kernel peer-PID extraction (`LOCAL_PEERPID` / `SO_PEERCRED`).

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

use steery_guard_ipc::{
    CodecError, IpcEnvelope, MAX_CONTROL_FRAME_BYTES, decode_frame, encode_frame,
};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("codec error: {0}")]
    Codec(#[from] CodecError),
    #[error("peer closed IPC connection (EOF)")]
    Eof,
}

/// Creates a connected `AF_UNIX` `SOCK_STREAM` socket pair with `FD_CLOEXEC` set on both ends.
pub fn create_socketpair() -> Result<(OwnedFd, OwnedFd), TransportError> {
    let mut fds = [0 as libc::c_int; 2];
    let rc = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, fds.as_mut_ptr()) };
    if rc != 0 {
        return Err(TransportError::Io(io::Error::last_os_error()));
    }
    unsafe {
        libc::fcntl(fds[0], libc::F_SETFD, libc::FD_CLOEXEC);
        libc::fcntl(fds[1], libc::F_SETFD, libc::FD_CLOEXEC);
        Ok((OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])))
    }
}

/// Returns the kernel-verified peer PID of a connected `AF_UNIX` socket.
#[cfg(target_os = "macos")]
pub fn peer_pid(fd: RawFd) -> Result<u32, TransportError> {
    const LOCAL_PEERPID: libc::c_int = 0x002;
    let mut pid: libc::pid_t = 0;
    let mut len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_LOCAL,
            LOCAL_PEERPID,
            (&mut pid as *mut libc::pid_t).cast(),
            &mut len,
        )
    };
    if rc != 0 || pid <= 0 {
        return Err(TransportError::Io(io::Error::last_os_error()));
    }
    Ok(pid as u32)
}

#[cfg(target_os = "linux")]
pub fn peer_pid(fd: RawFd) -> Result<u32, TransportError> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    if rc != 0 || cred.pid <= 0 {
        return Err(TransportError::Io(io::Error::last_os_error()));
    }
    Ok(cred.pid as u32)
}

/// Writes an `IpcEnvelope` frame (<= 64 KiB) with an optional read-only FD via `SCM_RIGHTS`.
pub fn send_envelope(
    fd: RawFd,
    env: &IpcEnvelope,
    attach_fd: Option<RawFd>,
) -> Result<(), TransportError> {
    let wire = encode_frame(env)?;
    if let Some(passed_fd) = attach_fd {
        send_with_fd(fd, &wire, passed_fd)?;
    } else {
        write_all(fd, &wire)?;
    }
    Ok(())
}

/// Reads an `IpcEnvelope` frame (<= 64 KiB) and any `SCM_RIGHTS` FD attached to its header.
pub fn recv_envelope(fd: RawFd) -> Result<(IpcEnvelope, Option<OwnedFd>), TransportError> {
    let mut hdr = [0u8; 4];
    let attached = recv_exact_maybe_fd(fd, &mut hdr)?;
    let len = u32::from_be_bytes(hdr) as usize;
    if len > MAX_CONTROL_FRAME_BYTES {
        return Err(TransportError::Codec(CodecError::FrameTooLarge(len)));
    }
    let mut full = vec![0u8; 4 + len];
    full[..4].copy_from_slice(&hdr);
    read_exact(fd, &mut full[4..])?;
    let env = decode_frame(&full)?;
    Ok((env, attached))
}

fn write_all(fd: RawFd, mut buf: &[u8]) -> Result<(), TransportError> {
    while !buf.is_empty() {
        let n = unsafe { libc::write(fd, buf.as_ptr().cast(), buf.len()) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(TransportError::Io(err));
        }
        if n == 0 {
            return Err(TransportError::Eof);
        }
        buf = &buf[n as usize..];
    }
    Ok(())
}

fn read_exact(fd: RawFd, mut buf: &mut [u8]) -> Result<(), TransportError> {
    while !buf.is_empty() {
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(TransportError::Io(err));
        }
        if n == 0 {
            return Err(TransportError::Eof);
        }
        buf = &mut buf[n as usize..];
    }
    Ok(())
}

fn send_with_fd(sock: RawFd, data: &[u8], passed_fd: RawFd) -> Result<(), TransportError> {
    // Send the first byte (or header) together with SCM_RIGHTS, then stream remaining bytes.
    let first = &data[..data.len().min(4)];
    let mut iov = libc::iovec {
        iov_base: first.as_ptr() as *mut libc::c_void,
        iov_len: first.len(),
    };
    let cmsg_space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) } as usize;
    let mut ctrl = vec![0u8; cmsg_space];

    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = ctrl.as_mut_ptr().cast();
    msg.msg_controllen = cmsg_space as _;

    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) as _;
        std::ptr::copy_nonoverlapping(
            (&passed_fd as *const RawFd).cast::<u8>(),
            libc::CMSG_DATA(cmsg),
            std::mem::size_of::<RawFd>(),
        );
    }

    let sent = loop {
        let n = unsafe { libc::sendmsg(sock, &msg, 0) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(TransportError::Io(err));
        }
        break n as usize;
    };
    if sent < data.len() {
        write_all(sock, &data[sent..])?;
    }
    Ok(())
}

fn recv_exact_maybe_fd(sock: RawFd, buf: &mut [u8]) -> Result<Option<OwnedFd>, TransportError> {
    let mut received = 0usize;
    let mut got_fd: Option<OwnedFd> = None;
    let cmsg_space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) } as usize;
    let mut ctrl = vec![0u8; cmsg_space];

    while received < buf.len() {
        let mut iov = libc::iovec {
            iov_base: buf[received..].as_mut_ptr().cast(),
            iov_len: buf.len() - received,
        };
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = ctrl.as_mut_ptr().cast();
        msg.msg_controllen = cmsg_space as _;

        #[cfg(target_os = "linux")]
        let recv_flags = libc::MSG_CMSG_CLOEXEC;
        #[cfg(not(target_os = "linux"))]
        let recv_flags = 0;

        let n = unsafe { libc::recvmsg(sock, &mut msg, recv_flags) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(TransportError::Io(err));
        }
        if n == 0 {
            return Err(TransportError::Eof);
        }
        received += n as usize;

        if got_fd.is_none() {
            unsafe {
                let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
                while !cmsg.is_null() {
                    if (*cmsg).cmsg_level == libc::SOL_SOCKET
                        && (*cmsg).cmsg_type == libc::SCM_RIGHTS
                    {
                        let mut raw: RawFd = -1;
                        std::ptr::copy_nonoverlapping(
                            libc::CMSG_DATA(cmsg),
                            (&mut raw as *mut RawFd).cast::<u8>(),
                            std::mem::size_of::<RawFd>(),
                        );
                        if raw >= 0 {
                            libc::fcntl(raw, libc::F_SETFD, libc::FD_CLOEXEC);
                            got_fd = Some(OwnedFd::from_raw_fd(raw));
                        }
                    }
                    cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
                }
            }
        }
    }
    Ok(got_fd)
}

/// Convenience helper: creates an unlinked read-only temp file FD holding `bytes` so Guard can
/// pass images/pages/tiles up to 16 MiB via `SCM_RIGHTS` with zero base64 bloat and zero write access.
pub fn make_readonly_mem_fd(bytes: &[u8]) -> Result<OwnedFd, TransportError> {
    use std::ffi::CString;
    let tmpl = CString::new("/tmp/steery-guard-ro-XXXXXX").expect("valid cstr");
    let mut buf = tmpl.into_bytes_with_nul();
    let rw_fd = unsafe { libc::mkstemp(buf.as_mut_ptr().cast()) };
    if rw_fd < 0 {
        return Err(TransportError::Io(io::Error::last_os_error()));
    }
    let path_c = buf.as_ptr().cast::<libc::c_char>();
    // Re-open strictly O_RDONLY before unlinking so the passed FD can NEVER be written by the peer.
    let ro_fd = unsafe { libc::open(path_c, libc::O_RDONLY | libc::O_CLOEXEC) };
    unsafe { libc::unlink(path_c) };
    if ro_fd < 0 {
        unsafe { libc::close(rw_fd) };
        return Err(TransportError::Io(io::Error::last_os_error()));
    }
    let write_res = write_all(rw_fd, bytes);
    unsafe { libc::close(rw_fd) };
    write_res?;
    let owned = unsafe { OwnedFd::from_raw_fd(ro_fd) };
    let _ = owned.as_raw_fd();
    Ok(owned)
}
