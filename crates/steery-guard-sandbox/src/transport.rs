//! Length-prefixed 64 KiB framed `AF_UNIX` transport with `SCM_RIGHTS` read-only FD passing
//! and kernel peer-PID extraction (`LOCAL_PEERPID` / `SO_PEERCRED`).

use std::ffi::{CStr, CString};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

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
    #[cfg(target_os = "linux")]
    let sock_type = libc::SOCK_STREAM | libc::SOCK_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let sock_type = libc::SOCK_STREAM;
    let rc = unsafe { libc::socketpair(libc::AF_UNIX, sock_type, 0, fds.as_mut_ptr()) };
    if rc != 0 {
        return Err(TransportError::Io(io::Error::last_os_error()));
    }
    let fd0 = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let fd1 = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    #[cfg(not(target_os = "linux"))]
    {
        for raw in [fd0.as_raw_fd(), fd1.as_raw_fd()] {
            if unsafe { libc::fcntl(raw, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
                return Err(TransportError::Io(io::Error::last_os_error()));
            }
        }
    }
    Ok((fd0, fd1))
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
    const MAX_DRAIN_CMSG_FDS: usize = 32;

    let mut received = 0usize;
    let mut got_fd: Option<OwnedFd> = None;
    let cmsg_space =
        unsafe { libc::CMSG_SPACE((MAX_DRAIN_CMSG_FDS * std::mem::size_of::<RawFd>()) as u32) }
            as usize;
    let mut ctrl = vec![0u8; cmsg_space];

    while received < buf.len() {
        ctrl.fill(0);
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

        // Always drain every SCM_RIGHTS cmsg across every loop iteration and close surplus FDs
        // so a peer sending multiple FDs in one cmsg or across split reads cannot leak FDs.
        unsafe {
            let ctrl_end = (msg.msg_control as usize).saturating_add(msg.msg_controllen as usize);
            let hdr_len = libc::CMSG_LEN(0) as usize;
            let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
            while !cmsg.is_null() {
                if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                    let cmsg_len = (*cmsg).cmsg_len as usize;
                    if cmsg_len > hdr_len {
                        let data_ptr = libc::CMSG_DATA(cmsg);
                        let max_bytes = ctrl_end.saturating_sub(data_ptr as usize);
                        let data_bytes = (cmsg_len - hdr_len).min(max_bytes);
                        let fd_count = data_bytes / std::mem::size_of::<RawFd>();
                        for i in 0..fd_count {
                            let mut raw: RawFd = -1;
                            std::ptr::copy_nonoverlapping(
                                data_ptr.add(i * std::mem::size_of::<RawFd>()),
                                (&mut raw as *mut RawFd).cast::<u8>(),
                                std::mem::size_of::<RawFd>(),
                            );
                            if raw < 0 {
                                continue;
                            }
                            if got_fd.is_none() {
                                libc::fcntl(raw, libc::F_SETFD, libc::FD_CLOEXEC);
                                got_fd = Some(OwnedFd::from_raw_fd(raw));
                            } else {
                                libc::close(raw);
                            }
                        }
                    }
                }
                cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
            }
        }
    }
    Ok(got_fd)
}

struct DirCleanup(CString);

impl Drop for DirCleanup {
    fn drop(&mut self) {
        unsafe {
            libc::rmdir(self.0.as_ptr());
        }
    }
}

struct UnlinkCleanup(Option<CString>);

impl UnlinkCleanup {
    fn new(path: CString) -> Self {
        Self(Some(path))
    }

    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for UnlinkCleanup {
    fn drop(&mut self) {
        if let Some(ref path) = self.0 {
            unsafe {
                libc::unlink(path.as_ptr());
            }
        }
    }
}

/// Verifies `rw_fd` is an owner-private regular file (`0600`, `nlink == 1`), re-opens `path`
/// strictly `O_RDONLY | O_NOFOLLOW | O_CLOEXEC`, and asserts `fstat` `(st_dev, st_ino)` identity
/// match before returning the read-only FD. Rejects symlinks and inode swaps fail-closed.
pub fn verify_and_open_readonly_fd(rw_fd: RawFd, path: &CStr) -> Result<OwnedFd, TransportError> {
    let expected_uid = unsafe { libc::geteuid() };

    let mut rw_stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(rw_fd, &mut rw_stat) } != 0 {
        return Err(TransportError::Io(io::Error::last_os_error()));
    }
    if (rw_stat.st_mode & libc::S_IFMT) != libc::S_IFREG
        || rw_stat.st_uid != expected_uid
        || (rw_stat.st_mode & 0o077) != 0
        || rw_stat.st_nlink != 1
    {
        return Err(TransportError::Io(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "staging rw FD failed regular-file owner/mode/nlink verification",
        )));
    }

    let ro_raw = unsafe {
        libc::open(
            path.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if ro_raw < 0 {
        return Err(TransportError::Io(io::Error::last_os_error()));
    }
    let ro_fd = unsafe { OwnedFd::from_raw_fd(ro_raw) };

    let mut ro_stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(ro_fd.as_raw_fd(), &mut ro_stat) } != 0 {
        return Err(TransportError::Io(io::Error::last_os_error()));
    }
    if (ro_stat.st_mode & libc::S_IFMT) != libc::S_IFREG
        || ro_stat.st_uid != expected_uid
        || ro_stat.st_dev != rw_stat.st_dev
        || ro_stat.st_ino != rw_stat.st_ino
    {
        return Err(TransportError::Io(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "staging ro FD failed (st_dev, st_ino) identity verification",
        )));
    }

    Ok(ro_fd)
}

#[cfg(target_os = "linux")]
fn try_make_sealed_memfd(bytes: &[u8]) -> Result<Option<OwnedFd>, TransportError> {
    const MFD_CLOEXEC: libc::c_uint = 0x0001;
    const MFD_ALLOW_SEALING: libc::c_uint = 0x0002;
    const F_ADD_SEALS: libc::c_int = 1033;
    const F_GET_SEALS: libc::c_int = 1034;
    const F_SEAL_SEAL: libc::c_int = 0x0001;
    const F_SEAL_SHRINK: libc::c_int = 0x0002;
    const F_SEAL_GROW: libc::c_int = 0x0004;
    const F_SEAL_WRITE: libc::c_int = 0x0008;
    const ALL_SEALS: libc::c_int = F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL;

    let raw = unsafe {
        libc::syscall(
            libc::SYS_memfd_create,
            c"steery-guard-ro".as_ptr(),
            MFD_CLOEXEC | MFD_ALLOW_SEALING,
        )
    };
    if raw < 0 {
        let err = io::Error::last_os_error();
        if matches!(
            err.raw_os_error(),
            Some(libc::ENOSYS | libc::EPERM | libc::EINVAL)
        ) {
            return Ok(None);
        }
        return Err(TransportError::Io(err));
    }
    let memfd = unsafe { OwnedFd::from_raw_fd(raw as RawFd) };
    write_all(memfd.as_raw_fd(), bytes)?;
    if unsafe { libc::lseek(memfd.as_raw_fd(), 0, libc::SEEK_SET) } != 0 {
        return Err(TransportError::Io(io::Error::last_os_error()));
    }
    if unsafe { libc::fcntl(memfd.as_raw_fd(), F_ADD_SEALS, ALL_SEALS) } != 0 {
        let err = io::Error::last_os_error();
        if matches!(
            err.raw_os_error(),
            Some(libc::ENOSYS | libc::EPERM | libc::EINVAL)
        ) {
            return Ok(None);
        }
        return Err(TransportError::Io(err));
    }
    let applied = unsafe { libc::fcntl(memfd.as_raw_fd(), F_GET_SEALS) };
    if applied < 0 || (applied & ALL_SEALS) != ALL_SEALS {
        return Ok(None);
    }
    Ok(Some(memfd))
}

#[cfg(target_os = "macos")]
fn darwin_user_temp_dir() -> Option<PathBuf> {
    const CS_DARWIN_USER_TEMP_DIR: libc::c_int = 65537;
    let needed = unsafe { libc::confstr(CS_DARWIN_USER_TEMP_DIR, std::ptr::null_mut(), 0) };
    if needed <= 1 {
        return None;
    }
    let mut buf = vec![0u8; needed];
    let written = unsafe {
        libc::confstr(
            CS_DARWIN_USER_TEMP_DIR,
            buf.as_mut_ptr().cast::<libc::c_char>(),
            buf.len(),
        )
    };
    if written <= 1 || written > buf.len() {
        return None;
    }
    let cstr = CStr::from_bytes_until_nul(&buf[..written]).ok()?;
    let trimmed = cstr
        .to_bytes()
        .strip_suffix(b"/")
        .unwrap_or(cstr.to_bytes());
    let path = PathBuf::from(std::ffi::OsStr::from_bytes(trimmed));
    if path.is_absolute() && path != Path::new("/") {
        Some(path)
    } else {
        None
    }
}

fn is_private_owner_dir(path: &Path) -> bool {
    let Ok(cpath) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::lstat(cpath.as_ptr(), &mut st) } != 0 {
        return false;
    }
    (st.st_mode & libc::S_IFMT) == libc::S_IFDIR
        && st.st_uid == unsafe { libc::geteuid() }
        && (st.st_mode & 0o077) == 0
}

fn private_temp_base_dir() -> Result<PathBuf, TransportError> {
    #[cfg(target_os = "macos")]
    if let Some(dir) = darwin_user_temp_dir()
        && is_private_owner_dir(&dir)
    {
        return Ok(dir);
    }

    #[cfg(target_os = "linux")]
    if let Some(xdg) = std::env::var_os("XDG_RUNTIME_DIR") {
        let dir = PathBuf::from(xdg);
        if dir.is_absolute() && is_private_owner_dir(&dir) {
            return Ok(dir);
        }
    }

    if let Some(tmpdir) = std::env::var_os("TMPDIR") {
        let dir = PathBuf::from(tmpdir);
        if dir.is_absolute()
            && dir != Path::new("/tmp")
            && dir != Path::new("/private/tmp")
            && is_private_owner_dir(&dir)
        {
            return Ok(dir);
        }
    }

    if let Some(home) = std::env::var_os("HOME") {
        let home_path = PathBuf::from(home);
        if home_path.is_absolute() && home_path != Path::new("/var/empty") {
            let run_dir = home_path.join(".config").join("steery").join("run");
            if std::fs::create_dir_all(&run_dir).is_ok() {
                let _ = std::fs::set_permissions(&run_dir, std::fs::Permissions::from_mode(0o700));
                if is_private_owner_dir(&run_dir) {
                    return Ok(run_dir);
                }
            }
        }
    }

    Err(TransportError::Io(io::Error::new(
        io::ErrorKind::PermissionDenied,
        "no private per-user temp directory available for read-only FD staging",
    )))
}

fn make_readonly_staged_fd(bytes: &[u8]) -> Result<OwnedFd, TransportError> {
    let base_dir = private_temp_base_dir()?;
    let tmpl_path = base_dir.join("steery-guard-ro-XXXXXX");
    let tmpl = CString::new(tmpl_path.as_os_str().as_bytes()).map_err(|_| {
        TransportError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "staging template path contains NUL",
        ))
    })?;
    let mut dir_buf = tmpl.into_bytes_with_nul();
    let dir_ptr = unsafe { libc::mkdtemp(dir_buf.as_mut_ptr().cast()) };
    if dir_ptr.is_null() {
        return Err(TransportError::Io(io::Error::last_os_error()));
    }
    let dir_cstr = CString::from_vec_with_nul(dir_buf).map_err(|_| {
        TransportError::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            "mkdtemp produced invalid C string",
        ))
    })?;
    let dir_cleanup = DirCleanup(dir_cstr.clone());

    let expected_uid = unsafe { libc::geteuid() };
    let mut dir_stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::lstat(dir_cstr.as_ptr(), &mut dir_stat) } != 0 {
        return Err(TransportError::Io(io::Error::last_os_error()));
    }
    if (dir_stat.st_mode & libc::S_IFMT) != libc::S_IFDIR
        || dir_stat.st_uid != expected_uid
        || (dir_stat.st_mode & 0o077) != 0
    {
        return Err(TransportError::Io(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "RO staging directory failed 0700 owner verification",
        )));
    }

    let file_path = Path::new(std::ffi::OsStr::from_bytes(dir_cstr.as_bytes())).join("blob");
    let file_cstr = CString::new(file_path.as_os_str().as_bytes()).map_err(|_| {
        TransportError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "staging file path contains NUL",
        ))
    })?;
    let rw_raw = unsafe {
        libc::open(
            file_cstr.as_ptr(),
            libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600 as libc::c_uint,
        )
    };
    if rw_raw < 0 {
        return Err(TransportError::Io(io::Error::last_os_error()));
    }
    let rw_fd = unsafe { OwnedFd::from_raw_fd(rw_raw) };
    let mut unlink_guard = UnlinkCleanup::new(file_cstr.clone());

    let ro_fd = verify_and_open_readonly_fd(rw_fd.as_raw_fd(), &file_cstr)?;

    // Unlink file and remove staging dir BEFORE writing any decrypted payload bytes.
    if unsafe { libc::unlink(file_cstr.as_ptr()) } != 0 {
        return Err(TransportError::Io(io::Error::last_os_error()));
    }
    unlink_guard.disarm();
    drop(dir_cleanup);

    write_all(rw_fd.as_raw_fd(), bytes)?;
    drop(rw_fd);
    Ok(ro_fd)
}

/// Convenience helper: creates an immutable read-only anonymous/unlinked FD holding `bytes` so Guard
/// can pass images/pages/tiles up to 16 MiB via `SCM_RIGHTS` with zero base64 bloat and zero write
/// access. Uses Linux `memfd_create` + `F_ADD_SEALS` where supported, and stages inside a fresh
/// `0700` per-user `mkdtemp` directory with `O_NOFOLLOW` + `fstat` `(st_dev, st_ino)` verification
/// before unlink on macOS and fallback environments.
pub fn make_readonly_mem_fd(bytes: &[u8]) -> Result<OwnedFd, TransportError> {
    #[cfg(target_os = "linux")]
    if let Some(memfd) = try_make_sealed_memfd(bytes)? {
        return Ok(memfd);
    }
    make_readonly_staged_fd(bytes)
}

/// Closes all open file descriptors `>= first_fd` except an optional `keep_fd` (such as
/// `ENGINE_BIN_FD`). Uses Linux `SYS_close_range` where supported, `/proc/self/fd` or `/dev/fd`
/// enumeration otherwise, and falls back to `RLIMIT_NOFILE` / `_SC_OPEN_MAX` sweep.
pub fn close_fds_from(first_fd: RawFd, keep_fd: Option<RawFd>) {
    let first_fd = first_fd.max(0);

    #[cfg(target_os = "linux")]
    {
        if try_linux_close_range(first_fd, keep_fd) {
            return;
        }
        if close_fds_via_dir(c"/proc/self/fd", first_fd, keep_fd) {
            return;
        }
    }

    #[cfg(target_os = "macos")]
    {
        if close_fds_via_dir(c"/dev/fd", first_fd, keep_fd) {
            return;
        }
    }

    close_fds_via_rlimit(first_fd, keep_fd);
}

#[cfg(target_os = "linux")]
fn try_linux_close_range(first_fd: RawFd, keep_fd: Option<RawFd>) -> bool {
    const SYS_CLOSE_RANGE: libc::c_long = 436; // identical on x86_64 and aarch64
    let close_span = |lo: u32, hi: u32| -> bool {
        if lo > hi {
            return true;
        }
        unsafe {
            libc::syscall(
                SYS_CLOSE_RANGE,
                lo as libc::c_uint,
                hi as libc::c_uint,
                0u32,
            ) == 0
        }
    };
    match keep_fd {
        Some(keep) if keep >= first_fd => {
            let before_ok = if keep > first_fd {
                close_span(first_fd as u32, (keep - 1) as u32)
            } else {
                true
            };
            let after_ok = if (keep as u32) < u32::MAX {
                close_span((keep as u32) + 1, u32::MAX)
            } else {
                true
            };
            before_ok && after_ok
        }
        _ => close_span(first_fd as u32, u32::MAX),
    }
}

fn close_fds_via_dir(dir_path: &CStr, first_fd: RawFd, keep_fd: Option<RawFd>) -> bool {
    let dir = unsafe { libc::opendir(dir_path.as_ptr()) };
    if dir.is_null() {
        return false;
    }
    let dir_fd = unsafe { libc::dirfd(dir) };
    let mut to_close = Vec::new();
    loop {
        let ent = unsafe { libc::readdir(dir) };
        if ent.is_null() {
            break;
        }
        let name = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) };
        if let Ok(s) = name.to_str()
            && let Ok(fd) = s.parse::<RawFd>()
            && fd >= first_fd
            && fd != dir_fd
            && Some(fd) != keep_fd
        {
            to_close.push(fd);
        }
    }
    unsafe { libc::closedir(dir) };
    for fd in to_close {
        unsafe { libc::close(fd) };
    }
    true
}

fn close_fds_via_rlimit(first_fd: RawFd, keep_fd: Option<RawFd>) {
    let mut limit: i64 = 4096;
    let mut rl = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) } == 0
        && rl.rlim_cur != libc::RLIM_INFINITY
        && rl.rlim_cur > 0
    {
        limit = limit.max(rl.rlim_cur as i64);
    }
    let sc = unsafe { libc::sysconf(libc::_SC_OPEN_MAX) };
    if sc > 0 {
        limit = limit.max(sc as i64);
    }
    let upper = limit.clamp(4096, 1_048_576) as RawFd;
    for fd in first_fd..upper {
        if Some(fd) != keep_fd {
            unsafe { libc::close(fd) };
        }
    }
}
