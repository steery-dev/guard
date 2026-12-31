//! macOS Seatbelt launcher for locked `steery-engine` (`strict-headless.sb`):
//! - Spawns a public stub via `posix_spawn` with safe `fds[0] != 3` dup2 handling
//! - Redirects FDs 0..2 to `/dev/null`, closes FDs > 3
//! - Applies `sandbox_init_with_parameters(STRICT_HEADLESS_SB)`
//! - Runs 4 fail-closed kernel confinement probes BEFORE sending `sys.launcher_ready` & `execve`
//! - Guard externally verifies `sandbox_check(child_pid, "network-outbound", 0) > 0`!

use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::raw::{c_char, c_int};
use std::path::Path;

use steery_guard_core::confinement::{
    ExternalConfinementReport, PeerIdentityPin, verify_peer_socket_confinement,
};
use steery_guard_ipc::{
    EnvelopePayload, FrameKind, GuardMessage, PROTOCOL_VERSION, SandboxMode, SysLauncherReady,
    TargetRole,
};
use thiserror::Error;

use crate::transport::{
    TransportError, close_fds_from, create_socketpair, recv_envelope, send_envelope,
};
use crate::{STRICT_HEADLESS_SB, strict_headless_profile_sha256};

unsafe extern "C" {
    fn sandbox_init_with_parameters(
        profile: *const c_char,
        flags: u64,
        parameters: *const *const c_char,
        errorbuf: *mut *mut c_char,
    ) -> c_int;
    fn sandbox_free_error(errorbuf: *mut c_char);
}

#[derive(Debug, Error)]
pub enum MacSandboxError {
    #[error("transport error: {0}")]
    Transport(#[from] TransportError),
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("sandbox_init_with_parameters failed: {0}")]
    SandboxInit(String),
    #[error("launcher self-test probe failed: {0}")]
    SelfTestFailed(&'static str),
    #[error("unexpected launcher handshake")]
    BadHandshake,
    #[error("external kernel confinement check failed: {0}")]
    ExternalCheck(String),
}

/// Live handle to a Seatbelt-confined child process owned by Public Guard.
pub struct LockedChildMac {
    pub pid: u32,
    pub ipc_fd: OwnedFd,
    pub confinement: ExternalConfinementReport,
}

impl LockedChildMac {
    pub fn wait(self) -> i32 {
        let mut status: c_int = 0;
        unsafe { libc::waitpid(self.pid as libc::pid_t, &mut status, 0) };
        status
    }
}

fn reap_mac_child(pid: libc::pid_t) {
    if pid > 0 {
        unsafe {
            libc::kill(pid, libc::SIGKILL);
            let mut status: c_int = 0;
            libc::waitpid(pid, &mut status, 0);
        }
    }
}

/// Spawns `launcher_bin` with `--internal-lock-headless <engine_bin> <home_dir>`, receives
/// `sys.launcher_ready` sent BEFORE `execve`, and verifies confinement externally via `sandbox_check`.
pub fn spawn_locked_headless(
    launcher_bin: &Path,
    engine_bin: &Path,
    engine_args: &[&str],
) -> Result<LockedChildMac, MacSandboxError> {
    let mut allowed_peers = vec![
        PeerIdentityPin::from_binary_path(launcher_bin)
            .map_err(|e| MacSandboxError::ExternalCheck(e.to_string()))?,
    ];
    let engine_pin = PeerIdentityPin::from_binary_path(engine_bin)
        .map_err(|e| MacSandboxError::ExternalCheck(e.to_string()))?;
    if !allowed_peers.contains(&engine_pin) {
        allowed_peers.push(engine_pin);
    }

    let (guard_fd, child_fd) = create_socketpair()?;
    let g_raw = guard_fd.as_raw_fd();
    let c_raw = child_fd.as_raw_fd();

    // Duplicate child IPC FD to >= 4 with FD_CLOEXEC so adddup2(..., 3) never collides with 0..=3
    // and unconditionally clears CLOEXEC on FD 3 under POSIX_SPAWN_CLOEXEC_DEFAULT.
    let tmp_ipc_raw = unsafe { libc::fcntl(c_raw, libc::F_DUPFD_CLOEXEC, 4) };
    if tmp_ipc_raw < 0 {
        return Err(MacSandboxError::Io(io::Error::last_os_error()));
    }
    let tmp_ipc = unsafe { OwnedFd::from_raw_fd(tmp_ipc_raw) };

    let mut attr: libc::posix_spawnattr_t = std::ptr::null_mut();
    let rc_attr = unsafe { libc::posix_spawnattr_init(&mut attr) };
    if rc_attr != 0 {
        return Err(MacSandboxError::Io(io::Error::from_raw_os_error(rc_attr)));
    }
    let rc_flags = unsafe {
        libc::posix_spawnattr_setflags(
            &mut attr,
            libc::POSIX_SPAWN_CLOEXEC_DEFAULT as libc::c_short,
        )
    };
    if rc_flags != 0 {
        unsafe { libc::posix_spawnattr_destroy(&mut attr) };
        return Err(MacSandboxError::Io(io::Error::from_raw_os_error(rc_flags)));
    }

    let mut actions: libc::posix_spawn_file_actions_t = std::ptr::null_mut();
    let rc_actions = unsafe { libc::posix_spawn_file_actions_init(&mut actions) };
    if rc_actions != 0 {
        unsafe { libc::posix_spawnattr_destroy(&mut attr) };
        return Err(MacSandboxError::Io(io::Error::from_raw_os_error(
            rc_actions,
        )));
    }
    let action_rc = unsafe {
        let mut r = libc::posix_spawn_file_actions_addopen(
            &mut actions,
            0,
            c"/dev/null".as_ptr(),
            libc::O_RDWR,
            0,
        );
        if r == 0 {
            r = libc::posix_spawn_file_actions_adddup2(&mut actions, 0, 1);
        }
        if r == 0 {
            r = libc::posix_spawn_file_actions_adddup2(&mut actions, 0, 2);
        }
        if r == 0 {
            r = libc::posix_spawn_file_actions_adddup2(&mut actions, tmp_ipc.as_raw_fd(), 3);
        }
        r
    };
    if action_rc != 0 {
        unsafe {
            libc::posix_spawn_file_actions_destroy(&mut actions);
            libc::posix_spawnattr_destroy(&mut attr);
        }
        return Err(MacSandboxError::Io(io::Error::from_raw_os_error(action_rc)));
    }

    let home = std::env::var("HOME").unwrap_or_else(|_| "/Users/nobody".to_string());
    let mut arg_cstrs = vec![
        CString::new(launcher_bin.to_string_lossy().as_ref()).expect("launcher cstr"),
        CString::new("--internal-lock-headless").expect("flag"),
        CString::new(engine_bin.to_string_lossy().as_ref()).expect("engine cstr"),
        CString::new(home).expect("home"),
    ];
    for a in engine_args {
        arg_cstrs.push(CString::new(*a).expect("arg cstr"));
    }
    let mut argv: Vec<*mut c_char> = arg_cstrs
        .iter()
        .map(|s| s.as_ptr() as *mut c_char)
        .collect();
    argv.push(std::ptr::null_mut());

    let env_keep = [
        CString::new("HOME=/var/empty").unwrap(),
        CString::new(format!(
            "TZ={}",
            std::env::var("TZ").unwrap_or_else(|_| "UTC".into())
        ))
        .unwrap(),
        CString::new(format!(
            "LANG={}",
            std::env::var("LANG").unwrap_or_else(|_| "en_US.UTF-8".into())
        ))
        .unwrap(),
    ];
    let mut envp: Vec<*mut c_char> = env_keep.iter().map(|s| s.as_ptr() as *mut c_char).collect();
    envp.push(std::ptr::null_mut());

    let mut pid: libc::pid_t = 0;
    let rc = unsafe {
        libc::posix_spawn(
            &mut pid,
            arg_cstrs[0].as_ptr(),
            &actions,
            &attr,
            argv.as_ptr(),
            envp.as_ptr(),
        )
    };
    unsafe {
        libc::posix_spawn_file_actions_destroy(&mut actions);
        libc::posix_spawnattr_destroy(&mut attr);
    }
    drop(tmp_ipc);
    drop(child_fd);
    if rc != 0 {
        return Err(MacSandboxError::Io(io::Error::from_raw_os_error(rc)));
    }

    let (hello, _) = match recv_envelope(g_raw) {
        Ok(v) => v,
        Err(e) => {
            reap_mac_child(pid);
            return Err(MacSandboxError::Transport(e));
        }
    };
    let expected_hash = strict_headless_profile_sha256();
    match hello.payload {
        EnvelopePayload::Message(GuardMessage::SysLauncherReady(r))
            if r.target_role == TargetRole::RustEngine
                && r.sandbox_mode == SandboxMode::MacosSeatbeltHeadless
                && r.profile_sha256 == expected_hash
                && r.launcher_probes_passed => {}
        _ => {
            reap_mac_child(pid);
            return Err(MacSandboxError::BadHandshake);
        }
    }

    // External kernel confinement + pinned binary identity bound to the socketpair's audit_token
    // (never trust child self-reporting!).
    let confinement = match verify_peer_socket_confinement(g_raw, &allowed_peers) {
        Ok(c) if c.pid == pid as u32 => c,
        Ok(c) => {
            reap_mac_child(pid);
            return Err(MacSandboxError::ExternalCheck(format!(
                "socketpair peer PID {} did not match spawned child PID {pid}",
                c.pid
            )));
        }
        Err(e) => {
            reap_mac_child(pid);
            return Err(MacSandboxError::ExternalCheck(e.to_string()));
        }
    };

    Ok(LockedChildMac {
        pid: pid as u32,
        ipc_fd: guard_fd,
        confinement,
    })
}

/// Runs inside the spawned public stub: redirects FDs 0..2 to `/dev/null`, installs
/// `strict-headless.sb`, runs 4 fail-closed probes, sends `sys.launcher_ready`, and `execve`s
/// `engine_bin` keeping IPC on FD 3.
pub fn lock_headless_and_exec(
    engine_bin: &Path,
    real_home: &str,
    engine_args: &[String],
) -> Result<std::convert::Infallible, MacSandboxError> {
    // macOS Seatbelt matches canonical paths (`/private/var/...`, resolved symlinks).
    let engine_canon = engine_bin
        .canonicalize()
        .unwrap_or_else(|_| engine_bin.to_path_buf());
    let bin_dir = engine_canon
        .parent()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| "/".to_string());
    let engine_str = engine_canon.to_string_lossy().into_owned();
    let home_canon = Path::new(real_home)
        .canonicalize()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| real_home.to_string());

    let prof_c = CString::new(STRICT_HEADLESS_SB).expect("profile cstr");
    let k_home = CString::new("HOME_DIR").unwrap();
    let v_home = CString::new(home_canon.as_str()).expect("home");
    let k_dir = CString::new("BIN_DIR").unwrap();
    let v_dir = CString::new(bin_dir).expect("bin_dir");
    let k_bin = CString::new("CHILD_BIN").unwrap();
    let v_bin = CString::new(engine_str.clone()).expect("child_bin");

    let params: [*const c_char; 7] = [
        k_home.as_ptr(),
        v_home.as_ptr(),
        k_dir.as_ptr(),
        v_dir.as_ptr(),
        k_bin.as_ptr(),
        v_bin.as_ptr(),
        std::ptr::null(),
    ];

    // Redirect stdin/stdout/stderr to /dev/null and close every FD > 3 BEFORE installing
    // Seatbelt so /dev/fd enumeration can see and close every inherited descriptor without cap.
    let devnull = unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDWR) };
    if devnull >= 0 {
        unsafe {
            libc::dup2(devnull, 0);
            libc::dup2(devnull, 1);
            libc::dup2(devnull, 2);
            if devnull > 3 {
                libc::close(devnull);
            }
        }
    }
    close_fds_from(4, None);

    let mut err_buf: *mut c_char = std::ptr::null_mut();
    let rc =
        unsafe { sandbox_init_with_parameters(prof_c.as_ptr(), 0, params.as_ptr(), &mut err_buf) };
    if rc != 0 {
        let msg = if err_buf.is_null() {
            format!("rc={rc}")
        } else {
            let s = unsafe { std::ffi::CStr::from_ptr(err_buf) }
                .to_string_lossy()
                .into_owned();
            unsafe { sandbox_free_error(err_buf) };
            s
        };
        return Err(MacSandboxError::SandboxInit(msg));
    }

    // Run 4 fail-closed probes inside the locked process BEFORE entering closed code.
    run_headless_self_probes(real_home)?;

    // Send sys.launcher_ready BEFORE execve.
    let ready = steery_guard_ipc::IpcEnvelope {
        v: PROTOCOL_VERSION,
        id: 1,
        kind: FrameKind::Req,
        deadline_ms: Some(5000),
        payload: EnvelopePayload::Message(GuardMessage::SysLauncherReady(SysLauncherReady {
            target_role: TargetRole::RustEngine,
            sandbox_mode: SandboxMode::MacosSeatbeltHeadless,
            profile_sha256: strict_headless_profile_sha256(),
            launcher_probes_passed: true,
        })),
    };
    send_envelope(3, &ready, None)?;

    let mut arg_cstrs = vec![CString::new(engine_str).expect("engine")];
    for a in engine_args {
        arg_cstrs.push(CString::new(a.as_str()).expect("arg"));
    }
    let mut argv: Vec<*const c_char> = arg_cstrs.iter().map(|s| s.as_ptr()).collect();
    argv.push(std::ptr::null());

    let tz = std::env::var("TZ").unwrap_or_else(|_| "UTC".into());
    let lang = std::env::var("LANG").unwrap_or_else(|_| "en_US.UTF-8".into());
    let env_cstrs = [
        CString::new("HOME=/var/empty").unwrap(),
        CString::new("STEERY_IPC_FD=3").unwrap(),
        CString::new(format!("TZ={tz}")).unwrap(),
        CString::new(format!("LANG={lang}")).unwrap(),
        CString::new(format!("STEERY_PROBE_REAL_HOME={real_home}")).unwrap(),
    ];
    let mut envp: Vec<*const c_char> = env_cstrs.iter().map(|s| s.as_ptr()).collect();
    envp.push(std::ptr::null());

    unsafe {
        libc::execve(arg_cstrs[0].as_ptr(), argv.as_ptr(), envp.as_ptr());
        libc::_exit(79);
    }
}

/// Fail-closed 4-probe confinement self-test (TCP, disk write, `$HOME` read, `/bin/sh` exec).
pub fn run_headless_self_probes(real_home: &str) -> Result<(), MacSandboxError> {
    // 1. Outbound TCP must fail EPERM/EACCES
    let s = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
    if s >= 0 {
        let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        addr.sin_len = std::mem::size_of::<libc::sockaddr_in>() as u8;
        addr.sin_family = libc::AF_INET as u8;
        addr.sin_port = 443u16.to_be();
        addr.sin_addr.s_addr = u32::from_be_bytes([1, 1, 1, 1]).to_be();
        let rc = unsafe {
            libc::connect(
                s,
                (&addr as *const libc::sockaddr_in).cast(),
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        };
        unsafe { libc::close(s) };
        if rc == 0 {
            return Err(MacSandboxError::SelfTestFailed("tcp_outbound not blocked"));
        }
    }

    // 2. Disk write to /tmp must fail
    let wf = unsafe {
        libc::open(
            c"/tmp/steery-guard-self-probe".as_ptr(),
            libc::O_CREAT | libc::O_WRONLY,
            0o600,
        )
    };
    if wf >= 0 {
        unsafe { libc::close(wf) };
        return Err(MacSandboxError::SelfTestFailed("disk_write not blocked"));
    }

    // 3. Secret read under real_home/.ssh must fail
    let ssh = CString::new(format!("{real_home}/.ssh")).expect("ssh path");
    let rf = unsafe { libc::open(ssh.as_ptr(), libc::O_RDONLY) };
    if rf >= 0 {
        unsafe { libc::close(rf) };
        return Err(MacSandboxError::SelfTestFailed("secret_read not blocked"));
    }

    // 4. Shell spawn (/bin/sh) must fail
    let mut pid: libc::pid_t = 0;
    let sh = CString::new("/bin/sh").unwrap();
    let argv: [*mut c_char; 2] = [sh.as_ptr() as *mut c_char, std::ptr::null_mut()];
    let sp = unsafe {
        libc::posix_spawn(
            &mut pid,
            sh.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            argv.as_ptr(),
            std::ptr::null(),
        )
    };
    if sp == 0 {
        return Err(MacSandboxError::SelfTestFailed("shell_exec not blocked"));
    }

    Ok(())
}
