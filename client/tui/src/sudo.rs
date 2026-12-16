//! System sudo wrapper to launch `v2ray run`. TUI stays a normal user.
//!
//! Security invariants:
//! - Never setuid. Never SIGKILL on the regular Stop path.
//! - Password is stdin-only (`sudo -S -p ''`), then zeroized immediately.
//! - Password is NEVER written to disk, logs, `tui.json`, or status.
//! - Single-instance `flock` lock on `~/.v2/tui.lock` (`FD_CLOEXEC`) + `ps` check.
//! - Orphan adoption via `~/.v2/v2ray.pid` (verifying command line contains `v2ray`/`v2-core` + `run`).

use std::io::{self, IsTerminal, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use zeroize::{Zeroize, Zeroizing};

use crate::config_gen;
use crate::logbuf::{self, LogTap};
use crate::spawn::{self, PreparedStart};

pub const PRESERVE_ENV: &str =
    "V2RAY_LOG_LEVEL,V2RAY_TUN_STRICT,V2RAY_TUN_DARWIN_DNS_MAGNET,RUST_LOG";
pub const LOG_LEVEL: &str = "info";
pub const PASSWORD_PROMPT: &str = "系统密码，给 sudo 用一次";
pub const NO_TTY_MSG: &str = "在 Terminal 里跑 v2-tui";
pub const STILL_RUNNING_MSG: &str = "v2ray 可能还在运行";
pub const MAX_PASSWORD_FAILS: u8 = 3;
pub const STOP_WAIT: Duration = Duration::from_secs(8);
const PID_WAIT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Privilege {
    Root,
    SudoCached,
    NeedPassword,
}

impl Privilege {
    pub fn via_sudo(self) -> bool {
        !matches!(self, Self::Root)
    }

    pub fn needs_password(self) -> bool {
        matches!(self, Self::NeedPassword)
    }
}

pub fn classify_privilege(euid: u32, sudo_n_true: bool) -> Privilege {
    if euid == 0 {
        Privilege::Root
    } else if sudo_n_true {
        Privilege::SudoCached
    } else {
        Privilege::NeedPassword
    }
}

pub fn effective_uid() -> u32 {
    unsafe { libc::geteuid() }
}

pub fn sudo_n_true() -> bool {
    Command::new("sudo")
        .args(["-n", "true"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

pub fn probe_privilege() -> Privilege {
    classify_privilege(effective_uid(), sudo_n_true())
}

pub fn has_tty() -> bool {
    io::stdin().is_terminal()
}

/// True when the V5 JSON config has a `services.tun` object.
pub fn json_has_tun(v5_json: &str) -> bool {
    if let Ok(serde_json::Value::Object(map)) = serde_json::from_str(v5_json) {
        return map
            .get("services")
            .and_then(|s| s.get("tun"))
            .is_some_and(|v| v.is_object());
    }
    false
}

pub fn require_tun_for_start(v5_json: &str) -> Result<()> {
    if !json_has_tun(v5_json) {
        bail!("client.v5.json has no services.tun block; Start refuses sudo");
    }
    Ok(())
}

fn sh_quote(s: &str) -> String {
    if s.is_empty() {
        return "''".into();
    }
    if s.bytes().all(|b| {
        matches!(
            b,
            b'A'..=b'Z'
                | b'a'..=b'z'
                | b'0'..=b'9'
                | b'/'
                | b'.'
                | b'_'
                | b'-'
                | b'='
                | b':'
                | b'+'
                | b'@'
                | b'%'
                | b','
        )
    }) {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

/// `echo $$; exec <abs v2ray> run -c <abs client.v5.json>`
pub fn inner_exec_script(prepared: &PreparedStart) -> String {
    let mut out = String::from("echo $$; exec");
    for a in &prepared.argv {
        out.push(' ');
        out.push_str(&sh_quote(a));
    }
    out
}

pub fn wrapper_argv(prepared: &PreparedStart, privilege: Privilege) -> Vec<String> {
    let script = inner_exec_script(prepared);
    match privilege {
        Privilege::Root => vec!["/bin/sh".into(), "-c".into(), script],
        Privilege::SudoCached => vec![
            "sudo".into(),
            "-n".into(),
            format!("--preserve-env={PRESERVE_ENV}"),
            "/bin/sh".into(),
            "-c".into(),
            script,
        ],
        Privilege::NeedPassword => vec![
            "sudo".into(),
            "-S".into(),
            "-p".into(),
            String::new(),
            format!("--preserve-env={PRESERVE_ENV}"),
            "/bin/sh".into(),
            "-c".into(),
            script,
        ],
    }
}

/// `sudo -n kill -INT <pid>` (or `kill -INT` when already root). Never SIGKILL.
pub fn stop_argv(pid: u32, via_sudo: bool) -> Vec<String> {
    kill_argv(pid, via_sudo, "-INT")
}

/// Timeout fallback after SIGINT. Never SIGKILL.
pub fn term_argv(pid: u32, via_sudo: bool) -> Vec<String> {
    kill_argv(pid, via_sudo, "-TERM")
}

/// `sudo -S -p '' kill -INT <pid>` after `-n` fails and the user typed a password.
pub fn stop_s_argv(pid: u32) -> Vec<String> {
    kill_s_argv(pid, "-INT")
}

/// `sudo -S -p '' kill -TERM <pid>` after `-n` TERM fails.
pub fn term_s_argv(pid: u32) -> Vec<String> {
    kill_s_argv(pid, "-TERM")
}

fn kill_argv(pid: u32, via_sudo: bool, sig: &str) -> Vec<String> {
    if via_sudo {
        vec![
            "sudo".into(),
            "-n".into(),
            "kill".into(),
            sig.into(),
            pid.to_string(),
        ]
    } else {
        vec!["kill".into(), sig.into(), pid.to_string()]
    }
}

fn kill_s_argv(pid: u32, sig: &str) -> Vec<String> {
    vec![
        "sudo".into(),
        "-S".into(),
        "-p".into(),
        String::new(),
        "kill".into(),
        sig.into(),
        pid.to_string(),
    ]
}

/// Stop / Restart outcome. `NeedsPassword` / `PasswordRejected` mean v2ray is still up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopResult {
    Exited,
    NeedsPassword,
    PasswordRejected,
}

#[derive(Debug, Clone)]
pub struct LaunchPlan {
    pub argv: Vec<String>,
    pub cwd: PathBuf,
    pub via_sudo: bool,
    pub needs_password: bool,
    pub ruleset_warning: bool,
    pub geoip_skipped: usize,
    pub darwin_dns_magnet: bool,
}

pub fn plan_launch(
    home: &Path,
    prepared: &PreparedStart,
    privilege: Privilege,
) -> Result<LaunchPlan> {
    require_tun_for_start(&prepared.v5_json)?;
    Ok(LaunchPlan {
        argv: wrapper_argv(prepared, privilege),
        cwd: home.join(".v2"),
        via_sudo: privilege.via_sudo(),
        needs_password: privilege.needs_password(),
        ruleset_warning: prepared.ruleset_warning,
        geoip_skipped: prepared.geoip_skipped,
        darwin_dns_magnet: prepared.darwin_dns_magnet,
    })
}

/// Compile route, write `client.v5.json`, refuse Start without `services.tun`, wrap with sudo.
pub fn prepare_launch(home: &Path, form: &config_gen::FormState) -> Result<LaunchPlan> {
    let v2ray = spawn::abs_path(&spawn::v2ray_bin_path(home, form));
    if !v2ray.is_file() {
        bail!(
            "v2ray binary not found at {} (wait for download or press Update v2ray)",
            v2ray.display()
        );
    }
    let prepared = spawn::prepare_start(home, form)?;
    plan_launch(home, &prepared, probe_privilege())
}

#[derive(Debug, Clone, Default)]
pub struct SpawnOpts {
    pub path_prepend: Option<PathBuf>,
    pub extra_env: Vec<(String, String)>,
}

pub struct V2RayProcess {
    pub v2ray_pid: u32,
    pub via_sudo: bool,
    child: Option<Child>,
    adopted: bool,
    pid_file: Option<PathBuf>,
    drains: Vec<thread::JoinHandle<()>>,
    path_prepend: Option<PathBuf>,
    extra_env: Vec<(String, String)>,
    finished: bool,
    log_tap: LogTap,
}

pub fn pid_file_path(home: &Path) -> PathBuf {
    home.join(".v2").join("v2ray.pid")
}

pub fn tui_lock_path(home: &Path) -> PathBuf {
    home.join(".v2").join("tui.lock")
}

/// Exclusive single-instance lock on `~/.v2/tui.lock` (`flock` + `FD_CLOEXEC`).
/// Prevents opening a second `v2-tui` that would adopt and accidentally stop an
/// active session's `v2ray` client on Quit.
pub struct InstanceLock {
    file: std::fs::File,
}

impl Drop for InstanceLock {
    fn drop(&mut self) {
        // Clear PID text and explicitly unlock while still holding LOCK_EX; never unlink a flock inode.
        let _ = self.file.set_len(0);
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            unsafe {
                libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
            }
        }
    }
}

pub fn acquire_lock_file(home: &Path) -> Result<InstanceLock> {
    let path = tui_lock_path(home);
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_CLOEXEC);
    }
    let mut file = opts
        .open(&path)
        .with_context(|| format!("open {}", path.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::io::AsRawFd;
        if let Ok(meta) = file.metadata() {
            let mut p = meta.permissions();
            p.set_mode(0o600);
            let _ = std::fs::set_permissions(&path, p);
        }
        let fd = file.as_raw_fd();
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags >= 0 {
            let _ = unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) };
        }
        let rc = unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::WouldBlock
                || err.raw_os_error() == Some(libc::EWOULDBLOCK)
                || err.raw_os_error() == Some(libc::EAGAIN)
            {
                let mut existing = String::new();
                let _ = file.seek(SeekFrom::Start(0));
                let _ = file.read_to_string(&mut existing);
                if let Ok(holder) = existing.trim().parse::<u32>() {
                    if holder > 0 {
                        bail!("v2-tui 已在运行 (pid {holder})，请勿多开");
                    }
                }
                bail!("v2-tui 已在运行，请勿多开");
            }
            return Err(err).with_context(|| format!("flock {}", path.display()));
        }
    }

    let _ = file.set_len(0);
    let _ = file.seek(SeekFrom::Start(0));
    let _ = file.write_all(format!("{}\n", std::process::id()).as_bytes());
    let _ = file.flush();
    Ok(InstanceLock { file })
}

fn parse_other_v2_tui_pid(stdout: &str, my_uid: u32, my_pid: u32) -> Option<u32> {
    for line in stdout.lines() {
        let mut it = line.split_whitespace();
        let Some(uid_s) = it.next() else { continue };
        let Some(pid_s) = it.next() else { continue };
        let Some(state) = it.next() else { continue };
        let rest: Vec<&str> = it.collect();
        if rest.is_empty() {
            continue;
        }
        let Ok(uid) = uid_s.parse::<u32>() else {
            continue;
        };
        let Ok(pid) = pid_s.parse::<u32>() else {
            continue;
        };
        if uid != my_uid || pid == 0 || pid == my_pid || state.starts_with('Z') {
            continue;
        }
        let comm = rest.join(" ");
        if Path::new(comm.trim()).file_name().and_then(|n| n.to_str()) == Some("v2-tui") {
            return Some(pid);
        }
    }
    None
}

fn find_other_v2_tui_pid() -> Option<u32> {
    let out = Command::new("ps")
        .args(["-A", "-o", "uid=,pid=,state=,comm="])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    parse_other_v2_tui_pid(&text, effective_uid(), std::process::id())
}

/// Acquire `~/.v2/tui.lock` and verify no older `v2-tui` process is running for this user.
pub fn acquire_instance_lock(home: &Path) -> Result<InstanceLock> {
    let lock = acquire_lock_file(home)?;
    if let Some(other_pid) = find_other_v2_tui_pid() {
        drop(lock);
        bail!("v2-tui 已在运行 (pid {other_pid})，请勿多开");
    }
    Ok(lock)
}

fn write_pid_file(path: &Path, pid: u32) {
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    if std::fs::write(path, format!("{pid}\n")).is_ok() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(meta) = std::fs::metadata(path) {
                let mut p = meta.permissions();
                p.set_mode(0o600);
                let _ = std::fs::set_permissions(path, p);
            }
        }
    }
}

fn clear_pid_file_if_matches(path: Option<&Path>, pid: u32) {
    let Some(path) = path else {
        return;
    };
    if let Ok(text) = std::fs::read_to_string(path) {
        if text.trim().parse::<u32>().ok() == Some(pid) {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// Check whether `pid` exists and is not a zombie.
pub fn pid_is_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let mut status: libc::c_int = 0;
    let waited = unsafe { libc::waitpid(pid as libc::pid_t, &mut status, libc::WNOHANG) };
    if waited == pid as libc::pid_t {
        return false;
    }
    let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
    let exists =
        rc == 0 || io::Error::last_os_error().raw_os_error() == Some(libc::EPERM);
    if !exists {
        return false;
    }
    if let Ok(out) = Command::new("ps")
        .args(["-p", &pid.to_string(), "-o", "state="])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    {
        if out.status.success() {
            let st = String::from_utf8_lossy(&out.stdout);
            let st = st.trim();
            if st.is_empty() || st.starts_with('Z') {
                return false;
            }
        }
    }
    true
}

/// Check whether a `ps` command line belongs to a running `v2ray` / `v2-core` `run` process.
pub fn cmdline_is_v2ray_run(cmd: &str) -> bool {
    let lower = cmd.to_ascii_lowercase();
    (lower.contains("v2ray") || lower.contains("v2-core")) && lower.contains("run")
}

/// True when `pid` is alive and its command line looks like `v2ray ... run`.
pub fn is_v2ray_run_pid(pid: u32) -> bool {
    if !pid_is_alive(pid) {
        return false;
    }
    let Ok(out) = Command::new("ps")
        .args(["-p", &pid.to_string(), "-o", "state=,command="])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let line = String::from_utf8_lossy(&out.stdout);
    let line = line.trim();
    let mut parts = line.splitn(2, char::is_whitespace);
    let state = parts.next().unwrap_or("");
    let cmd = parts.next().unwrap_or("").trim();
    if state.is_empty() || state.starts_with('Z') || cmd.is_empty() {
        return false;
    }
    cmdline_is_v2ray_run(cmd)
}

/// Adopt a previously spawned orphan `v2ray` recorded in `~/.v2/v2ray.pid`.
/// Cleans up stale `v2ray.pid` when the process is gone or unrelated.
pub fn probe_orphan_v2ray(home: &Path) -> Option<V2RayProcess> {
    probe_orphan_v2ray_with_opts(home, SpawnOpts::default(), is_v2ray_run_pid)
}

pub fn probe_orphan_v2ray_with_opts(
    home: &Path,
    opts: SpawnOpts,
    verify: impl FnOnce(u32) -> bool,
) -> Option<V2RayProcess> {
    let path = pid_file_path(home);
    let raw = std::fs::read_to_string(&path).ok()?;
    let Ok(pid) = raw.trim().parse::<u32>() else {
        let _ = std::fs::remove_file(&path);
        return None;
    };
    if pid == 0 || !verify(pid) {
        let _ = std::fs::remove_file(&path);
        return None;
    }
    Some(V2RayProcess::adopt(
        pid,
        effective_uid() != 0,
        Some(path),
        opts,
    ))
}

impl V2RayProcess {
    pub fn adopt(
        v2ray_pid: u32,
        via_sudo: bool,
        pid_file: Option<PathBuf>,
        opts: SpawnOpts,
    ) -> Self {
        Self {
            v2ray_pid,
            via_sudo,
            child: None,
            adopted: true,
            pid_file,
            drains: Vec::new(),
            path_prepend: opts.path_prepend,
            extra_env: opts.extra_env,
            finished: false,
            log_tap: LogTap::new(),
        }
    }

    pub fn is_alive(&mut self) -> bool {
        if self.finished {
            return false;
        }
        if self.adopted && self.child.is_none() {
            if pid_is_alive(self.v2ray_pid) {
                return true;
            }
            self.finished = true;
            clear_pid_file_if_matches(self.pid_file.as_deref(), self.v2ray_pid);
            return false;
        }
        let Some(child) = self.child.as_mut() else {
            self.finished = true;
            self.join_drains();
            clear_pid_file_if_matches(self.pid_file.as_deref(), self.v2ray_pid);
            return false;
        };
        match child.try_wait() {
            Ok(Some(_)) => {
                self.finished = true;
                self.join_drains();
                clear_pid_file_if_matches(self.pid_file.as_deref(), self.v2ray_pid);
                false
            }
            _ => true,
        }
    }

    fn wait_timeout(&mut self, timeout: Duration) -> Result<bool> {
        let start = Instant::now();
        loop {
            if self.adopted && self.child.is_none() {
                if !pid_is_alive(self.v2ray_pid) {
                    self.finished = true;
                    clear_pid_file_if_matches(self.pid_file.as_deref(), self.v2ray_pid);
                    return Ok(true);
                }
            } else {
                let Some(child) = self.child.as_mut() else {
                    self.finished = true;
                    self.join_drains();
                    clear_pid_file_if_matches(self.pid_file.as_deref(), self.v2ray_pid);
                    return Ok(true);
                };
                if let Some(_status) = child.try_wait()? {
                    self.finished = true;
                    self.join_drains();
                    clear_pid_file_if_matches(self.pid_file.as_deref(), self.v2ray_pid);
                    return Ok(true);
                }
            }
            if start.elapsed() >= timeout {
                return Ok(false);
            }
            thread::sleep(Duration::from_millis(50));
        }
    }

    fn kill_n(&self, argv: &[String]) -> bool {
        run_argv(argv, self.path_prepend.as_deref(), &self.extra_env)
            .map(|s| s.success())
            .unwrap_or(false)
    }

    fn kill_s(&self, argv: &[String], password: &str) -> bool {
        run_argv_with_stdin(
            argv,
            self.path_prepend.as_deref(),
            &self.extra_env,
            Some(password),
        )
        .map(|s| s.success())
        .unwrap_or(false)
    }

    fn note_maybe_still_running(&self) {
        self.log_tap.push(STILL_RUNNING_MSG.to_string());
    }

    fn detach_child(&mut self) {
        if let Some(child) = self.child.take() {
            std::mem::forget(child);
        }
        self.finished = true;
    }

    /// SIGINT, wait, then SIGTERM. Never SIGKILL.
    pub fn stop(
        &mut self,
        timeout: Duration,
        mut password: Option<Zeroizing<String>>,
    ) -> Result<StopResult> {
        let pw = password.as_deref().map(|s| s.as_str());
        let result = self.stop_inner(timeout, pw);
        if let Some(ref mut p) = password {
            Zeroize::zeroize(p);
        }
        drop(password);
        result
    }

    fn stop_inner(&mut self, timeout: Duration, password: Option<&str>) -> Result<StopResult> {
        if self.finished {
            return Ok(StopResult::Exited);
        }

        let n_int_ok = self.kill_n(&stop_argv(self.v2ray_pid, self.via_sudo));
        if n_int_ok {
            if self.wait_timeout(timeout)? {
                return Ok(StopResult::Exited);
            }
        } else if !self.is_alive() {
            return Ok(StopResult::Exited);
        }

        if self.via_sudo {
            match password {
                None => return Ok(StopResult::NeedsPassword),
                Some(pw) => {
                    let s_ok = self.kill_s(&stop_s_argv(self.v2ray_pid), pw);
                    if !s_ok {
                        if !self.is_alive() {
                            return Ok(StopResult::Exited);
                        }
                        return Ok(StopResult::PasswordRejected);
                    }
                    if self.wait_timeout(timeout)? {
                        return Ok(StopResult::Exited);
                    }
                }
            }
        }

        let n_term_ok = self.kill_n(&term_argv(self.v2ray_pid, self.via_sudo));
        if n_term_ok {
            if self.wait_timeout(timeout)? {
                return Ok(StopResult::Exited);
            }
        } else if !self.is_alive() {
            return Ok(StopResult::Exited);
        }

        if self.via_sudo {
            match password {
                None => return Ok(StopResult::NeedsPassword),
                Some(pw) => {
                    let s_ok = self.kill_s(&term_s_argv(self.v2ray_pid), pw);
                    if !s_ok {
                        if !self.is_alive() {
                            return Ok(StopResult::Exited);
                        }
                        return Ok(StopResult::PasswordRejected);
                    }
                    if self.wait_timeout(timeout)? {
                        return Ok(StopResult::Exited);
                    }
                }
            }
        }

        if !self.is_alive() {
            return Ok(StopResult::Exited);
        }
        bail!(
            "v2ray pid {} did not exit after SIGINT/SIGTERM",
            self.v2ray_pid
        )
    }

    /// Drop / Quit: `-n` (or direct kill) only. Never prompts, never `-S`, never SIGKILL.
    /// Returns true if v2ray may still be running.
    pub fn stop_n_only(&mut self, timeout: Duration) -> bool {
        if self.finished {
            return false;
        }
        let _ = self.kill_n(&stop_argv(self.v2ray_pid, self.via_sudo));
        if self.wait_timeout(timeout).unwrap_or(false) {
            return false;
        }
        if !self.is_alive() {
            return false;
        }
        let _ = self.kill_n(&term_argv(self.v2ray_pid, self.via_sudo));
        if self.wait_timeout(timeout).unwrap_or(false) {
            return false;
        }
        if self.finished || !self.is_alive() {
            return false;
        }
        self.note_maybe_still_running();
        self.detach_child();
        true
    }

    fn join_drains(&mut self) {
        for h in self.drains.drain(..) {
            let _ = h.join();
        }
    }

    #[allow(dead_code)]
    pub fn take_log_lines(&self) -> Vec<String> {
        self.log_tap.take()
    }
}

impl Drop for V2RayProcess {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        let _ = self.stop_n_only(Duration::from_secs(1));
    }
}

#[derive(Default)]
pub struct StartSession {
    pub process: Option<V2RayProcess>,
    pub password_failures: u8,
    log_tap: LogTap,
}

impl StartSession {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn has_child(&self) -> bool {
        self.process.is_some()
    }

    pub fn begin_start(&mut self) {
        self.password_failures = 0;
    }

    pub fn record_child(&mut self, proc: V2RayProcess) {
        self.log_tap = proc.log_tap.clone();
        self.process = Some(proc);
        self.password_failures = 0;
    }

    pub fn poll_logs(&self) -> Vec<String> {
        self.log_tap.take()
    }

    pub fn note_password_failure(&mut self) {
        self.process = None;
        self.password_failures = self.password_failures.saturating_add(1);
    }

    /// Stop password was wrong; v2ray must stay in `process` (not STOPPED).
    pub fn note_stop_password_failure(&mut self) {
        self.password_failures = self.password_failures.saturating_add(1);
    }

    pub fn cancel(&mut self) {
        self.process = None;
    }

    pub fn password_locked_out(&self) -> bool {
        self.password_failures >= MAX_PASSWORD_FAILS
    }

    /// Quit: `-n` only, never `-S`, never prompt. True if v2ray may still be running.
    pub fn quit(&mut self) -> bool {
        let Some(mut proc) = self.process.take() else {
            return false;
        };
        proc.stop_n_only(Duration::from_secs(1))
    }
}

fn resolve_bin(name: &str, path_prepend: Option<&Path>) -> PathBuf {
    if let Some(dir) = path_prepend {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return candidate;
        }
    }
    PathBuf::from(name)
}

fn apply_path_and_env(
    cmd: &mut Command,
    path_prepend: Option<&Path>,
    extra_env: &[(String, String)],
) {
    if let Some(dir) = path_prepend {
        let old = std::env::var("PATH").unwrap_or_default();
        cmd.env("PATH", format!("{}:{old}", dir.display()));
    }
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
}

fn run_argv(
    argv: &[String],
    path_prepend: Option<&Path>,
    extra_env: &[(String, String)],
) -> Result<std::process::ExitStatus> {
    run_argv_with_stdin(argv, path_prepend, extra_env, None)
}

fn run_argv_with_stdin(
    argv: &[String],
    path_prepend: Option<&Path>,
    extra_env: &[(String, String)],
    stdin_data: Option<&str>,
) -> Result<std::process::ExitStatus> {
    if argv.is_empty() {
        bail!("empty argv");
    }
    let bin = resolve_bin(&argv[0], path_prepend);
    let mut cmd = Command::new(&bin);
    cmd.args(&argv[1..]);
    apply_path_and_env(&mut cmd, path_prepend, extra_env);
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    cmd.stdout(Stdio::null()).stderr(Stdio::null());
    let mut child = cmd
        .spawn()
        .with_context(|| format!("run {}", argv.join(" ")))?;
    if let Some(data) = stdin_data {
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(data.as_bytes());
            if !data.ends_with('\n') {
                let _ = stdin.write_all(b"\n");
            }
            let _ = stdin.flush();
        }
    }
    child
        .wait()
        .with_context(|| format!("wait {}", argv.join(" ")))
}

fn drain_read<R: Read + Send + 'static>(mut r: R, tap: LogTap) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let mut partial = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            match r.read(&mut buf) {
                Ok(0) | Err(_) => {
                    logbuf::flush_partial(&mut partial, |s| tap.push(s));
                    break;
                }
                Ok(n) => {
                    logbuf::feed_bytes(&mut partial, &buf[..n], |s| tap.push(s));
                }
            }
        }
    })
}

fn read_first_line(
    mut stdout: std::process::ChildStdout,
    timeout: Duration,
) -> Result<(String, std::process::ChildStdout)> {
    let (tx, rx) = mpsc::channel();
    let worker = thread::spawn(move || {
        let mut line = Vec::new();
        let mut byte = [0u8; 1];
        let result = loop {
            match stdout.read(&mut byte) {
                Ok(0) => break Ok((line, stdout)),
                Ok(_) => {
                    if byte[0] == b'\n' {
                        break Ok((line, stdout));
                    }
                    line.push(byte[0]);
                    if line.len() > 64 {
                        break Ok((line, stdout));
                    }
                }
                Err(e) => break Err((e, stdout)),
            }
        };
        let _ = tx.send(result);
    });
    match rx.recv_timeout(timeout) {
        Ok(Ok((line, stdout))) => {
            let _ = worker.join();
            let text = String::from_utf8_lossy(&line).trim().to_string();
            Ok((text, stdout))
        }
        Ok(Err((e, _stdout))) => {
            let _ = worker.join();
            Err(e).context("read v2ray pid line")
        }
        Err(_) => {
            bail!("timed out waiting for v2ray pid line");
        }
    }
}

fn sanitize_err(msg: &str, password: Option<&str>) -> String {
    let mut out: String = msg
        .chars()
        .map(|c| if c == '\n' { ' ' } else { c })
        .take(240)
        .collect();
    if let Some(pw) = password {
        if !pw.is_empty() {
            out = out.replace(pw, "****");
        }
    }
    out
}

/// Spawn the sudo/sh wrapper. Password is written once to sudo stdin, then zeroized.
/// Passes `V2RAY_LOG_LEVEL=info`, `V2RAY_TUN_STRICT=1`, and optional `V2RAY_TUN_DARWIN_DNS_MAGNET=1`.
pub fn spawn_v2ray(
    plan: &LaunchPlan,
    mut password: Option<Zeroizing<String>>,
    opts: SpawnOpts,
) -> Result<V2RayProcess> {
    if plan.argv.is_empty() {
        if let Some(ref mut pw) = password {
            Zeroize::zeroize(pw);
        }
        bail!("empty launch argv");
    }
    std::fs::create_dir_all(&plan.cwd).with_context(|| format!("create {}", plan.cwd.display()))?;

    let bin = resolve_bin(&plan.argv[0], opts.path_prepend.as_deref());
    let mut cmd = Command::new(&bin);
    cmd.args(&plan.argv[1..]);
    cmd.current_dir(&plan.cwd);
    cmd.env("V2RAY_LOG_LEVEL", LOG_LEVEL);
    cmd.env("V2RAY_TUN_STRICT", "1");
    if plan.darwin_dns_magnet {
        cmd.env("V2RAY_TUN_DARWIN_DNS_MAGNET", "1");
    }
    apply_path_and_env(&mut cmd, opts.path_prepend.as_deref(), &opts.extra_env);

    let needs_stdin = plan.argv.iter().any(|a| a == "-S");
    if needs_stdin {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            if let Some(ref mut pw) = password {
                Zeroize::zeroize(pw);
            }
            return Err(e).context("spawn sudo/v2ray");
        }
    };

    if needs_stdin {
        let Some(mut stdin) = child.stdin.take() else {
            let _ = child.wait();
            if let Some(ref mut pw) = password {
                Zeroize::zeroize(pw);
            }
            bail!("sudo stdin missing");
        };
        if let Some(ref pw) = password {
            let _ = stdin.write_all(pw.as_bytes());
            if !pw.ends_with('\n') {
                let _ = stdin.write_all(b"\n");
            }
            let _ = stdin.flush();
        } else {
            let _ = stdin.write_all(b"\n");
            let _ = stdin.flush();
        }
        drop(stdin);
    }
    if let Some(ref mut pw) = password {
        Zeroize::zeroize(pw);
    }
    drop(password.take());

    let stdout = match child.stdout.take() {
        Some(s) => s,
        None => {
            let _ = child.wait();
            bail!("v2ray stdout missing");
        }
    };

    let (pid_line, stdout_rest) = match read_first_line(stdout, PID_WAIT) {
        Ok(v) => v,
        Err(e) => {
            terminate_wrapper(&mut child);
            let err = fail_spawn(&mut child, &e.to_string(), None);
            abandon_if_running(child);
            return Err(err);
        }
    };

    let v2ray_pid: u32 = match pid_line.parse() {
        Ok(p) if p > 0 => p,
        _ => {
            terminate_wrapper(&mut child);
            let err = fail_spawn(
                &mut child,
                &format!("invalid v2ray pid line: {pid_line:?}"),
                None,
            );
            abandon_if_running(child);
            return Err(err);
        }
    };

    let tap = LogTap::new();
    let mut drains = vec![drain_read(stdout_rest, tap.clone())];
    if let Some(stderr) = child.stderr.take() {
        drains.push(drain_read(stderr, tap.clone()));
    }

    let pid_file = plan.cwd.join("v2ray.pid");
    let mut proc = V2RayProcess {
        v2ray_pid,
        via_sudo: plan.via_sudo,
        child: Some(child),
        adopted: false,
        pid_file: Some(pid_file.clone()),
        drains,
        path_prepend: opts.path_prepend,
        extra_env: opts.extra_env,
        finished: false,
        log_tap: tap,
    };
    thread::sleep(Duration::from_millis(30));
    if !proc.is_alive() {
        bail!("v2ray pid {v2ray_pid} exited immediately");
    }
    write_pid_file(&pid_file, v2ray_pid);
    Ok(proc)
}

fn terminate_wrapper(child: &mut Child) {
    if let Ok(None) = child.try_wait() {
        unsafe {
            libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
        }
    }
}

fn abandon_if_running(mut child: Child) {
    match child.try_wait() {
        Ok(Some(_)) => {}
        _ => {
            std::mem::forget(child);
        }
    }
}

fn fail_spawn(child: &mut Child, why: &str, password: Option<&str>) -> anyhow::Error {
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(2) {
        match child.try_wait() {
            Ok(Some(_)) => break,
            _ => thread::sleep(Duration::from_millis(50)),
        }
    }
    let mut tail = String::new();
    if let Some(mut stderr) = child.stderr.take() {
        let mut buf = [0u8; 1024];
        if let Ok(n) = stderr.read(&mut buf) {
            tail = String::from_utf8_lossy(&buf[..n]).into_owned();
        }
    }
    let msg = if tail.trim().is_empty() {
        why.to_string()
    } else {
        format!("{why}: {}", tail.trim())
    };
    anyhow::anyhow!("{}", sanitize_err(&msg, password))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config_gen::FormState;
    use crate::fetch_route;
    use crate::fetch_v2;
    use crate::spawn::{client_config_path, prepare_start, start_argv};
    use std::os::unix::fs::PermissionsExt;

    fn temp_home(tag: &str) -> PathBuf {
        fetch_route::temp_home(&format!("sudo-{tag}"))
    }

    fn inner(argv: &[String]) -> &str {
        argv.last().map(|s| s.as_str()).unwrap_or("")
    }

    fn has_sigkill(argv: &[String]) -> bool {
        argv.iter().any(|a| {
            let u = a.to_ascii_uppercase();
            u == "-KILL" || u == "-9" || u == "SIGKILL" || u.contains("SIGKILL")
        })
    }

    const FAKE_SUDO: &str = r#"#!/bin/sh
if [ -n "${V2_TUI_FAKE_SUDO_LOG:-}" ]; then
  printf '%s\n' "$*" >> "${V2_TUI_FAKE_SUDO_LOG}"
fi
need_s=0
has_n=0
has_kill=0
for a in "$@"; do
  if [ "$a" = "-S" ]; then need_s=1; fi
  if [ "$a" = "-n" ]; then has_n=1; fi
  if [ "$a" = "kill" ]; then has_kill=1; fi
done
if [ "$need_s" = 1 ]; then
  IFS= read -r _pw || true
  if [ "${V2_TUI_FAKE_BAD_PASS:-0}" = 1 ]; then
    unset _pw
    echo "sudo: 3 incorrect password attempts" >&2
    exit 1
  fi
  if [ -n "${V2_TUI_FAKE_PASS:-}" ] && [ "$_pw" != "${V2_TUI_FAKE_PASS}" ]; then
    unset _pw
    echo "sudo: 3 incorrect password attempts" >&2
    exit 1
  fi
  unset _pw
fi
if [ "$has_n" = 1 ] && [ "$has_kill" = 1 ] && [ "${V2_TUI_FAKE_N_KILL_FAIL:-0}" = 1 ]; then
  exit 1
fi
while [ $# -gt 0 ]; do
  case "$1" in
    -n|-S) shift ;;
    -p) shift; if [ $# -gt 0 ]; then shift; fi ;;
    --preserve-env=*) shift ;;
    --preserve-env) shift; if [ $# -gt 0 ]; then shift; fi ;;
    kill)
      shift
      if [ -x /bin/kill ]; then exec /bin/kill "$@"; fi
      exec /usr/bin/kill "$@"
      ;;
    /bin/sh)
      shift
      exec /bin/sh "$@"
      ;;
    *) shift ;;
  esac
done
exit 1
"#;

    const FAKE_V2RAY: &str = r#"#!/bin/sh
echo "V2Ray 5.57.2 (v2-core Pure Rust) started"
echo "strict=${V2RAY_TUN_STRICT:-0} magnet=${V2RAY_TUN_DARWIN_DNS_MAGNET:-0}" >&2
trap 'exit 0' INT TERM
while true; do
  sleep 1
done
"#;

    fn write_exec(path: &Path, body: &str) {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).unwrap();
        }
        std::fs::write(path, body).unwrap();
        let mut perms = std::fs::metadata(path).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(path, perms).unwrap();
    }

    fn install_fake_v2ray(home: &Path) -> PathBuf {
        let bin = fetch_v2::default_v2ray_bin(home);
        write_exec(&bin, FAKE_V2RAY);
        bin
    }

    fn install_fake_sudo(home: &Path) -> PathBuf {
        let dir = home.join("fake-bin");
        write_exec(&dir.join("sudo"), FAKE_SUDO);
        dir
    }

    fn default_prepared(home: &Path) -> PreparedStart {
        let bin = fetch_v2::default_v2ray_bin(home);
        let cfg = client_config_path(home);
        let v5_json = config_gen::to_v5_json(&FormState::default(), None).unwrap();
        PreparedStart {
            argv: start_argv(&bin, &cfg),
            ruleset_warning: false,
            geoip_skipped: 0,
            route_path: None,
            v5_json,
            darwin_dns_magnet: false,
        }
    }

    #[test]
    fn classify_privilege_variants() {
        assert_eq!(classify_privilege(0, false), Privilege::Root);
        assert_eq!(classify_privilege(1000, true), Privilege::SudoCached);
        assert_eq!(classify_privilege(1000, false), Privilege::NeedPassword);
        assert!(!Privilege::Root.via_sudo());
        assert!(Privilege::SudoCached.via_sudo());
        assert!(Privilege::NeedPassword.needs_password());
    }

    #[test]
    fn wrapper_argv_preserves_env_and_uses_echo_pid_exec() {
        let home = PathBuf::from("/tmp/v2-tui-wrap");
        let prepared = default_prepared(&home);
        let cached = wrapper_argv(&prepared, Privilege::SudoCached);
        assert!(cached.contains(&"sudo".to_string()));
        assert!(cached.contains(&"-n".to_string()));
        assert!(cached.iter().any(|a| a.contains("V2RAY_TUN_STRICT")
            && a.contains("V2RAY_TUN_DARWIN_DNS_MAGNET")
            && a.contains("V2RAY_LOG_LEVEL")));
        let script = inner(&cached);
        assert!(script.contains("echo $$; exec"), "{script}");
        assert!(script.contains("run -c"), "{script}");
        assert!(!has_sigkill(&cached));

        let pass = wrapper_argv(&prepared, Privilege::NeedPassword);
        assert!(pass.contains(&"-S".to_string()));
        assert!(!pass.contains(&"-n".to_string()));
        let p = pass.iter().position(|a| a == "-p").unwrap();
        assert_eq!(pass.get(p + 1).map(String::as_str), Some(""));
    }

    #[test]
    fn no_tun_json_refuses_sudo() {
        let home = PathBuf::from("/tmp/v2-tui-no-tun");
        let mut prepared = default_prepared(&home);
        prepared.v5_json = r#"{"outbounds":[{"tag":"direct","protocol":"freedom"}]}"#.into();
        assert!(!json_has_tun(&prepared.v5_json));
        assert!(plan_launch(&home, &prepared, Privilege::SudoCached).is_err());
    }

    #[test]
    fn stop_argv_never_uses_sigkill() {
        let a = stop_argv(42, true);
        assert_eq!(a, ["sudo", "-n", "kill", "-INT", "42"]);
        assert!(!has_sigkill(&a));
        let t = term_argv(42, true);
        assert_eq!(t, ["sudo", "-n", "kill", "-TERM", "42"]);
        assert!(!has_sigkill(&t));
        let sa = stop_s_argv(42);
        assert_eq!(sa, ["sudo", "-S", "-p", "", "kill", "-INT", "42"]);
        assert!(!has_sigkill(&sa));
        let st = term_s_argv(42);
        assert_eq!(st, ["sudo", "-S", "-p", "", "kill", "-TERM", "42"]);
        assert!(!has_sigkill(&st));
    }

    #[test]
    fn mocked_sudo_spawn_passes_env_captures_logs_never_leaks_password_and_stops() {
        let home = temp_home("mock-spawn");
        install_fake_v2ray(&home);
        let fake_bin = install_fake_sudo(&home);

        let mut form = FormState::default();
        form.darwin_dns_magnet = true;
        let prepared = prepare_start(&home, &form).unwrap();
        let plan = plan_launch(&home, &prepared, Privilege::NeedPassword).unwrap();

        let secret = "uniq-v2-sudo-pw-test-42";
        let mut proc = spawn_v2ray(
            &plan,
            Some(Zeroizing::new(secret.into())),
            SpawnOpts {
                path_prepend: Some(fake_bin.clone()),
                extra_env: vec![
                    ("V2_TUI_FAKE_PASS".into(), secret.into()),
                    ("V2_TUI_FAKE_N_KILL_FAIL".into(), "1".into()),
                ],
            },
        )
        .expect("spawn fake v2ray");

        let pid_str = proc.v2ray_pid.to_string();
        assert!(pid_file_path(&home).is_file());

        // Verify password never written to any file in ~/.v2
        for ent in std::fs::read_dir(home.join(".v2")).unwrap().flatten() {
            if ent.path().is_file() {
                let body = std::fs::read_to_string(ent.path()).unwrap_or_default();
                assert!(!body.contains(secret));
            }
        }

        // Wait for logs and verify env vars reached fake v2ray without pid line
        let mut blob = String::new();
        for _ in 0..80 {
            thread::sleep(Duration::from_millis(50));
            for line in proc.take_log_lines() {
                blob.push_str(&line);
                blob.push('\n');
            }
            if blob.contains("Pure Rust) started") && blob.contains("strict=1 magnet=1") {
                break;
            }
        }
        assert!(blob.contains("Pure Rust) started"), "{blob}");
        assert!(blob.contains("strict=1 magnet=1"), "{blob}");
        assert!(!blob.lines().any(|l| l.trim() == pid_str), "pid leaked into logs");

        // Stop without password -> NeedsPassword
        assert_eq!(
            proc.stop(Duration::from_secs(2), None).unwrap(),
            StopResult::NeedsPassword
        );
        assert!(proc.is_alive());

        // Wrong password -> PasswordRejected
        assert_eq!(
            proc.stop(Duration::from_secs(2), Some(Zeroizing::new("bad".into())))
                .unwrap(),
            StopResult::PasswordRejected
        );
        assert!(proc.is_alive());

        // Correct password -> Exited & pid file cleaned
        assert_eq!(
            proc.stop(Duration::from_secs(3), Some(Zeroizing::new(secret.into())))
                .unwrap(),
            StopResult::Exited
        );
        assert!(!proc.is_alive());
        assert!(!pid_file_path(&home).exists());
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn instance_lock_and_ps_parser_work() {
        let home = temp_home("lock");
        let lock1 = acquire_lock_file(&home).unwrap();
        let lock_path = tui_lock_path(&home);
        let mode = std::fs::metadata(&lock_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert!(acquire_lock_file(&home).is_err());
        drop(lock1);
        let lock2 = acquire_lock_file(&home).unwrap();
        drop(lock2);
        let _ = std::fs::remove_dir_all(&home);

        let sample = " 1000 100 S+ /home/u/.v2/bin/v2-tui\n 1000 101 Z+ v2-tui\n 1001 102 S+ v2-tui\n";
        assert_eq!(parse_other_v2_tui_pid(sample, 1000, 999), Some(100));
        assert_eq!(parse_other_v2_tui_pid(sample, 1000, 100), None);
        assert!(cmdline_is_v2ray_run("/home/u/.v2/bin/v2ray run -c /home/u/.v2/client.v5.json"));
        assert!(cmdline_is_v2ray_run("/usr/local/bin/v2-core run -c cfg.json"));
        assert!(!cmdline_is_v2ray_run("/bin/sleep 30"));
    }

    #[test]
    fn instance_lock_is_cloexec_not_inherited_by_child() {
        let home = temp_home("cloexec");
        let lock1 = acquire_lock_file(&home).expect("first lock");

        let mut child = Command::new("/bin/sleep")
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn child while holding tui.lock");
        drop(lock1);
        assert!(child.try_wait().unwrap().is_none(), "child is still alive");

        let lock2 = acquire_lock_file(&home)
            .expect("child process must not inherit tui.lock fd across exec (FD_CLOEXEC)");
        let _ = child.kill();
        let _ = child.wait();
        drop(lock2);
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn orphan_pid_persists_on_failed_quit_and_can_be_adopted_and_stopped() {
        let home = temp_home("adopt-orphan");
        install_fake_v2ray(&home);
        let fake_bin = install_fake_sudo(&home);

        let form = FormState::default();
        let prepared = prepare_start(&home, &form).unwrap();
        let plan = plan_launch(&home, &prepared, Privilege::NeedPassword).unwrap();
        let secret = "uniq-v2-adopt-pw";
        let extra = vec![
            ("V2_TUI_FAKE_N_KILL_FAIL".into(), "1".into()),
            ("V2_TUI_FAKE_PASS".into(), secret.into()),
        ];

        let proc = spawn_v2ray(
            &plan,
            Some(Zeroizing::new(secret.into())),
            SpawnOpts {
                path_prepend: Some(fake_bin.clone()),
                extra_env: extra.clone(),
            },
        )
        .expect("spawn fake v2ray");
        let pid = proc.v2ray_pid;
        assert!(pid_file_path(&home).is_file());

        let mut session = StartSession::new();
        session.record_child(proc);
        assert!(session.quit(), "-n fails so quit reports still running");
        assert!(pid_file_path(&home).is_file());

        let mut adopted = probe_orphan_v2ray_with_opts(
            &home,
            SpawnOpts {
                path_prepend: Some(fake_bin),
                extra_env: extra,
            },
            |p| p == pid && pid_is_alive(p),
        )
        .expect("adopt live orphan v2ray");
        assert_eq!(adopted.v2ray_pid, pid);
        assert!(adopted.is_alive());
        assert_eq!(
            adopted.stop(Duration::from_secs(2), None).unwrap(),
            StopResult::NeedsPassword
        );
        assert_eq!(
            adopted
                .stop(Duration::from_secs(3), Some(Zeroizing::new(secret.into())))
                .unwrap(),
            StopResult::Exited
        );
        unsafe {
            libc::kill(pid as libc::pid_t, libc::SIGTERM);
        }
        assert!(!pid_file_path(&home).exists());
        let _ = std::fs::remove_dir_all(&home);
    }
}
