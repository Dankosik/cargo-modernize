//! Bounded, arg-vector-only subprocess execution with output byte caps, timeout, and diagnostic
//! stderr sanitization.

use std::ffi::OsStr;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use thiserror::Error;

/// Default maximum captured stdout bytes (`32 MiB`).
pub const DEFAULT_MAX_STDOUT_BYTES: usize = 32 * 1024 * 1024;
/// Default maximum captured stderr bytes (`1 MiB`).
pub const DEFAULT_MAX_STDERR_BYTES: usize = 1024 * 1024;
/// Default maximum byte length of sanitized stderr included in diagnostics (`4 KiB`).
pub const DEFAULT_DIAGNOSTIC_STDERR_BYTES: usize = 4096;
/// Default wall-clock execution timeout for bounded subprocesses (`60s`).
pub const DEFAULT_COMMAND_TIMEOUT: Duration = Duration::from_secs(60);

const READ_CHUNK_BYTES: usize = 8192;
const MAX_POLL_INTERVAL: Duration = Duration::from_millis(10);
const CLEANUP_JOIN_GRACE: Duration = Duration::from_millis(50);

/// Subprocess output stream identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputStream {
    Stdout,
    Stderr,
}

impl fmt::Display for OutputStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Stdout => f.write_str("stdout"),
            Self::Stderr => f.write_str("stderr"),
        }
    }
}

/// Behavior when a child process exceeds its configured stream byte limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OutputOverflow {
    /// Terminate the child and return [`ProcessError::OutputTooLarge`].
    #[default]
    Reject,
    /// Retain at most `max_*_bytes` in memory, mark the output truncated, and discard remaining bytes.
    Truncate,
}

/// Policy controlling `RUSTUP_AUTO_INSTALL` for bounded child processes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RustupAutoInstall {
    /// Inherit the parent environment unchanged.
    #[default]
    Inherit,
    /// Set `RUSTUP_AUTO_INSTALL=0` so `cargo`/`rustc` never trigger implicit toolchain downloads.
    Disable,
}

/// Configuration for [`run_command_bounded`].
#[derive(Debug, Clone)]
pub struct BoundedCommandOptions<'a> {
    /// Optional working directory for the child process.
    pub cwd: Option<&'a Path>,
    /// Additional environment variables applied to the child process.
    pub env: &'a [(&'a OsStr, &'a OsStr)],
    /// Whether to inject `RUSTUP_AUTO_INSTALL=0`.
    pub rustup_auto_install: RustupAutoInstall,
    /// Maximum stdout bytes retained in memory.
    pub max_stdout_bytes: usize,
    /// Maximum stderr bytes retained in memory.
    pub max_stderr_bytes: usize,
    /// Policy when stdout exceeds `max_stdout_bytes`.
    pub stdout_overflow: OutputOverflow,
    /// Policy when stderr exceeds `max_stderr_bytes`.
    pub stderr_overflow: OutputOverflow,
    /// Maximum wall-clock execution time before the child is terminated.
    pub timeout: Duration,
}

impl Default for BoundedCommandOptions<'_> {
    fn default() -> Self {
        Self {
            cwd: None,
            env: &[],
            rustup_auto_install: RustupAutoInstall::Inherit,
            max_stdout_bytes: DEFAULT_MAX_STDOUT_BYTES,
            max_stderr_bytes: DEFAULT_MAX_STDERR_BYTES,
            stdout_overflow: OutputOverflow::Reject,
            stderr_overflow: OutputOverflow::Truncate,
            timeout: DEFAULT_COMMAND_TIMEOUT,
        }
    }
}

/// Captured result of a bounded child process invocation.
#[derive(Debug, Clone)]
pub struct BoundedCommandOutput {
    pub status: ExitStatus,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
}

impl BoundedCommandOutput {
    /// Formats a bounded, control-character-stripped, credential-redacted stderr snippet suitable
    /// for CLI or library diagnostics.
    #[must_use]
    pub fn stderr_diagnostic(&self, max_bytes: usize) -> String {
        format_stderr_diagnostic(&self.stderr, self.stderr_truncated, max_bytes)
    }
}

/// Failure returned by [`run_command_bounded`].
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ProcessError {
    /// Failed to spawn the child executable or its output reader threads.
    #[error("failed to spawn `{}`", program.display())]
    Spawn {
        program: PathBuf,
        #[source]
        source: io::Error,
    },

    /// Child process did not exit within `timeout` and was terminated.
    #[error("command `{}` timed out after {}ms", program.display(), timeout.as_millis())]
    TimedOut { program: PathBuf, timeout: Duration },

    /// Child process exceeded a stream byte cap configured with [`OutputOverflow::Reject`].
    #[error(
        "command `{}` exceeded the {limit}-byte {stream} output limit",
        program.display()
    )]
    OutputTooLarge {
        program: PathBuf,
        stream: OutputStream,
        limit: usize,
    },

    /// Failed while polling or waiting for the child process.
    #[error("failed waiting for `{}`", program.display())]
    Wait {
        program: PathBuf,
        #[source]
        source: io::Error,
    },

    /// Failed reading captured output from a child stream.
    #[error("failed reading {stream} from `{}`", program.display())]
    ReadOutput {
        program: PathBuf,
        stream: OutputStream,
        #[source]
        source: io::Error,
    },
}

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        let Some(child) = self.0.as_mut() else {
            return Err(io::Error::other("child handle already consumed"));
        };
        let status = child.try_wait()?;
        if status.is_some() {
            self.0 = None;
        }
        Ok(status)
    }

    fn kill_and_wait(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.kill_and_wait();
    }
}

struct UnparkOnDrop(thread::Thread);

impl Drop for UnparkOnDrop {
    fn drop(&mut self) {
        self.0.unpark();
    }
}

enum StreamOutcome {
    Finished { bytes: Vec<u8>, truncated: bool },
    TooLarge,
    Io(io::Error),
}

fn spawn_stream_reader<R: io::Read + Send + 'static>(
    name: &str,
    mut reader: R,
    max_bytes: usize,
    overflow: OutputOverflow,
    reject_flag: Arc<AtomicBool>,
    cancel_flag: Arc<AtomicBool>,
    waiter: thread::Thread,
) -> io::Result<JoinHandle<StreamOutcome>> {
    thread::Builder::new()
        .name(name.to_string())
        .spawn(move || {
            let _wake = UnparkOnDrop(waiter);
            let mut out = Vec::with_capacity(max_bytes.min(READ_CHUNK_BYTES));
            let mut chunk = [0u8; READ_CHUNK_BYTES];
            let mut truncated = false;

            loop {
                if cancel_flag.load(Ordering::Acquire) {
                    return StreamOutcome::Finished {
                        bytes: out,
                        truncated,
                    };
                }
                match reader.read(&mut chunk) {
                    Ok(0) => {
                        return StreamOutcome::Finished {
                            bytes: out,
                            truncated,
                        };
                    }
                    Ok(n) => {
                        let slice = &chunk[..n];
                        let remaining = max_bytes.saturating_sub(out.len());
                        if slice.len() <= remaining {
                            out.extend_from_slice(slice);
                        } else {
                            match overflow {
                                OutputOverflow::Reject => {
                                    reject_flag.store(true, Ordering::Release);
                                    return StreamOutcome::TooLarge;
                                }
                                OutputOverflow::Truncate => {
                                    if remaining > 0 {
                                        out.extend_from_slice(&slice[..remaining]);
                                    }
                                    truncated = true;
                                }
                            }
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return StreamOutcome::Io(e),
                }
            }
        })
}

fn join_reader(
    handle: JoinHandle<StreamOutcome>,
    program: &Path,
    stream: OutputStream,
) -> Result<StreamOutcome, ProcessError> {
    handle.join().map_err(|_| ProcessError::ReadOutput {
        program: program.to_path_buf(),
        stream,
        source: io::Error::other("output reader thread panicked"),
    })
}

fn join_single_reader_bounded(handle: JoinHandle<StreamOutcome>, grace: Duration) {
    let start = Instant::now();
    let mut poll_delay = Duration::from_millis(1);
    while !handle.is_finished() {
        let elapsed = start.elapsed();
        if elapsed >= grace {
            return;
        }
        let remaining = grace.saturating_sub(elapsed);
        thread::sleep(poll_delay.min(remaining));
        poll_delay = (poll_delay * 2).min(MAX_POLL_INTERVAL);
    }
    let _ = handle.join();
}

fn finish_readers_bounded(
    stdout_handle: JoinHandle<StreamOutcome>,
    stderr_handle: JoinHandle<StreamOutcome>,
    cancel_flag: &AtomicBool,
    grace: Duration,
) {
    cancel_flag.store(true, Ordering::Release);
    let start = Instant::now();
    let mut poll_delay = Duration::from_millis(1);
    while !(stdout_handle.is_finished() && stderr_handle.is_finished()) {
        let elapsed = start.elapsed();
        if elapsed >= grace {
            break;
        }
        let remaining = grace.saturating_sub(elapsed);
        thread::sleep(poll_delay.min(remaining));
        poll_delay = (poll_delay * 2).min(MAX_POLL_INTERVAL);
    }
    if stdout_handle.is_finished() {
        let _ = stdout_handle.join();
    }
    if stderr_handle.is_finished() {
        let _ = stderr_handle.join();
    }
}

/// Spawns `program` directly with an argument vector (never through a shell), captures stdout and
/// stderr concurrently under strict memory bounds, and enforces `opts.timeout`.
pub fn run_command_bounded<I, S>(
    program: impl AsRef<OsStr>,
    args: I,
    opts: &BoundedCommandOptions<'_>,
) -> Result<BoundedCommandOutput, ProcessError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let prog_os = program.as_ref();
    let prog_path = PathBuf::from(prog_os);

    let mut cmd = Command::new(prog_os);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(cwd) = opts.cwd {
        cmd.current_dir(cwd);
    }
    for &(k, v) in opts.env {
        cmd.env(k, v);
    }
    if opts.rustup_auto_install == RustupAutoInstall::Disable {
        cmd.env("RUSTUP_AUTO_INSTALL", "0");
    }

    let mut child = cmd.spawn().map_err(|source| ProcessError::Spawn {
        program: prog_path.clone(),
        source,
    })?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let mut guard = ChildGuard::new(child);

    let (Some(stdout_pipe), Some(stderr_pipe)) = (stdout_pipe, stderr_pipe) else {
        guard.kill_and_wait();
        return Err(ProcessError::Spawn {
            program: prog_path,
            source: io::Error::other("child stdout/stderr pipes unavailable"),
        });
    };

    let stdout_rejected = Arc::new(AtomicBool::new(false));
    let stderr_rejected = Arc::new(AtomicBool::new(false));
    let cancel_flag = Arc::new(AtomicBool::new(false));
    let waiter = thread::current();

    let stdout_handle = match spawn_stream_reader(
        "cm-proc-stdout",
        stdout_pipe,
        opts.max_stdout_bytes,
        opts.stdout_overflow,
        Arc::clone(&stdout_rejected),
        Arc::clone(&cancel_flag),
        waiter.clone(),
    ) {
        Ok(h) => h,
        Err(source) => {
            guard.kill_and_wait();
            return Err(ProcessError::Spawn {
                program: prog_path,
                source,
            });
        }
    };

    let stderr_handle = match spawn_stream_reader(
        "cm-proc-stderr",
        stderr_pipe,
        opts.max_stderr_bytes,
        opts.stderr_overflow,
        Arc::clone(&stderr_rejected),
        Arc::clone(&cancel_flag),
        waiter,
    ) {
        Ok(h) => h,
        Err(source) => {
            cancel_flag.store(true, Ordering::Release);
            guard.kill_and_wait();
            join_single_reader_bounded(stdout_handle, CLEANUP_JOIN_GRACE);
            return Err(ProcessError::Spawn {
                program: prog_path,
                source,
            });
        }
    };

    let start = Instant::now();
    let mut poll_delay = Duration::from_millis(1);
    let mut eof_poll = Duration::from_micros(250);
    let status = loop {
        if stdout_rejected.load(Ordering::Acquire) {
            guard.kill_and_wait();
            finish_readers_bounded(
                stdout_handle,
                stderr_handle,
                &cancel_flag,
                CLEANUP_JOIN_GRACE,
            );
            return Err(ProcessError::OutputTooLarge {
                program: prog_path,
                stream: OutputStream::Stdout,
                limit: opts.max_stdout_bytes,
            });
        }
        if stderr_rejected.load(Ordering::Acquire) {
            guard.kill_and_wait();
            finish_readers_bounded(
                stdout_handle,
                stderr_handle,
                &cancel_flag,
                CLEANUP_JOIN_GRACE,
            );
            return Err(ProcessError::OutputTooLarge {
                program: prog_path,
                stream: OutputStream::Stderr,
                limit: opts.max_stderr_bytes,
            });
        }

        match guard.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {}
            Err(source) => {
                guard.kill_and_wait();
                finish_readers_bounded(
                    stdout_handle,
                    stderr_handle,
                    &cancel_flag,
                    CLEANUP_JOIN_GRACE,
                );
                return Err(ProcessError::Wait {
                    program: prog_path,
                    source,
                });
            }
        }

        let elapsed = start.elapsed();
        if elapsed >= opts.timeout {
            guard.kill_and_wait();
            finish_readers_bounded(
                stdout_handle,
                stderr_handle,
                &cancel_flag,
                CLEANUP_JOIN_GRACE,
            );
            return Err(ProcessError::TimedOut {
                program: prog_path,
                timeout: opts.timeout,
            });
        }

        let remaining = opts.timeout.saturating_sub(elapsed);
        let delay = if stdout_handle.is_finished() && stderr_handle.is_finished() {
            let d = eof_poll.min(remaining);
            eof_poll = (eof_poll * 2).min(MAX_POLL_INTERVAL);
            d
        } else {
            let d = poll_delay.min(remaining);
            poll_delay = (poll_delay * 2).min(MAX_POLL_INTERVAL);
            d
        };
        thread::park_timeout(delay);
    };

    let mut post_poll = Duration::from_millis(1);
    loop {
        if stdout_rejected.load(Ordering::Acquire) {
            finish_readers_bounded(
                stdout_handle,
                stderr_handle,
                &cancel_flag,
                CLEANUP_JOIN_GRACE,
            );
            return Err(ProcessError::OutputTooLarge {
                program: prog_path,
                stream: OutputStream::Stdout,
                limit: opts.max_stdout_bytes,
            });
        }
        if stderr_rejected.load(Ordering::Acquire) {
            finish_readers_bounded(
                stdout_handle,
                stderr_handle,
                &cancel_flag,
                CLEANUP_JOIN_GRACE,
            );
            return Err(ProcessError::OutputTooLarge {
                program: prog_path,
                stream: OutputStream::Stderr,
                limit: opts.max_stderr_bytes,
            });
        }
        if stdout_handle.is_finished() && stderr_handle.is_finished() {
            break;
        }
        let elapsed = start.elapsed();
        if elapsed >= opts.timeout {
            finish_readers_bounded(stdout_handle, stderr_handle, &cancel_flag, Duration::ZERO);
            return Err(ProcessError::TimedOut {
                program: prog_path,
                timeout: opts.timeout,
            });
        }
        let remaining = opts.timeout.saturating_sub(elapsed);
        thread::park_timeout(post_poll.min(remaining));
        post_poll = (post_poll * 2).min(MAX_POLL_INTERVAL);
    }

    let stdout_res = join_reader(stdout_handle, &prog_path, OutputStream::Stdout)?;
    let stderr_res = join_reader(stderr_handle, &prog_path, OutputStream::Stderr)?;

    let (stdout, stdout_truncated) = match stdout_res {
        StreamOutcome::Finished { bytes, truncated } => (bytes, truncated),
        StreamOutcome::TooLarge => {
            return Err(ProcessError::OutputTooLarge {
                program: prog_path,
                stream: OutputStream::Stdout,
                limit: opts.max_stdout_bytes,
            });
        }
        StreamOutcome::Io(source) => {
            return Err(ProcessError::ReadOutput {
                program: prog_path,
                stream: OutputStream::Stdout,
                source,
            });
        }
    };

    let (stderr, stderr_truncated) = match stderr_res {
        StreamOutcome::Finished { bytes, truncated } => (bytes, truncated),
        StreamOutcome::TooLarge => {
            return Err(ProcessError::OutputTooLarge {
                program: prog_path,
                stream: OutputStream::Stderr,
                limit: opts.max_stderr_bytes,
            });
        }
        StreamOutcome::Io(source) => {
            return Err(ProcessError::ReadOutput {
                program: prog_path,
                stream: OutputStream::Stderr,
                source,
            });
        }
    };

    Ok(BoundedCommandOutput {
        status,
        stdout,
        stderr,
        stdout_truncated,
        stderr_truncated,
    })
}

/// Sanitizes and truncates subprocess stderr for safe inclusion in diagnostics.
///
/// Strips ANSI escape sequences and non-whitespace control characters, redacts URL userinfo
/// credentials (`scheme://user:pass@host` -> `scheme://[REDACTED]@host`, failing closed on
/// truncated unterminated URL authorities), retains at most `max_bytes` of sanitized text on a
/// UTF-8 scalar boundary, and appends `" [truncated]"` when truncated.
#[must_use]
pub fn format_stderr_diagnostic(stderr: &[u8], was_truncated: bool, max_bytes: usize) -> String {
    let trimmed_bytes = trim_ascii_whitespace_bytes(stderr);
    let scan_cap = max_bytes.saturating_mul(16).max(4096);
    let raw_exceeded = trimmed_bytes.len() > scan_cap;
    let slice = &trimmed_bytes[..trimmed_bytes.len().min(scan_cap)];
    let lossy = String::from_utf8_lossy(slice);
    let stripped = strip_ansi_and_controls(&lossy);
    let mut sanitized = redact_url_userinfo(&stripped, was_truncated || raw_exceeded);
    let trimmed_len_before = sanitized.trim().len();
    if trimmed_len_before != sanitized.len() {
        sanitized = sanitized.trim().to_string();
    }

    if sanitized.is_empty() {
        return if was_truncated || raw_exceeded {
            "[truncated]".to_string()
        } else {
            String::new()
        };
    }

    if sanitized.len() > max_bytes || was_truncated || raw_exceeded {
        let mut cut = sanitized.len().min(max_bytes);
        while cut > 0 && !sanitized.is_char_boundary(cut) {
            cut -= 1;
        }
        sanitized.truncate(cut);
        let kept = sanitized.trim_end();
        if kept.is_empty() {
            "[truncated]".to_string()
        } else {
            format!("{kept} [truncated]")
        }
    } else {
        sanitized
    }
}

fn trim_ascii_whitespace_bytes(mut bytes: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = bytes.split_first() {
        if first.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = bytes.split_last() {
        if last.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

fn strip_ansi_and_controls(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    for next in chars.by_ref() {
                        if ('@'..='~').contains(&next) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    chars.next();
                    while let Some(next) = chars.next() {
                        if next == '\x07' {
                            break;
                        }
                        if next == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                _ => {}
            }
            continue;
        }
        if ch == '\n' || ch == '\t' || (!ch.is_control() && ch != '\x7f') {
            out.push(ch);
        }
    }
    out
}

fn redact_url_userinfo(input: &str, input_truncated: bool) -> String {
    if !input.contains("://") {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(scheme_pos) = rest.find("://") {
        let after_scheme = scheme_pos + 3;
        out.push_str(&rest[..after_scheme]);
        let tail = &rest[after_scheme..];
        let authority_end = tail
            .find(|c: char| {
                c.is_whitespace() || matches!(c, '/' | '?' | '#' | '\'' | '"' | '>' | ')')
            })
            .unwrap_or(tail.len());
        let authority = &tail[..authority_end];
        if let Some(at_pos) = authority.rfind('@') {
            out.push_str("[REDACTED]");
            out.push_str(&authority[at_pos..]);
        } else if input_truncated && authority_end == tail.len() {
            out.push_str("[REDACTED]");
        } else {
            out.push_str(authority);
        }
        rest = &tail[authority_end..];
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::{
        BoundedCommandOptions, OutputOverflow, OutputStream, ProcessError, RustupAutoInstall,
        format_stderr_diagnostic, run_command_bounded,
    };
    use std::time::Duration;

    #[test]
    fn missing_executable_returns_spawn_error() {
        let err = run_command_bounded(
            "/nonexistent/cargo-modernize-missing-bin",
            ["--version"],
            &BoundedCommandOptions::default(),
        )
        .expect_err("missing binary must fail");
        assert!(matches!(err, ProcessError::Spawn { .. }));
    }

    #[test]
    fn diagnostic_stderr_strips_ansi_redacts_credentials_and_truncates_utf8() {
        let raw = b"\x1b[31mfatal\x1b[0m: auth failed for https://alice:s3cr3t_tok@example.com/repo.git\x07";
        let clean = format_stderr_diagnostic(raw, false, 4096);
        assert_eq!(
            clean,
            "fatal: auth failed for https://[REDACTED]@example.com/repo.git"
        );
        assert!(!clean.contains("s3cr3t_tok"));
        assert!(!clean.contains('\x1b'));

        let utf8 = "ошибка: длинный вывод".as_bytes();
        let truncated = format_stderr_diagnostic(utf8, false, 9);
        assert!(truncated.ends_with(" [truncated]"), "got: {truncated}");
        assert!(truncated.len() <= 9 + " [truncated]".len());

        let already_trunc = format_stderr_diagnostic(b"short", true, 64);
        assert_eq!(already_trunc, "short [truncated]");
    }

    #[cfg(unix)]
    #[test]
    fn passes_arguments_literally_without_shell_expansion() {
        let out = run_command_bounded(
            "printf",
            ["%s", "; echo should-not-run $(uname)"],
            &BoundedCommandOptions::default(),
        )
        .expect("printf should succeed");
        assert!(out.status.success());
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            "; echo should-not-run $(uname)"
        );
    }

    #[cfg(unix)]
    #[test]
    fn rejects_or_truncates_oversized_stdout() {
        let reject_opts = BoundedCommandOptions {
            max_stdout_bytes: 32,
            stdout_overflow: OutputOverflow::Reject,
            timeout: Duration::from_secs(5),
            ..Default::default()
        };
        let err = run_command_bounded(
            "/bin/sh",
            ["-c", "head -c 4096 /dev/zero | tr '\\0' 'x'"],
            &reject_opts,
        )
        .expect_err("oversized stdout must be rejected under OutputOverflow::Reject");
        assert!(matches!(
            err,
            ProcessError::OutputTooLarge {
                stream: OutputStream::Stdout,
                limit: 32,
                ..
            }
        ));

        let trunc_opts = BoundedCommandOptions {
            max_stdout_bytes: 32,
            stdout_overflow: OutputOverflow::Truncate,
            timeout: Duration::from_secs(5),
            ..Default::default()
        };
        let out = run_command_bounded(
            "/bin/sh",
            ["-c", "head -c 4096 /dev/zero | tr '\\0' 'x'"],
            &trunc_opts,
        )
        .expect("oversized stdout must truncate under OutputOverflow::Truncate");
        assert!(out.status.success());
        assert!(out.stdout_truncated);
        assert_eq!(out.stdout.len(), 32);
        assert!(out.stdout.iter().all(|&b| b == b'x'));
    }

    #[cfg(unix)]
    #[test]
    fn enforces_timeout_and_rustup_auto_install_env() {
        let timeout_opts = BoundedCommandOptions {
            timeout: Duration::from_millis(80),
            ..Default::default()
        };
        let err = run_command_bounded("sleep", ["5"], &timeout_opts)
            .expect_err("sleeping child must time out");
        assert!(matches!(err, ProcessError::TimedOut { .. }));

        let env_override = [(
            std::ffi::OsStr::new("RUSTUP_AUTO_INSTALL"),
            std::ffi::OsStr::new("1"),
        )];
        let env_opts = BoundedCommandOptions {
            env: &env_override,
            rustup_auto_install: RustupAutoInstall::Disable,
            timeout: Duration::from_secs(5),
            ..Default::default()
        };
        let out = run_command_bounded(
            "/bin/sh",
            ["-c", "printf %s \"$RUSTUP_AUTO_INSTALL\""],
            &env_opts,
        )
        .expect("env inspection should succeed");
        assert!(out.status.success());
        assert_eq!(out.stdout, b"0");
    }

    #[test]
    fn diagnostic_stderr_fails_closed_on_padded_or_truncated_url_credentials() {
        let mut ansi_padded = Vec::new();
        for _ in 0..44 {
            ansi_padded.extend_from_slice(b"\x1b[31m");
        }
        ansi_padded.extend_from_slice(b"https://alice:s3cr3t_token_123456@example.com/repo.git");
        let ansi_clean = format_stderr_diagnostic(&ansi_padded, false, 64);
        assert!(
            !ansi_clean.contains("s3cr3t_token"),
            "ANSI-padded secret leaked: {ansi_clean}"
        );
        assert_eq!(ansi_clean, "https://[REDACTED]@example.com/repo.git");

        let mut space_padded = vec![b' '; 230];
        space_padded.extend_from_slice(b"https://alice:s3cr3t_token_123456@example.com/repo.git");
        let space_clean = format_stderr_diagnostic(&space_padded, false, 64);
        assert!(
            !space_clean.contains("s3cr3t_token"),
            "space-padded secret leaked: {space_clean}"
        );
        assert_eq!(space_clean, "https://[REDACTED]@example.com/repo.git");

        let mut huge_ansi_padded = Vec::new();
        for _ in 0..816 {
            huge_ansi_padded.extend_from_slice(b"\x1b[31m");
        }
        huge_ansi_padded
            .extend_from_slice(b"https://alice:s3cr3t_token_123456@example.com/repo.git");
        let huge_clean = format_stderr_diagnostic(&huge_ansi_padded, false, 64);
        assert!(
            !huge_clean.contains("alice") && !huge_clean.contains("s3"),
            "scan-cap-sliced ANSI-padded secret leaked: {huge_clean}"
        );
        assert_eq!(huge_clean, "https://[REDACTED] [truncated]");

        let stream_cut = b"fatal: https://ghp_secret12345";
        let cut_clean = format_stderr_diagnostic(stream_cut, true, 64);
        assert!(
            !cut_clean.contains("ghp_secret12345"),
            "stream-truncated URL secret leaked: {cut_clean}"
        );
        assert_eq!(cut_clean, "fatal: https://[REDACTED] [truncated]");

        let terminated_cut = b"fatal: https://github.com/org/repo-name";
        let term_clean = format_stderr_diagnostic(terminated_cut, true, 64);
        assert_eq!(
            term_clean,
            "fatal: https://github.com/org/repo-name [truncated]"
        );
    }

    #[cfg(unix)]
    #[test]
    fn timeout_and_overflow_do_not_hang_when_grandchild_keeps_pipes_open() {
        let timeout_opts = BoundedCommandOptions {
            timeout: Duration::from_millis(80),
            ..Default::default()
        };

        let t0 = std::time::Instant::now();
        let err_fg = run_command_bounded("/bin/sh", ["-c", "sleep 5; true"], &timeout_opts)
            .expect_err("foreground grandchild must time out without hanging on pipe EOF");
        let elapsed_fg = t0.elapsed();
        assert!(matches!(err_fg, ProcessError::TimedOut { .. }));
        assert!(
            elapsed_fg < Duration::from_secs(1),
            "foreground grandchild timeout blocked for {elapsed_fg:?}"
        );

        let t1 = std::time::Instant::now();
        let err_bg = run_command_bounded("/bin/sh", ["-c", "sleep 5 &"], &timeout_opts)
            .expect_err("background grandchild holding pipes must time out");
        let elapsed_bg = t1.elapsed();
        assert!(matches!(err_bg, ProcessError::TimedOut { .. }));
        assert!(
            elapsed_bg < Duration::from_secs(1),
            "background grandchild timeout blocked for {elapsed_bg:?}"
        );

        let overflow_opts = BoundedCommandOptions {
            max_stdout_bytes: 32,
            stdout_overflow: OutputOverflow::Reject,
            timeout: Duration::from_secs(5),
            ..Default::default()
        };
        let t2 = std::time::Instant::now();
        let err_ov = run_command_bounded(
            "/bin/sh",
            [
                "-c",
                "sleep 5 >/dev/null & head -c 4096 /dev/zero | tr '\\0' 'x'",
            ],
            &overflow_opts,
        )
        .expect_err("overflow must reject promptly even if grandchild holds stderr open");
        let elapsed_ov = t2.elapsed();
        assert!(matches!(
            err_ov,
            ProcessError::OutputTooLarge {
                stream: OutputStream::Stdout,
                limit: 32,
                ..
            }
        ));
        assert!(
            elapsed_ov < Duration::from_secs(1),
            "overflow reject with grandchild blocked for {elapsed_ov:?}"
        );
    }
}
