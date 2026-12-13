//! Shared CLI integration-test harness unifying binary execution, `RUSTUP_AUTO_INSTALL=0` and
//! `--ignore-clippy-conf-dir` isolation, Git helpers, and Clippy JSON fixture generation.

use serde_json::json;
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

// Shared across integration test binaries; individual test crates use subsets of these helpers.
#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct CmdOutput {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

#[allow(dead_code)]
impl CmdOutput {
    pub fn success(&self) -> bool {
        self.code == 0
    }
}

#[allow(dead_code)]
pub fn cargo_modernize_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_cargo-modernize"))
}

#[allow(dead_code)]
pub fn write_file_all(path: &Path, bytes: impl AsRef<[u8]>) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(path, bytes).expect("write file");
}

#[allow(dead_code)]
pub fn modernize_cmd(cwd: &Path) -> Command {
    let mut cmd = Command::new(cargo_modernize_bin());
    cmd.current_dir(cwd)
        .env("RUSTUP_AUTO_INSTALL", "0")
        .env_remove("CLIPPY_CONF_DIR");
    cmd
}

#[allow(dead_code)]
fn push_isolated_args(cmd: &mut Command, args: &[&str]) {
    let has_ignore_flag = args.contains(&"--ignore-clippy-conf-dir");
    if let Some((&"modernize", rest)) = args.split_first() {
        cmd.arg("modernize");
        if !has_ignore_flag {
            cmd.arg("--ignore-clippy-conf-dir");
        }
        cmd.args(rest);
    } else {
        if !has_ignore_flag {
            cmd.arg("--ignore-clippy-conf-dir");
        }
        cmd.args(args);
    }
}

#[allow(dead_code)]
pub fn run_modernize(cwd: &Path, args: &[&str]) -> CmdOutput {
    run_modernize_with_env(cwd, args, &[] as &[(&str, &str)])
}

#[allow(dead_code)]
pub fn run_modernize_with_env<K, V>(cwd: &Path, args: &[&str], envs: &[(K, V)]) -> CmdOutput
where
    K: AsRef<OsStr>,
    V: AsRef<OsStr>,
{
    let mut cmd = modernize_cmd(cwd);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    push_isolated_args(&mut cmd, args);
    let out = cmd.output().expect("spawn cargo-modernize");
    CmdOutput {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

#[allow(dead_code)]
pub fn run_modernize_with_stdin(cwd: &Path, args: &[&str], stdin_bytes: &[u8]) -> CmdOutput {
    let mut cmd = modernize_cmd(cwd);
    push_isolated_args(&mut cmd, args);
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn cargo-modernize");
    child
        .stdin
        .take()
        .expect("child stdin")
        .write_all(stdin_bytes)
        .expect("write stdin");
    let out = child.wait_with_output().expect("wait cargo-modernize");
    CmdOutput {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

#[allow(dead_code)]
pub fn run_git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(dir)
        .env("GIT_AUTHOR_NAME", "Test Author")
        .env("GIT_AUTHOR_EMAIL", "test@example.com")
        .env("GIT_COMMITTER_NAME", "Test Author")
        .env("GIT_COMMITTER_EMAIL", "test@example.com")
        .args(args)
        .output()
        .expect("spawn git");
    assert!(
        out.status.success(),
        "`git {:?}` failed in `{}`:\nstdout: {}\nstderr: {}",
        args,
        dir.display(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[allow(dead_code)]
pub fn init_clean_git_repo(dir: &Path) {
    run_git(dir, &["init", "-q", "-b", "main"]);
    run_git(dir, &["add", "."]);
    run_git(dir, &["commit", "-q", "-m", "init"]);
}

#[allow(dead_code)]
pub fn git_file_url(path: &Path) -> String {
    let raw = path.display().to_string();
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    let unix = stripped.replace('\\', "/");
    if unix.starts_with('/') {
        format!("file://{unix}")
    } else {
        format!("file:///{unix}")
    }
}

#[allow(dead_code)]
pub struct ClippySpanFixture<'a> {
    pub file_name: &'a str,
    pub line_start: usize,
    pub line_end: usize,
    pub byte_start: usize,
    pub byte_end: usize,
    pub lint_code: &'a str,
    pub level: &'a str,
    pub suggested_replacement: Option<&'a str>,
}

#[allow(dead_code)]
pub fn make_clippy_json_envelope(
    manifest_path: &Path,
    src_path: &Path,
    span: &ClippySpanFixture<'_>,
    extra_children: Vec<serde_json::Value>,
) -> serde_json::Value {
    let mut children = Vec::new();
    if let Some(repl) = span.suggested_replacement {
        children.push(json!({
            "message": "try this",
            "code": null,
            "level": "help",
            "spans": [{
                "file_name": span.file_name,
                "byte_start": span.byte_start,
                "byte_end": span.byte_end,
                "line_start": span.line_start,
                "line_end": span.line_end,
                "column_start": 1,
                "column_end": 10,
                "is_primary": true,
                "text": [],
                "label": null,
                "suggested_replacement": repl,
                "suggestion_applicability": "MachineApplicable",
                "expansion": null
            }],
            "children": [],
            "rendered": null
        }));
    }
    children.extend(extra_children);

    json!({
        "reason": "compiler-message",
        "package_id": "path+file:///tmp/demo#demo@0.1.0",
        "manifest_path": manifest_path.display().to_string(),
        "target": {
            "kind": ["lib"],
            "crate_types": ["lib"],
            "name": "demo",
            "src_path": src_path.display().to_string(),
            "edition": "2024",
            "doc": true,
            "doctest": true,
            "test": true
        },
        "message": {
            "message": format!("clippy lint {}", span.lint_code),
            "code": {
                "code": span.lint_code,
                "explanation": null
            },
            "level": span.level,
            "spans": [{
                "file_name": span.file_name,
                "byte_start": span.byte_start,
                "byte_end": span.byte_end,
                "line_start": span.line_start,
                "line_end": span.line_end,
                "column_start": 1,
                "column_end": 10,
                "is_primary": true,
                "text": [],
                "label": null,
                "suggested_replacement": null,
                "suggestion_applicability": null,
                "expansion": null
            }],
            "children": children,
            "rendered": null
        }
    })
}

#[allow(dead_code)]
pub fn make_clippy_json_line(span: &ClippySpanFixture<'_>) -> String {
    let env = make_clippy_json_envelope(
        Path::new("/tmp/demo/Cargo.toml"),
        Path::new("/tmp/demo/src/lib.rs"),
        span,
        Vec::new(),
    );
    serde_json::to_string(&env).expect("serialize clippy json line")
}

#[allow(dead_code)]
pub fn parse_json_lines(stdout: &str) -> Vec<serde_json::Value> {
    stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid JSON line"))
        .collect()
}

#[allow(dead_code)]
pub fn snapshot_tree_bytes(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    fn walk(base: &Path, dir: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
        let mut entries: Vec<_> = fs::read_dir(dir)
            .expect("read_dir")
            .map(|e| e.expect("dir entry").path())
            .collect();
        entries.sort();
        for p in entries {
            if p.is_dir() {
                walk(base, &p, out);
            } else {
                let rel = p.strip_prefix(base).expect("strip_prefix").to_path_buf();
                out.insert(rel, fs::read(&p).expect("read bytes"));
            }
        }
    }
    let mut map = BTreeMap::new();
    walk(root, root, &mut map);
    map
}
