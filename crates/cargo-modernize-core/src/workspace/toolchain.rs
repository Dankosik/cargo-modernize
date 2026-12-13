//! `rust-toolchain[.toml]`, `clippy.toml` MSRV, crate-root `#![clippy::msrv]`,
//! and bounded `rustc --version` resolution (`RUSTUP_AUTO_INSTALL=0`).

use super::{DiscoveryCtx, VersionBasis, first_non_empty_line};
use crate::context::{compact_attr_tokens, parse_clippy_msrv_attr};
use crate::fs_util::{MAX_FILE_BYTES, read_bounded_utf8, strip_utf8_bom};
use crate::inventory::RustMinorVersion;
use crate::panic_util::run_with_silent_catch_unwind;
use crate::path_util::{CanonicalRoot, PathContainmentError};
use crate::process_util::{
    BoundedCommandOptions, DEFAULT_DIAGNOSTIC_STDERR_BYTES, OutputOverflow, RustupAutoInstall,
    run_command_bounded,
};
use crate::syntax_adapter::{RustEdition, SyntaxKind, Utf8BomText, parse_source_file};
use std::env;
use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::time::Duration;
use toml_edit::{DocumentMut, Item};

const RUSTC_VERSION_MAX_BYTES: usize = 64 * 1024;
const RUSTC_VERSION_TIMEOUT: Duration = Duration::from_secs(15);
const CRATE_PREAMBLE_PEEK_BYTES: usize = 8 * 1024;

/// Parsed `rust-toolchain.toml` or `rust-toolchain` channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ToolchainChannel {
    /// Pin like `"1.85.0"` or `"1.75.0-x86_64-unknown-linux-gnu"`.
    Numeric {
        version: RustMinorVersion,
        raw: String,
    },
    /// Pin like `"nightly-2023-06-01"` or `"nightly-2023-06-01-x86_64-..."`.
    DatedNightly { raw: String },
    /// Unpinned `"nightly"`.
    UnpinnedNightly { raw: String },
    /// Numeric nightly `"1.102.0-nightly"` -> `1.101`.
    NumericNightly {
        effective: RustMinorVersion,
        raw: String,
    },
    /// `"beta"` or `"1.99.0-beta.2"`.
    Beta {
        version: Option<RustMinorVersion>,
        raw: String,
    },
    /// `"stable"` or `"stable-x86_64-..."`.
    Stable { raw: String },
}

#[derive(Debug, Clone)]
pub(super) struct ToolchainSpec {
    pub(super) file_path: PathBuf,
    pub(super) channel: ToolchainChannel,
}

fn read_rust_toolchain_in_dir(
    dir: &Path,
    bound_root: &CanonicalRoot,
    warnings: &mut Vec<String>,
) -> Option<ToolchainSpec> {
    for fname in ["rust-toolchain.toml", "rust-toolchain"] {
        let p = dir.join(fname);
        let contained = match bound_root.contain(&p) {
            Ok(c) if c.as_path().is_file() => c,
            Err(PathContainmentError::EscapesRoot { resolved, .. }) => {
                warnings.push(format!(
                    "skipped `{}` because canonical path `{}` escapes workspace ceiling `{}`",
                    p.display(),
                    resolved.display(),
                    bound_root.as_path().display()
                ));
                continue;
            }
            _ => continue,
        };
        let raw = match read_bounded_utf8(contained.as_path(), MAX_FILE_BYTES) {
            Ok(s) => s,
            Err(err) => {
                warnings.push(format!("failed to read `{}`: {err}", p.display()));
                continue;
            }
        };
        if let Some(channel) = parse_rust_toolchain_str(&raw) {
            return Some(ToolchainSpec {
                file_path: contained.into_path_buf(),
                channel,
            });
        }
    }
    None
}

pub(super) fn parse_rust_toolchain_str(raw: &str) -> Option<ToolchainChannel> {
    let body = strip_utf8_bom(raw).trim();
    if body.is_empty() {
        return None;
    }

    let mut non_comment_lines = body
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'));
    let first_line = non_comment_lines.next()?;
    let looks_like_toml = first_line.starts_with('[')
        || first_line.contains('=')
        || non_comment_lines.any(|l| l.starts_with('[') || l.contains('='));

    let channel_str = if looks_like_toml {
        let doc = body.parse::<DocumentMut>().ok()?;
        doc.get("toolchain")
            .and_then(Item::as_table_like)
            .and_then(|t| t.get("channel"))
            .and_then(Item::as_str)
            .or_else(|| doc.get("channel").and_then(Item::as_str))?
            .trim()
            .to_string()
    } else {
        first_line.to_string()
    };

    classify_toolchain_channel(&channel_str)
}

fn classify_toolchain_channel(raw_channel: &str) -> Option<ToolchainChannel> {
    let ch = raw_channel.trim();
    if ch.is_empty() {
        return None;
    }
    let raw = ch.to_string();

    if let Some(rest) = ch.strip_prefix("nightly-") {
        let bytes = rest.as_bytes();
        let is_date = bytes.len() >= 10
            && bytes[0..4].iter().all(u8::is_ascii_digit)
            && bytes[4] == b'-'
            && bytes[5..7].iter().all(u8::is_ascii_digit)
            && bytes[7] == b'-'
            && bytes[8..10].iter().all(u8::is_ascii_digit);
        return Some(if is_date {
            ToolchainChannel::DatedNightly { raw }
        } else {
            ToolchainChannel::UnpinnedNightly { raw }
        });
    }
    if ch == "nightly" {
        return Some(ToolchainChannel::UnpinnedNightly { raw });
    }
    if ch == "beta" || ch.starts_with("beta-") {
        return Some(ToolchainChannel::Beta { version: None, raw });
    }
    if ch == "stable" || ch.starts_with("stable-") {
        return Some(ToolchainChannel::Stable { raw });
    }

    if let Some(after_one) = ch.strip_prefix("1.") {
        let minor_end = after_one
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(after_one.len());
        if minor_end > 0
            && let Ok(minor) = after_one[..minor_end].parse::<u32>()
        {
            let ver = RustMinorVersion::new(1, minor);
            let mut rem = &after_one[minor_end..];
            if let Some(after_dot) = rem.strip_prefix('.') {
                let patch_end = after_dot
                    .find(|c: char| !c.is_ascii_digit())
                    .unwrap_or(after_dot.len());
                rem = &after_dot[patch_end..];
            }
            if rem.is_empty() {
                return Some(ToolchainChannel::Numeric { version: ver, raw });
            }
            if rem.starts_with("-nightly") {
                let eff = ver.prev_minor().unwrap_or(ver);
                return Some(ToolchainChannel::NumericNightly {
                    effective: eff,
                    raw,
                });
            }
            if rem.starts_with("-beta") {
                return Some(ToolchainChannel::Beta {
                    version: Some(ver),
                    raw,
                });
            }
            if rem.starts_with('-') {
                return Some(ToolchainChannel::Numeric { version: ver, raw });
            }
        }
    }

    None
}

fn parse_clippy_msrv_str(raw: &str) -> Result<Option<RustMinorVersion>, String> {
    let body = strip_utf8_bom(raw);
    let doc = body
        .parse::<DocumentMut>()
        .map_err(|e| format!("invalid TOML: {e}"))?;
    let Some(msrv_str) = doc.get("msrv").and_then(Item::as_str) else {
        return Ok(None);
    };
    Ok(RustMinorVersion::parse_relaxed(msrv_str))
}

fn read_clippy_msrv_in_dir(
    dir: &Path,
    bound_root: &CanonicalRoot,
    warnings: &mut Vec<String>,
) -> Option<(RustMinorVersion, PathBuf)> {
    for fname in ["clippy.toml", ".clippy.toml"] {
        let p = dir.join(fname);
        let contained = match bound_root.contain(&p) {
            Ok(c) if c.as_path().is_file() => c,
            Err(PathContainmentError::EscapesRoot { resolved, .. }) => {
                warnings.push(format!(
                    "skipped `{}` because canonical path `{}` escapes workspace ceiling `{}`",
                    p.display(),
                    resolved.display(),
                    bound_root.as_path().display()
                ));
                continue;
            }
            _ => continue,
        };
        let raw = match read_bounded_utf8(contained.as_path(), MAX_FILE_BYTES) {
            Ok(s) => s,
            Err(err) => {
                warnings.push(format!("failed to read `{}`: {err}", p.display()));
                continue;
            }
        };
        match parse_clippy_msrv_str(&raw) {
            Ok(Some(ver)) => return Some((ver, contained.into_path_buf())),
            Ok(None) => {}
            Err(err) => {
                warnings.push(format!("ignoring malformed `{}` ({err})", p.display()));
            }
        }
    }
    None
}

/// Parses `rustc --version` output (`rustc 1.102.0-nightly ...` -> `1.101`, `1.99.0-beta.2` -> `1.99`).
pub(super) fn parse_rustc_version_output(stdout: &str) -> Option<(RustMinorVersion, String)> {
    let line = stdout.lines().next()?.trim();
    let ver_tok = line.strip_prefix("rustc ")?.split_whitespace().next()?;
    let ch = classify_toolchain_channel(ver_tok)?;
    match ch {
        ToolchainChannel::Numeric { version, raw } => Some((version, raw)),
        ToolchainChannel::NumericNightly { effective, raw } => Some((effective, raw)),
        ToolchainChannel::Beta {
            version: Some(v),
            raw,
        } => Some((v, raw)),
        _ => None,
    }
}

impl DiscoveryCtx<'_> {
    fn read_clippy_msrv_in_dir_cached(
        &mut self,
        dir: &Path,
        bound_root: &CanonicalRoot,
    ) -> Option<(RustMinorVersion, PathBuf)> {
        if let Some(cached) = self.clippy_dir_cache.get(dir) {
            return cached.clone();
        }
        let found = read_clippy_msrv_in_dir(dir, bound_root, self.warnings);
        self.clippy_dir_cache
            .insert(dir.to_path_buf(), found.clone());
        found
    }

    fn find_clippy_msrv_cached(&mut self, pkg_dir: &Path) -> Option<(RustMinorVersion, PathBuf)> {
        if !self.opts.ignore_clippy_conf_dir
            && let Some(conf_dir) = env::var_os("CLIPPY_CONF_DIR")
            && let Ok(conf_root) = CanonicalRoot::try_new(PathBuf::from(conf_dir))
        {
            let dir = conf_root.as_path().to_path_buf();
            if let Some(found) = self.read_clippy_msrv_in_dir_cached(&dir, &conf_root) {
                return Some(found);
            }
        }

        let ceiling_root = self.canon_ceiling.clone();
        let mut cur = Some(pkg_dir);
        while let Some(d) = cur {
            if let Some(found) = self.read_clippy_msrv_in_dir_cached(d, &ceiling_root) {
                return Some(found);
            }
            if d == ceiling_root.as_path() {
                break;
            }
            cur = d.parent();
        }
        None
    }

    fn find_rust_toolchain_cached(&mut self, start_dir: &Path) -> Option<ToolchainSpec> {
        let ceiling_root = self.canon_ceiling.clone();
        let mut cur = Some(start_dir);
        while let Some(d) = cur {
            let found = if let Some(cached) = self.toolchain_dir_cache.get(d) {
                cached.clone()
            } else {
                let spec = read_rust_toolchain_in_dir(d, &ceiling_root, self.warnings);
                self.toolchain_dir_cache
                    .insert(d.to_path_buf(), spec.clone());
                spec
            };
            if found.is_some() {
                return found;
            }
            if d == ceiling_root.as_path() {
                break;
            }
            cur = d.parent();
        }
        None
    }

    fn query_active_rustc(&mut self) -> Result<(RustMinorVersion, String), String> {
        if let Some(res) = self.cached_rustc {
            return res.clone();
        }
        let rustc_bin = self
            .opts
            .rustc_bin
            .clone()
            .or_else(|| env::var_os("CARGO_MODERNIZE_RUSTC_BIN").map(PathBuf::from))
            .unwrap_or_else(|| PathBuf::from("rustc"));

        let opts = BoundedCommandOptions {
            cwd: Some(self.workspace_root()),
            rustup_auto_install: RustupAutoInstall::Disable,
            max_stdout_bytes: RUSTC_VERSION_MAX_BYTES,
            max_stderr_bytes: RUSTC_VERSION_MAX_BYTES,
            stdout_overflow: OutputOverflow::Reject,
            stderr_overflow: OutputOverflow::Truncate,
            timeout: RUSTC_VERSION_TIMEOUT,
            ..Default::default()
        };

        let res = run_command_bounded(&rustc_bin, ["--version"], &opts)
            .map_err(|e| format!("failed to run `{}`: {e}", rustc_bin.display()))
            .and_then(|out| {
                if !out.status.success() {
                    let stderr = out.stderr_diagnostic(DEFAULT_DIAGNOSTIC_STDERR_BYTES);
                    return Err(format!(
                        "`{} --version` failed: {}",
                        rustc_bin.display(),
                        first_non_empty_line(&stderr)
                    ));
                }
                let stdout = String::from_utf8_lossy(&out.stdout);
                parse_rustc_version_output(&stdout).ok_or_else(|| {
                    format!("unrecognized `rustc --version` output: {}", stdout.trim())
                })
            });

        *self.cached_rustc = Some(res.clone());
        res
    }

    pub(super) fn resolve_package_basis(
        &mut self,
        pkg_name: &str,
        manifest_path: &Path,
        pkg_dir: &Path,
        pkg_rust_version: Option<RustMinorVersion>,
        publish_is_false: bool,
    ) -> Result<VersionBasis, String> {
        if let Some(assumed) = self.opts.assume_rust_version {
            return Ok(VersionBasis {
                version: assumed,
                reliable: true,
                source_label: "--assume-rust-version".to_string(),
            });
        }

        let ws_root = self.canon_ws_root.clone();
        let clippy_msrv = self
            .find_clippy_msrv_cached(pkg_dir)
            .or_else(|| find_crate_root_clippy_msrv_attr(pkg_dir, &ws_root, self.warnings));
        let toolchain = self.find_rust_toolchain_cached(pkg_dir);

        let declared_msrv = match (pkg_rust_version, &clippy_msrv) {
            (Some(rv), Some((cm, cpath))) => {
                let rel_clippy = cpath
                    .strip_prefix(self.workspace_root())
                    .unwrap_or(cpath)
                    .display()
                    .to_string();
                if rv != *cm {
                    let min_v = rv.min(*cm);
                    self.push_pkg_warning(
                        pkg_name,
                        manifest_path,
                        format!(
                            " has conflicting MSRV declarations: `rust-version = \"{rv}\"` in Cargo.toml vs `msrv = \"{cm}\"` in {rel_clippy}; using conservative minimum Rust {min_v}"
                        ),
                    );
                    Some((
                        min_v,
                        format!("min(rust-version {rv}, {rel_clippy} msrv {cm})"),
                    ))
                } else {
                    Some((rv, "rust-version in Cargo.toml".to_string()))
                }
            }
            (Some(rv), None) => Some((rv, "rust-version in Cargo.toml".to_string())),
            (None, Some((cm, cpath))) => {
                let rel_clippy = cpath
                    .strip_prefix(self.workspace_root())
                    .unwrap_or(cpath)
                    .display()
                    .to_string();
                Some((*cm, format!("msrv in {rel_clippy}")))
            }
            (None, None) => None,
        };

        if let Some((chosen, label)) = declared_msrv {
            if let Some(ToolchainSpec {
                channel: ToolchainChannel::Numeric { version: tc_v, raw },
                ..
            }) = &toolchain
                && *tc_v < chosen
            {
                self.push_pkg_warning(
                    pkg_name,
                    manifest_path,
                    format!(
                        " pins `{raw}` in rust-toolchain, which is older than package MSRV Rust {chosen}"
                    ),
                );
            }

            return Ok(VersionBasis {
                version: chosen,
                reliable: true,
                source_label: label,
            });
        }

        if let Some(tc) = toolchain {
            let rel_tc = tc
                .file_path
                .strip_prefix(self.workspace_root())
                .unwrap_or(&tc.file_path)
                .display()
                .to_string();
            match tc.channel {
                ToolchainChannel::Numeric { version, .. } => {
                    let reliable = publish_is_false;
                    if !reliable {
                        self.push_pkg_warning(
                            pkg_name,
                            manifest_path,
                            format!(
                                " has no `rust-version` in Cargo.toml; using `{rel_tc}` (Rust {version}, unreliable for published crates)"
                            ),
                        );
                    }
                    return Ok(VersionBasis {
                        version,
                        reliable,
                        source_label: if reliable {
                            format!("channel in {rel_tc} (publish = false)")
                        } else {
                            format!("channel in {rel_tc} (unreliable, unpinned crate MSRV)")
                        },
                    });
                }
                ToolchainChannel::NumericNightly { effective, raw } => {
                    self.push_pkg_warning(
                        pkg_name,
                        manifest_path,
                        format!(
                            " uses `{raw}` in `{rel_tc}` without `rust-version`; treating as Rust {effective} (unreliable)"
                        ),
                    );
                    return Ok(VersionBasis {
                        version: effective,
                        reliable: false,
                        source_label: format!("{raw} in {rel_tc} (unreliable)"),
                    });
                }
                ToolchainChannel::Beta {
                    version: Some(v),
                    raw,
                } => {
                    self.push_pkg_warning(
                        pkg_name,
                        manifest_path,
                        format!(
                            " uses `{raw}` in `{rel_tc}` without `rust-version`; treating as Rust {v} (unreliable)"
                        ),
                    );
                    return Ok(VersionBasis {
                        version: v,
                        reliable: false,
                        source_label: format!("{raw} in {rel_tc} (unreliable)"),
                    });
                }
                ToolchainChannel::DatedNightly { raw } => {
                    let (rustc_v, rustc_raw) = self.query_active_rustc().map_err(|e| {
                        format!(
                            "cannot determine Rust version for `{pkg_name}`: `{rel_tc}` pins dated nightly `{raw}` without `rust-version` in Cargo.toml, and `rustc --version` failed ({e})"
                        )
                    })?;
                    self.push_pkg_warning(
                        pkg_name,
                        manifest_path,
                        format!(
                            " pins dated nightly `{raw}` in `{rel_tc}` without `rust-version` in Cargo.toml; active `rustc` ({rustc_raw}) may not match `{raw}` (applicability capped at MaybeIncorrect)"
                        ),
                    );
                    return Ok(VersionBasis {
                        version: rustc_v,
                        reliable: false,
                        source_label: format!(
                            "active rustc {rustc_raw} under pinned {raw} (unreliable)"
                        ),
                    });
                }
                ToolchainChannel::UnpinnedNightly { .. }
                | ToolchainChannel::Beta { version: None, .. }
                | ToolchainChannel::Stable { .. } => {}
            }
        }

        let (rustc_v, rustc_raw) = self.query_active_rustc().map_err(|e| {
            format!(
                "could not determine Rust version for package `{pkg_name}` from Cargo.toml, clippy.toml, rust-toolchain, or `rustc --version` ({e}); pass `--assume-rust-version 1.NN` or set `rust-version` in Cargo.toml"
            )
        })?;
        self.push_pkg_warning(
            pkg_name,
            manifest_path,
            format!(
                " has no `rust-version` or `clippy.toml` msrv; using active toolchain (`rustc {rustc_raw}`, applicability capped at MaybeIncorrect)"
            ),
        );
        Ok(VersionBasis {
            version: rustc_v,
            reliable: false,
            source_label: format!("active toolchain rustc {rustc_raw} (unreliable)"),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PreambleScan {
    Ended(usize),
    Incomplete,
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn skip_block_comment(bytes: &[u8], start: usize) -> Option<usize> {
    let mut pos = start + 2;
    let mut depth = 1usize;
    while depth > 0 {
        if pos + 1 >= bytes.len() {
            return None;
        }
        if bytes[pos] == b'/' && bytes[pos + 1] == b'*' {
            depth += 1;
            pos += 2;
        } else if bytes[pos] == b'*' && bytes[pos + 1] == b'/' {
            depth -= 1;
            pos += 2;
        } else {
            pos += 1;
        }
    }
    Some(pos)
}

fn skip_ascii_ws_and_comments(bytes: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        while let Some(&b) = bytes.get(pos) {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                pos += 1;
            } else {
                break;
            }
        }
        match bytes.get(pos) {
            Some(&b'/') => match bytes.get(pos + 1) {
                Some(&b'/') => {
                    let nl = bytes[pos + 2..].iter().position(|&b| b == b'\n')?;
                    pos = pos + 2 + nl + 1;
                }
                Some(&b'*') => {
                    pos = skip_block_comment(bytes, pos)?;
                }
                None => return None,
                Some(_) => return Some(pos),
            },
            Some(&b) if b >= 0x80 => return None,
            _ => return Some(pos),
        }
    }
}

fn skip_raw_string_if_present(bytes: &[u8], pos: usize) -> Option<Option<usize>> {
    let r_pos = match bytes.get(pos) {
        Some(&b'r') => pos,
        Some(&b'b' | &b'c') => match bytes.get(pos + 1) {
            Some(&b'r') => pos + 1,
            Some(_) => return Some(None),
            None => return None,
        },
        _ => return Some(None),
    };

    let mut cur = r_pos + 1;
    let mut hashes = 0usize;
    while let Some(&b) = bytes.get(cur) {
        if b == b'#' {
            hashes += 1;
            cur += 1;
        } else {
            break;
        }
    }
    let &delim = bytes.get(cur)?;
    if delim != b'"' {
        return Some(None);
    }
    cur += 1;
    while cur < bytes.len() {
        if bytes[cur] == b'"' {
            let end_hashes = cur.checked_add(1)?.checked_add(hashes)?;
            if end_hashes > bytes.len() {
                return None;
            }
            if bytes[cur + 1..end_hashes].iter().all(|&h| h == b'#') {
                return Some(Some(end_hashes));
            }
        }
        cur += 1;
    }
    None
}

fn skip_balanced_brackets(bytes: &[u8], open_bracket: usize) -> Option<usize> {
    let mut pos = open_bracket + 1;
    let mut depth = 1usize;
    while depth > 0 {
        let &b = bytes.get(pos)?;
        match b {
            b'[' => {
                depth += 1;
                pos += 1;
            }
            b']' => {
                depth -= 1;
                pos += 1;
            }
            b'/' => match bytes.get(pos + 1)? {
                b'/' => {
                    let nl = bytes[pos + 2..].iter().position(|&c| c == b'\n')?;
                    pos = pos + 2 + nl + 1;
                }
                b'*' => {
                    pos = skip_block_comment(bytes, pos)?;
                }
                _ => pos += 1,
            },
            b'"' => {
                pos += 1;
                loop {
                    let &c = bytes.get(pos)?;
                    if c == b'\\' {
                        let _ = bytes.get(pos + 1)?;
                        pos += 2;
                    } else if c == b'"' {
                        pos += 1;
                        break;
                    } else {
                        pos += 1;
                    }
                }
            }
            b'\'' => {
                let &next = bytes.get(pos + 1)?;
                if next == b'\\' {
                    let _ = bytes.get(pos + 2)?;
                    pos += 3;
                    loop {
                        let &c = bytes.get(pos)?;
                        if c == b'\'' {
                            pos += 1;
                            break;
                        }
                        if c == b'\n' || c == b'\r' {
                            return None;
                        }
                        pos += 1;
                    }
                } else if next < 0x80 && next != b'\n' && next != b'\r' {
                    match bytes.get(pos + 2) {
                        Some(&b'\'') => pos += 3,
                        Some(_) => pos += 1,
                        None => return None,
                    }
                } else {
                    return None;
                }
            }
            b'r' | b'b' | b'c' => {
                let prev_is_ident = pos > open_bracket + 1
                    && bytes
                        .get(pos - 1)
                        .is_some_and(|&p| p.is_ascii_alphanumeric() || p == b'_');
                if !prev_is_ident && let Some(next_pos) = skip_raw_string_if_present(bytes, pos)? {
                    pos = next_pos;
                } else {
                    pos += 1;
                }
            }
            _ => pos += 1,
        }
    }
    Some(pos)
}

fn scan_crate_preamble_end(bytes: &[u8]) -> PreambleScan {
    let mut pos = if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        3
    } else {
        0
    };

    if bytes.get(pos..pos + 2) == Some(b"#!") {
        let Some(after_bang) = skip_ascii_ws_and_comments(bytes, pos + 2) else {
            return PreambleScan::Incomplete;
        };
        if bytes.get(after_bang) != Some(&b'[') {
            let Some(nl) = bytes[pos + 2..].iter().position(|&b| b == b'\n') else {
                return PreambleScan::Incomplete;
            };
            pos = pos + 2 + nl + 1;
        }
    }

    loop {
        let Some(next) = skip_ascii_ws_and_comments(bytes, pos) else {
            return PreambleScan::Incomplete;
        };
        pos = next;
        let Some(&b) = bytes.get(pos) else {
            return PreambleScan::Incomplete;
        };
        if b == b'#' {
            let Some(after_hash) = skip_ascii_ws_and_comments(bytes, pos + 1) else {
                return PreambleScan::Incomplete;
            };
            match bytes.get(after_hash) {
                Some(&b'!') => {
                    let Some(after_bang) = skip_ascii_ws_and_comments(bytes, after_hash + 1) else {
                        return PreambleScan::Incomplete;
                    };
                    if bytes.get(after_bang) != Some(&b'[') {
                        return PreambleScan::Incomplete;
                    }
                    let Some(after_attr) = skip_balanced_brackets(bytes, after_bang) else {
                        return PreambleScan::Incomplete;
                    };
                    pos = after_attr;
                }
                Some(&b'[') => return PreambleScan::Ended(pos),
                _ => return PreambleScan::Incomplete,
            }
        } else if b.is_ascii_alphabetic() || b == b'_' || b == b';' {
            return PreambleScan::Ended(pos);
        } else {
            return PreambleScan::Incomplete;
        }
    }
}

fn read_crate_root_if_clippy_msrv_possible(path: &Path) -> Option<String> {
    let pre_meta = fs::metadata(path).ok()?;
    if !pre_meta.file_type().is_file() || pre_meta.len() > MAX_FILE_BYTES as u64 {
        return None;
    }
    let mut file = fs::File::open(path).ok()?;
    let open_meta = file.metadata().ok()?;
    if !open_meta.file_type().is_file() || open_meta.len() > MAX_FILE_BYTES as u64 {
        return None;
    }

    let peek_cap = CRATE_PREAMBLE_PEEK_BYTES.min(MAX_FILE_BYTES);
    let hint = usize::try_from(open_meta.len())
        .unwrap_or(peek_cap)
        .min(peek_cap);
    let mut buf = Vec::with_capacity(hint.saturating_add(1));
    (&mut file)
        .take((peek_cap as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .ok()?;

    if buf.len() <= peek_cap {
        if !contains_bytes(&buf, b"clippy::msrv") {
            return None;
        }
        return String::from_utf8(buf).ok();
    }

    if let PreambleScan::Ended(end) = scan_crate_preamble_end(&buf)
        && !contains_bytes(&buf[..end], b"clippy::msrv")
    {
        return None;
    }

    let rem_limit = MAX_FILE_BYTES.saturating_sub(buf.len());
    file.take((rem_limit as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() > MAX_FILE_BYTES || !contains_bytes(&buf, b"clippy::msrv") {
        return None;
    }
    String::from_utf8(buf).ok()
}

/// Inspects crate-root inner attributes (`#![clippy::msrv = "1.NN"]`) in `src/lib.rs` / `src/main.rs`
/// when no `clippy.toml` `msrv` is found.
fn find_crate_root_clippy_msrv_attr(
    pkg_dir: &Path,
    canon_ws_root: &CanonicalRoot,
    warnings: &mut Vec<String>,
) -> Option<(RustMinorVersion, PathBuf)> {
    for rel in ["src/lib.rs", "src/main.rs"] {
        let p = pkg_dir.join(rel);
        let contained = match canon_ws_root.contain(&p) {
            Ok(c) if c.as_path().is_file() => c,
            Err(PathContainmentError::EscapesRoot { resolved, .. }) => {
                warnings.push(format!(
                    "skipped `{}` while checking `#![clippy::msrv]` because canonical path `{}` escapes workspace root `{}`",
                    p.display(),
                    resolved.display(),
                    canon_ws_root.as_path().display()
                ));
                continue;
            }
            _ => continue,
        };
        let Some(raw) = read_crate_root_if_clippy_msrv_possible(contained.as_path()) else {
            continue;
        };
        let bom = Utf8BomText::new(&raw);
        match run_with_silent_catch_unwind(|| {
            let parsed = parse_source_file(bom.body, RustEdition::Edition2024);
            for child in parsed.root.children() {
                if child.kind() != SyntaxKind::ATTR {
                    continue;
                }
                let compact = compact_attr_tokens(&child);
                if compact.starts_with("#![")
                    && let Some(ver) = parse_clippy_msrv_attr(&compact)
                {
                    return Some(ver);
                }
            }
            None
        }) {
            Ok(Some(ver)) => return Some((ver, contained.into_path_buf())),
            Ok(None) => {}
            Err(reason) => {
                warnings.push(format!(
                    "parser panicked while inspecting `#![clippy::msrv]` in `{}` ({reason})",
                    p.display()
                ));
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn legacy_rust_toolchain_with_channel_word_in_comment_parses_cleanly() {
        let legacy_with_comment = "# Pin rustup channel for CI determinism\n1.85.0\n";
        assert_eq!(
            parse_rust_toolchain_str(legacy_with_comment),
            Some(ToolchainChannel::Numeric {
                version: RustMinorVersion::new(1, 85),
                raw: "1.85.0".to_string(),
            })
        );

        let toml_with_bom_and_comment =
            "\u{FEFF}# workspace toolchain\n[toolchain]\nchannel = \"1.88.0\"\n";
        assert_eq!(
            parse_rust_toolchain_str(toml_with_bom_and_comment),
            Some(ToolchainChannel::Numeric {
                version: RustMinorVersion::new(1, 88),
                raw: "1.88.0".to_string(),
            })
        );

        let bare_toml = "channel = \"1.86\"\n";
        assert_eq!(
            parse_rust_toolchain_str(bare_toml),
            Some(ToolchainChannel::Numeric {
                version: RustMinorVersion::new(1, 86),
                raw: "1.86".to_string(),
            })
        );
    }

    #[cfg(unix)]
    #[test]
    fn toolchain_and_clippy_reads_enforce_containment_and_size_bounds() {
        use std::os::unix::fs::symlink;

        let outer = tempfile::TempDir::new().expect("outer temp dir");
        let ws = outer.path().join("ws");
        let outside = outer.path().join("outside");
        fs::create_dir_all(ws.join("src")).expect("mkdir ws/src");
        fs::create_dir_all(&outside).expect("mkdir outside");

        let outside_tc = outside.join("rust-toolchain.toml");
        fs::write(&outside_tc, "[toolchain]\nchannel = \"1.80.0\"\n").expect("write outside tc");
        symlink(&outside_tc, ws.join("rust-toolchain.toml")).expect("symlink tc");

        let outside_clippy = outside.join("clippy.toml");
        fs::write(&outside_clippy, "msrv = \"1.80.0\"\n").expect("write outside clippy");
        symlink(&outside_clippy, ws.join("clippy.toml")).expect("symlink clippy");

        let outside_lib = outside.join("lib.rs");
        fs::write(&outside_lib, "#![clippy::msrv = \"1.80\"]\n").expect("write outside lib");
        symlink(&outside_lib, ws.join("src/lib.rs")).expect("symlink lib");

        let canon_ws = CanonicalRoot::try_new(&ws).expect("canon ws");
        let mut warnings = Vec::new();
        assert!(read_rust_toolchain_in_dir(canon_ws.as_path(), &canon_ws, &mut warnings).is_none());
        assert!(read_clippy_msrv_in_dir(canon_ws.as_path(), &canon_ws, &mut warnings).is_none());
        assert!(
            find_crate_root_clippy_msrv_attr(canon_ws.as_path(), &canon_ws, &mut warnings)
                .is_none()
        );
        assert!(
            warnings.len() >= 3,
            "expected containment warnings for all 3 symlinks: {warnings:?}"
        );

        let ws2 = outer.path().join("ws2");
        fs::create_dir_all(&ws2).expect("mkdir ws2");
        fs::write(
            ws2.join("rust-toolchain.toml"),
            vec![b' '; MAX_FILE_BYTES + 1],
        )
        .expect("write oversized toolchain");
        let canon_ws2 = CanonicalRoot::try_new(&ws2).expect("canon ws2");
        let mut w2 = Vec::new();
        assert!(read_rust_toolchain_in_dir(canon_ws2.as_path(), &canon_ws2, &mut w2).is_none());
        assert!(
            w2.iter().any(|w| w.contains("limit")),
            "expected size limit warning: {w2:?}"
        );
    }

    #[test]
    fn crate_root_clippy_msrv_preamble_handles_large_files_long_docs_shebang_and_brackets() {
        let filler = "pub fn pad() {}\n".repeat(1000);

        let check = |src: &str| -> Option<RustMinorVersion> {
            let td = tempfile::TempDir::new().expect("tempdir");
            fs::create_dir_all(td.path().join("src")).expect("mkdir src");
            fs::write(td.path().join("src/lib.rs"), src).expect("write lib.rs");
            let canon_ws = CanonicalRoot::try_new(td.path()).expect("canon ws");
            let mut warnings = Vec::new();
            find_crate_root_clippy_msrv_attr(canon_ws.as_path(), &canon_ws, &mut warnings)
                .map(|(v, _)| v)
        };

        assert_eq!(check(&filler), None);

        let in_preamble = format!("#![allow(dead_code)]\n#![clippy::msrv = \"1.77\"]\n{filler}");
        assert_eq!(check(&in_preamble), Some(RustMinorVersion::new(1, 77)));

        let long_doc = format!(
            "{}#! [ clippy::msrv = \"1.76\" ]\n{filler}",
            "//! crate documentation line padding to exceed 8 KiB\n".repeat(220)
        );
        assert_eq!(check(&long_doc), Some(RustMinorVersion::new(1, 76)));

        let shebang_and_raw_bracket = format!(
            "#!/usr/bin/env rust-script\n/* nested /* ] */ comment */\n#![doc = r#\" ] \"#]\n#![cfg_attr(all(), doc = \"]\")]\n#![clippy::msrv = \"1.78\"]\n{filler}"
        );
        assert_eq!(
            check(&shebang_and_raw_bracket),
            Some(RustMinorVersion::new(1, 78))
        );

        let bom_shebang_and_extra_literals = format!(
            "\u{FEFF}#!/usr/bin/env rust-script\n#![custom(br#\" ] \"#, cr#\" ] \"#, b']', '\\'')]\n#![clippy::msrv = \"1.79\"]\n{filler}"
        );
        assert_eq!(
            check(&bom_shebang_and_extra_literals),
            Some(RustMinorVersion::new(1, 79))
        );

        let string_in_body = format!(
            "pub fn body() -> &'static str {{ \"#![clippy::msrv = \\\"1.70\\\"]\" }}\n{filler}"
        );
        assert_eq!(check(&string_in_body), None);

        let td_bad = tempfile::TempDir::new().expect("tempdir");
        fs::create_dir_all(td_bad.path().join("src")).expect("mkdir src");
        fs::write(td_bad.path().join("src/lib.rs"), [0xFF, 0xFE, 0x00]).expect("write non-utf8");
        let canon_bad = CanonicalRoot::try_new(td_bad.path()).expect("canon bad");
        let mut warnings = Vec::new();
        assert_eq!(
            find_crate_root_clippy_msrv_attr(canon_bad.as_path(), &canon_bad, &mut warnings),
            None
        );
    }
}
