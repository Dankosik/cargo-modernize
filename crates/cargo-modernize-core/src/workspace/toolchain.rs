//! `rust-toolchain[.toml]`, `clippy.toml` MSRV, crate-root `#![clippy::msrv]`,
//! and `rustc --version` resolution (`RUSTUP_AUTO_INSTALL=0`).

use super::{DiscoveryCtx, VersionBasis, first_non_empty_line};
use crate::context::{compact_attr_tokens, parse_clippy_msrv_attr};
use crate::inventory::RustMinorVersion;
use crate::scan_scope::{BoundedRead, MAX_FILE_BYTES, read_bounded_utf8};
use crate::syntax_adapter::{RustEdition, SyntaxKind, Utf8BomText, parse_source_file};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use toml_edit::{DocumentMut, Item};

/// Parsed `rust-toolchain.toml` or `rust-toolchain` channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ToolchainChannel {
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
pub(crate) struct ToolchainSpec {
    pub file_path: PathBuf,
    pub channel: ToolchainChannel,
}

// ============================================================================
// `rust-toolchain[.toml]`, `clippy.toml`, and `rustc --version` resolution
// ============================================================================

fn read_rust_toolchain_in_dir(dir: &Path) -> Option<ToolchainSpec> {
    for fname in ["rust-toolchain.toml", "rust-toolchain"] {
        let p = dir.join(fname);
        if p.is_file()
            && let Ok(raw) = fs::read_to_string(&p)
            && let Some(channel) = parse_rust_toolchain_str(&raw)
        {
            return Some(ToolchainSpec {
                file_path: p,
                channel,
            });
        }
    }
    None
}

pub(crate) fn parse_rust_toolchain_str(raw: &str) -> Option<ToolchainChannel> {
    let bom = Utf8BomText::new(raw);
    let trimmed = bom.body.trim();
    if trimmed.is_empty() {
        return None;
    }

    let channel_str = if trimmed.starts_with('[') || trimmed.contains("channel") {
        let doc = trimmed.parse::<DocumentMut>().ok()?;
        doc.get("toolchain")
            .and_then(Item::as_table_like)
            .and_then(|t| t.get("channel"))
            .and_then(Item::as_str)
            .or_else(|| doc.get("channel").and_then(Item::as_str))?
            .trim()
            .to_string()
    } else {
        trimmed
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty() && !l.starts_with('#'))?
            .to_string()
    };

    classify_toolchain_channel(&channel_str)
}

pub(crate) fn classify_toolchain_channel(raw_channel: &str) -> Option<ToolchainChannel> {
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

    // Numeric prefix: `1.NN[.P][-suffix]`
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

/// Parses `msrv` (e.g. `msrv = "1.75.0"`) from `clippy.toml` / `.clippy.toml` contents.
pub(crate) fn parse_clippy_msrv_str(raw: &str) -> Option<RustMinorVersion> {
    let bom = Utf8BomText::new(raw);
    let doc = bom.body.parse::<DocumentMut>().ok()?;
    let msrv_str = doc.get("msrv").and_then(Item::as_str)?;
    RustMinorVersion::parse_relaxed(msrv_str)
}

fn read_clippy_msrv_in_dir(dir: &Path) -> Option<(RustMinorVersion, PathBuf)> {
    for fname in ["clippy.toml", ".clippy.toml"] {
        let p = dir.join(fname);
        if p.is_file()
            && let Ok(raw) = fs::read_to_string(&p)
            && let Some(ver) = parse_clippy_msrv_str(&raw)
        {
            return Some((ver, p));
        }
    }
    None
}

/// Parses `rustc --version` output (`rustc 1.102.0-nightly ...` -> `1.101`, `1.99.0-beta.2` -> `1.99`).
pub(crate) fn parse_rustc_version_output(stdout: &str) -> Option<(RustMinorVersion, String)> {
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
    ) -> Option<(RustMinorVersion, PathBuf)> {
        if let Some(cached) = self.clippy_dir_cache.get(dir) {
            return cached.clone();
        }
        let found = read_clippy_msrv_in_dir(dir);
        self.clippy_dir_cache
            .insert(dir.to_path_buf(), found.clone());
        found
    }

    fn find_clippy_msrv_cached(&mut self, pkg_dir: &Path) -> Option<(RustMinorVersion, PathBuf)> {
        if !self.opts.ignore_clippy_conf_dir
            && let Some(conf_dir) = env::var_os("CLIPPY_CONF_DIR")
        {
            let dir = PathBuf::from(conf_dir);
            if let Some(found) = self.read_clippy_msrv_in_dir_cached(&dir) {
                return Some(found);
            }
        }

        let mut cur = Some(pkg_dir);
        while let Some(d) = cur {
            if let Some(found) = self.read_clippy_msrv_in_dir_cached(d) {
                return Some(found);
            }
            if d == self.ceiling {
                break;
            }
            cur = d.parent();
        }
        None
    }

    fn find_rust_toolchain_cached(&mut self, start_dir: &Path) -> Option<ToolchainSpec> {
        let mut cur = Some(start_dir);
        while let Some(d) = cur {
            let found = if let Some(cached) = self.toolchain_dir_cache.get(d) {
                cached.clone()
            } else {
                let spec = read_rust_toolchain_in_dir(d);
                self.toolchain_dir_cache
                    .insert(d.to_path_buf(), spec.clone());
                spec
            };
            if found.is_some() {
                return found;
            }
            if d == self.ceiling {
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

        let res = Command::new(&rustc_bin)
            .current_dir(self.workspace_root)
            .env("RUSTUP_AUTO_INSTALL", "0")
            .arg("--version")
            .output()
            .map_err(|e| format!("failed to spawn `{}`: {e}", rustc_bin.display()))
            .and_then(|out| {
                if !out.status.success() {
                    let stderr = String::from_utf8_lossy(&out.stderr);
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

        let clippy_msrv = self
            .find_clippy_msrv_cached(pkg_dir)
            .or_else(|| find_crate_root_clippy_msrv_attr(pkg_dir));
        let toolchain = self.find_rust_toolchain_cached(pkg_dir);

        // 1. Explicit `rust-version` and/or `clippy.toml:msrv`.
        if pkg_rust_version.is_some() || clippy_msrv.is_some() {
            let (chosen, label) = match (pkg_rust_version, &clippy_msrv) {
                (Some(rv), Some((cm, cpath))) => {
                    let rel_clippy = cpath
                        .strip_prefix(self.workspace_root)
                        .unwrap_or(cpath)
                        .display();
                    if rv != *cm {
                        let min_v = rv.min(*cm);
                        self.warnings.push(format!(
                            "package `{pkg_name}` has conflicting MSRV declarations: `rust-version = \"{rv}\"` in Cargo.toml vs `msrv = \"{cm}\"` in {rel_clippy}; using conservative minimum Rust {min_v}"
                        ));
                        (
                            min_v,
                            format!("min(rust-version {rv}, {rel_clippy} msrv {cm})"),
                        )
                    } else {
                        (rv, "rust-version in Cargo.toml".to_string())
                    }
                }
                (Some(rv), None) => (rv, "rust-version in Cargo.toml".to_string()),
                (None, Some((cm, cpath))) => {
                    let rel_clippy = cpath
                        .strip_prefix(self.workspace_root)
                        .unwrap_or(cpath)
                        .display();
                    (*cm, format!("msrv in {rel_clippy}"))
                }
                (None, None) => unreachable!(),
            };

            if let Some(ToolchainSpec {
                channel: ToolchainChannel::Numeric { version: tc_v, raw },
                ..
            }) = &toolchain
                && *tc_v < chosen
            {
                self.warnings.push(format!(
                    "package `{pkg_name}` pins `{raw}` in rust-toolchain, which is older than package MSRV Rust {chosen}"
                ));
            }

            return Ok(VersionBasis {
                version: chosen,
                reliable: true,
                source_label: label,
            });
        }

        // 2. `rust-toolchain[.toml]` before invoking `rustc --version`.
        if let Some(tc) = toolchain {
            let rel_tc = tc
                .file_path
                .strip_prefix(self.workspace_root)
                .unwrap_or(&tc.file_path)
                .display()
                .to_string();
            match tc.channel {
                ToolchainChannel::Numeric { version, .. } => {
                    // For private packages (`publish = false`), a numeric toolchain pin is a reliable build contract.
                    let reliable = publish_is_false;
                    if !reliable {
                        self.warnings.push(format!(
                            "package `{pkg_name}` has no `rust-version` in Cargo.toml; using `{rel_tc}` (Rust {version}, unreliable for published crates)"
                        ));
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
                    self.warnings.push(format!(
                        "package `{pkg_name}` uses `{raw}` in `{rel_tc}` without `rust-version`; treating as Rust {effective} (unreliable)"
                    ));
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
                    self.warnings.push(format!(
                        "package `{pkg_name}` uses `{raw}` in `{rel_tc}` without `rust-version`; treating as Rust {v} (unreliable)"
                    ));
                    return Ok(VersionBasis {
                        version: v,
                        reliable: false,
                        source_label: format!("{raw} in {rel_tc} (unreliable)"),
                    });
                }
                ToolchainChannel::DatedNightly { raw } => {
                    // Never silently trust global `rustc` when a dated nightly is pinned.
                    let (rustc_v, rustc_raw) = self.query_active_rustc().map_err(|e| {
                        format!(
                            "cannot determine Rust version for `{pkg_name}`: `{rel_tc}` pins dated nightly `{raw}` without `rust-version` in Cargo.toml, and `rustc --version` failed ({e})"
                        )
                    })?;
                    self.warnings.push(format!(
                        "package `{pkg_name}` pins dated nightly `{raw}` in `{rel_tc}` without `rust-version` in Cargo.toml; active `rustc` ({rustc_raw}) may not match `{raw}` (applicability capped at MaybeIncorrect)"
                    ));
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

        // 3. Active `rustc --version` (`RUSTUP_AUTO_INSTALL=0`).
        let (rustc_v, rustc_raw) = self.query_active_rustc().map_err(|e| {
            format!(
                "could not determine Rust version for package `{pkg_name}` from Cargo.toml, clippy.toml, rust-toolchain, or `rustc --version` ({e}); pass `--assume-rust-version 1.NN` or set `rust-version` in Cargo.toml"
            )
        })?;
        self.warnings.push(format!(
            "package `{pkg_name}` has no `rust-version` or `clippy.toml` msrv; using active toolchain (`rustc {rustc_raw}`, applicability capped at MaybeIncorrect)"
        ));
        Ok(VersionBasis {
            version: rustc_v,
            reliable: false,
            source_label: format!("active toolchain rustc {rustc_raw} (unreliable)"),
        })
    }
}

/// Inspects crate-root inner attributes (`#![clippy::msrv = "1.NN"]`) in `src/lib.rs` / `src/main.rs`
/// when no `clippy.toml` `msrv` is found.
fn find_crate_root_clippy_msrv_attr(pkg_dir: &Path) -> Option<(RustMinorVersion, PathBuf)> {
    for rel in ["src/lib.rs", "src/main.rs"] {
        let p = pkg_dir.join(rel);
        if !p.is_file() {
            continue;
        }
        let BoundedRead::Ok(raw) = read_bounded_utf8(&p, MAX_FILE_BYTES) else {
            continue;
        };
        if !raw.contains("clippy::msrv") {
            continue;
        }
        let bom = Utf8BomText::new(&raw);
        let parsed = parse_source_file(bom.body, RustEdition::Edition2024);
        for child in parsed.root.children() {
            if child.kind() != SyntaxKind::ATTR {
                continue;
            }
            let compact = compact_attr_tokens(&child);
            if compact.starts_with("#![")
                && let Some(ver) = parse_clippy_msrv_attr(&compact)
            {
                return Some((ver, p));
            }
        }
    }
    None
}
