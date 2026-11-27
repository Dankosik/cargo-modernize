use cargo_modernize_core::inventory::{ReleasesMdStatus, RustMinorVersion};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReleaseNoteBullet {
    pub section: String,
    pub section_slug: String,
    pub text: String,
    pub pr_url: Option<String>,
    pub pr_number: Option<u32>,
    pub code_spans: Vec<String>,
}

impl ReleaseNoteBullet {
    pub(crate) fn deterministic_id(&self, ver: RustMinorVersion) -> String {
        let suffix = if let Some(pr) = self.pr_number {
            format!("pr{pr}")
        } else {
            let norm: String = self
                .text
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .to_ascii_lowercase();
            let digest = Sha256::digest(norm.as_bytes());
            let mut hex = String::with_capacity(8);
            for b in &digest[..4] {
                use std::fmt::Write as _;
                let _ = write!(&mut hex, "{b:02x}");
            }
            hex
        };
        format!("{ver}::note::{}::{suffix}", self.section_slug)
    }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct ReleaseNotesSectionData {
    pub status: Option<ReleasesMdStatus>,
    pub notes: Vec<ReleaseNoteBullet>,
    pub stabilized_api_bullets: Vec<ReleaseNoteBullet>,
}

/// Parses all `Version 1.NN.P (...)` blocks in `RELEASES.md`, folding `.0` notes per minor release.
pub(crate) fn parse_releases_md(src: &str) -> BTreeMap<RustMinorVersion, ReleaseNotesSectionData> {
    let lines: Vec<&str> = src.lines().collect();
    let mut blocks: Vec<(RustMinorVersion, u32, usize, usize)> = Vec::new();

    let mut i = 0;
    while i < lines.len() {
        let trimmed = lines[i].trim();
        if let Some((ver, patch)) = parse_version_header(trimmed, lines.get(i + 1).copied()) {
            blocks.push((ver, patch, i, lines.len()));
        }
        i += 1;
    }
    for idx in 0..blocks.len() {
        if idx + 1 < blocks.len() {
            blocks[idx].3 = blocks[idx + 1].2;
        }
    }

    let mut out: BTreeMap<RustMinorVersion, ReleaseNotesSectionData> = BTreeMap::new();
    for (ver, patch, start, end) in blocks {
        let slice = &lines[start..end];
        let parsed = parse_single_release_block(slice, patch > 0);
        if patch == 0 || !parsed.notes.is_empty() || !parsed.stabilized_api_bullets.is_empty() {
            let entry = out.entry(ver).or_insert_with(|| ReleaseNotesSectionData {
                status: parsed.status,
                notes: Vec::new(),
                stabilized_api_bullets: Vec::new(),
            });
            if patch == 0 {
                entry.status = parsed.status;
            }
            entry.notes.extend(parsed.notes);
            entry
                .stabilized_api_bullets
                .extend(parsed.stabilized_api_bullets);
        }
    }
    out
}

fn parse_version_header(line: &str, next_line: Option<&str>) -> Option<(RustMinorVersion, u32)> {
    let clean = line.strip_prefix("# ").unwrap_or(line);
    let rest = clean.strip_prefix("Version ")?;
    let ver_tok = rest.split_whitespace().next()?;
    if line.starts_with("Version ") {
        let underline = next_line?.trim();
        if underline.len() < 3 || !underline.bytes().all(|b| b == b'=') {
            return None;
        }
    }
    let mut parts = ver_tok.split('.');
    let major: u32 = parts.next()?.parse().ok()?;
    let minor: u32 = parts.next()?.parse().ok()?;
    let patch: u32 = parts.next().unwrap_or("0").parse().ok()?;
    Some((RustMinorVersion::new(major, minor), patch))
}

fn canonical_section(raw: &str) -> Option<(&'static str, &'static str, bool)> {
    let norm = raw
        .trim()
        .trim_start_matches('#')
        .trim()
        .to_ascii_lowercase()
        .replace("stabilised", "stabilized");
    match norm.as_str() {
        "language" => Some(("Language", "language", false)),
        "compiler" => Some(("Compiler", "compiler", false)),
        "libraries" => Some(("Libraries", "libraries", false)),
        "cargo" => Some(("Cargo", "cargo", false)),
        "rustdoc" => Some(("Rustdoc", "rustdoc", false)),
        "compatibility notes" => Some(("Compatibility Notes", "compatibility_notes", false)),
        "stabilized apis" | "const stabilized apis" => {
            Some(("Stabilized APIs", "stabilized_apis", true))
        }
        _ => None,
    }
}

fn is_any_section_header<'a>(line: &'a str, next_line: Option<&str>) -> Option<&'a str> {
    let trimmed = line.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('-')
        || trimmed.starts_with('*')
        || trimmed.starts_with('<')
        || trimmed.starts_with('[')
    {
        return None;
    }
    if let Some(h) = trimmed.strip_prefix("## ") {
        return Some(h.trim());
    }
    if let Some(h) = trimmed.strip_prefix("### ") {
        return Some(h.trim());
    }
    if let Some(nl) = next_line {
        let u = nl.trim();
        if u.len() >= 3 && (u.bytes().all(|b| b == b'-') || u.bytes().all(|b| b == b'~')) {
            return Some(trimmed);
        }
    }
    None
}

fn parse_single_release_block(lines: &[&str], is_patch: bool) -> ReleaseNotesSectionData {
    // Collect reference-style links `[label]: url` across the block first.
    let mut ref_links: BTreeMap<String, String> = BTreeMap::new();
    for raw in lines {
        let t = raw.trim();
        if let Some(rest) = t.strip_prefix('[')
            && let Some((label, after)) = rest.split_once("]:")
        {
            let url = after.trim();
            if url.starts_with("http://") || url.starts_with("https://") {
                ref_links.insert(label.trim().to_ascii_lowercase(), url.to_string());
            }
        }
    }

    let mut data = ReleaseNotesSectionData {
        status: Some(ReleasesMdStatus::Complete),
        notes: Vec::new(),
        stabilized_api_bullets: Vec::new(),
    };

    // Patch releases (`Version 1.NN.P`, P > 0) typically list bullets directly without
    // `Compiler` / `Libraries` subheadings; default to a `Patch` section until a subheading appears.
    let mut current_sec: Option<(&'static str, &'static str, bool)> = if is_patch {
        Some(("Patch", "patch", false))
    } else {
        None
    };
    let mut active_bullet: Option<String> = None;
    let mut in_fenced_code = false;

    let flush_bullet = |buf: &mut Option<String>,
                        sec: Option<(&'static str, &'static str, bool)>,
                        data: &mut ReleaseNotesSectionData| {
        let Some(raw_text) = buf.take() else {
            return;
        };
        let Some((sec_name, sec_slug, is_stab_api)) = sec else {
            return;
        };
        let text = raw_text.split_whitespace().collect::<Vec<_>>().join(" ");
        if text.is_empty() {
            return;
        }
        let (pr_url, pr_number) = extract_pr_link(&text, &ref_links);
        let cleaned_text = strip_markdown_links(&text);
        let code_spans = extract_backtick_spans(&text);
        let bullet = ReleaseNoteBullet {
            section: sec_name.to_string(),
            section_slug: sec_slug.to_string(),
            text: cleaned_text,
            pr_url,
            pr_number,
            code_spans,
        };
        if is_stab_api {
            data.stabilized_api_bullets.push(bullet);
        } else {
            data.notes.push(bullet);
        }
    };

    let mut idx = if lines.first().is_some_and(|l| l.trim().starts_with('#')) {
        1
    } else {
        2
    }; // skip Version header (+ === underline when Setext-style)
    while idx < lines.len() {
        let raw = lines[idx];
        let trimmed = raw.trim();

        if trimmed.starts_with("```") {
            in_fenced_code = !in_fenced_code;
            idx += 1;
            continue;
        }
        if in_fenced_code {
            idx += 1;
            continue;
        }

        if let Some(hdr) = is_any_section_header(raw, lines.get(idx + 1).copied()) {
            flush_bullet(&mut active_bullet, current_sec, &mut data);
            current_sec = canonical_section(hdr);
            if lines
                .get(idx + 1)
                .is_some_and(|nl| nl.trim().starts_with("---") || nl.trim().starts_with("~~~"))
            {
                idx += 2;
            } else {
                idx += 1;
            }
            continue;
        }

        if trimmed.is_empty() || trimmed.starts_with("<a ") || is_ref_link_def(trimmed) {
            flush_bullet(&mut active_bullet, current_sec, &mut data);
            idx += 1;
            continue;
        }

        let is_indented = raw.starts_with("  ") || raw.starts_with('\t');
        if !is_indented
            && let Some(rest) = trimmed
                .strip_prefix("- ")
                .or_else(|| trimmed.strip_prefix("* "))
        {
            flush_bullet(&mut active_bullet, current_sec, &mut data);
            if current_sec.is_some() {
                active_bullet = Some(rest.trim().to_string());
            }
        } else if is_indented && let Some(ref mut cur) = active_bullet {
            if let Some(sub) = trimmed
                .strip_prefix("- ")
                .or_else(|| trimmed.strip_prefix("* "))
            {
                let sub_clean = sub.trim();
                if !sub_clean.is_empty() {
                    if !cur.ends_with([':', ';', '.', ',']) {
                        cur.push(';');
                    }
                    cur.push(' ');
                    cur.push_str(sub_clean);
                }
            } else {
                cur.push(' ');
                cur.push_str(trimmed);
            }
        } else {
            flush_bullet(&mut active_bullet, current_sec, &mut data);
        }

        idx += 1;
    }
    flush_bullet(&mut active_bullet, current_sec, &mut data);

    // Deduplicate bullets within each section if any identical IDs appear.
    data
}

fn is_ref_link_def(trimmed: &str) -> bool {
    trimmed
        .strip_prefix('[')
        .and_then(|s| s.split_once("]:"))
        .is_some_and(|(_, after)| {
            let u = after.trim();
            u.starts_with("http://") || u.starts_with("https://")
        })
}

fn extract_pr_link(
    text: &str,
    ref_links: &BTreeMap<String, String>,
) -> (Option<String>, Option<u32>) {
    let mut best: Option<(u8, String, Option<u32>)> = None;
    let mut consider = |url: &str| {
        let clean = url.trim_end_matches('/');
        let is_rfcs = clean.contains("github.com/rust-lang/rfcs/");
        let (prio, num) = if let Some(pr) = parse_gh_number(clean, "/pull/") {
            (if is_rfcs { 2 } else { 0 }, Some(pr))
        } else if let Some(iss) = parse_gh_number(clean, "/issues/") {
            (if is_rfcs { 2 } else { 1 }, Some(iss))
        } else {
            (3, None)
        };
        if best.as_ref().is_none_or(|(p, _, _)| prio < *p) {
            best = Some((prio, clean.to_string(), num));
        }
    };

    // 1. Inline `(https://github.com/rust-lang/.../(pull|issues)/12345)`
    let mut rest = text;
    while let Some(pos) = rest.find("https://github.com/rust-lang/") {
        let sub = &rest[pos..];
        let end = sub.find([')', ' ', ']', '>']).unwrap_or(sub.len());
        let url = &sub[..end];
        if parse_gh_number(url, "/pull/").is_some() || parse_gh_number(url, "/issues/").is_some() {
            consider(url);
        }
        rest = &sub[end..];
    }
    // 2. Reference style `[text][label]`
    let mut scan = text;
    while let Some(idx) = scan.find("][") {
        let after = &scan[idx + 2..];
        if let Some(close) = after.find(']') {
            let label = after[..close].trim().to_ascii_lowercase();
            if let Some(url) = ref_links.get(&label) {
                consider(url);
            }
            scan = &after[close + 1..];
        } else {
            break;
        }
    }
    match best {
        Some((_, url, num)) => (Some(url), num),
        None => (None, None),
    }
}

fn parse_gh_number(url: &str, marker: &str) -> Option<u32> {
    let (_, after) = url.split_once(marker)?;
    let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse().ok()
}

fn strip_markdown_links(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'`' {
            out.push('`');
            i += 1;
            while i < bytes.len() && bytes[i] != b'`' {
                out.push(text[i..].chars().next().unwrap());
                i += text[i..].chars().next().unwrap().len_utf8();
            }
            if i < bytes.len() {
                out.push('`');
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'['
            && let Some((link_txt, consumed)) = try_consume_md_link(&text[i..])
        {
            out.push_str(link_txt);
            i += consumed;
            continue;
        }
        let ch = text[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn try_consume_md_link(s: &str) -> Option<(&str, usize)> {
    let mut depth = 0usize;
    let mut in_code = false;
    let mut close_bracket = None;
    for (idx, ch) in s.char_indices() {
        if ch == '`' {
            in_code = !in_code;
        } else if !in_code {
            if ch == '[' {
                depth += 1;
            } else if ch == ']' {
                depth -= 1;
                if depth == 0 {
                    close_bracket = Some(idx);
                    break;
                }
            }
        }
    }
    let close_idx = close_bracket?;
    let inner = &s[1..close_idx];
    let after = &s[close_idx + 1..];
    if let Some(in_paren) = after.strip_prefix('(') {
        let end_paren = in_paren.find(')')?;
        return Some((inner, close_idx + 1 + 1 + end_paren + 1));
    }
    if let Some(in_ref) = after.strip_prefix('[') {
        let end_ref = in_ref.find(']')?;
        return Some((inner, close_idx + 1 + 1 + end_ref + 1));
    }
    None
}

fn extract_backtick_spans(text: &str) -> Vec<String> {
    let mut spans = Vec::new();
    let mut parts = text.split('`');
    let _ = parts.next();
    while let Some(code) = parts.next() {
        if parts.next().is_some() {
            let trimmed = code.trim();
            if !trimmed.is_empty() {
                spans.push(trimmed.to_string());
            }
        } else {
            break;
        }
    }
    spans
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_inline_and_ref_links_and_british_headers() {
        let md = r#"
Version 1.100.0 (2026-11-12)
==========================

Language
--------
- [Stabilize `extern "custom"`](https://github.com/rust-lang/rust/pull/158504)

Stabilised APIs
---------------
- [`bool::toggle`](https://doc.rust-lang.org/stable/std/primitive.bool.html#method.toggle)

Compatibility notes
-------------------
- [Check `Cargo.toml` feature names][99111]

[99111]: https://github.com/rust-lang/cargo/pull/99111
"#;
        let map = parse_releases_md(md);
        let d = &map[&RustMinorVersion::new(1, 100)];
        assert_eq!(d.notes.len(), 2);
        assert_eq!(
            d.notes[0].deterministic_id(RustMinorVersion::new(1, 100)),
            "1.100::note::language::pr158504"
        );
        assert_eq!(d.notes[0].text, "Stabilize `extern \"custom\"`");
        assert_eq!(
            d.notes[1].deterministic_id(RustMinorVersion::new(1, 100)),
            "1.100::note::compatibility_notes::pr99111"
        );
        assert_eq!(d.stabilized_api_bullets.len(), 1);
        assert_eq!(d.stabilized_api_bullets[0].code_spans, vec!["bool::toggle"]);
    }

    #[test]
    fn parses_compiler_folds_nested_subbullets_and_patch_releases() {
        let md = r#"
Version 1.90.1 (2025-10-01)
==========================

Compiler
--------
- [Fix LLD flag handling](https://github.com/rust-lang/rust/pull/140001)

Version 1.90.0 (2025-09-18)
==========================

Compiler
--------
- [Use LLD by default on x86_64-unknown-linux-gnu](https://github.com/rust-lang/rust/pull/140000):
  - First sub-bullet
  - Second sub-bullet
"#;
        let map = parse_releases_md(md);
        let d = &map[&RustMinorVersion::new(1, 90)];
        assert_eq!(d.notes.len(), 2);
        assert_eq!(d.notes[0].section, "Compiler");
        assert!(d.notes[0].text.contains("Fix LLD flag handling"));
        assert_eq!(d.notes[1].section, "Compiler");
        assert!(
            d.notes[1].text.contains("First sub-bullet")
                && d.notes[1].text.contains("Second sub-bullet"),
            "nested sub-bullets must fold into parent bullet: {}",
            d.notes[1].text
        );
    }

    #[test]
    fn parses_headerless_patch_releases_issues_and_prefers_non_rfc_pr() {
        let md = r#"
Version 1.99.1 (2026-10-05)
===========================

- [Fix regression in solver](https://github.com/rust-lang/rust/issues/155555)

Version 1.99.0 (2026-09-24)
===========================

Cargo
-----
- Implement [RFC 3945](https://github.com/rust-lang/rfcs/pull/3945) via [cargo#16800](https://github.com/rust-lang/cargo/pull/16800)
"#;
        let map = parse_releases_md(md);
        let d = &map[&RustMinorVersion::new(1, 99)];
        assert_eq!(d.notes.len(), 2);
        assert_eq!(d.notes[0].section, "Patch");
        assert_eq!(d.notes[0].pr_number, Some(155555));
        assert_eq!(
            d.notes[0].pr_url.as_deref(),
            Some("https://github.com/rust-lang/rust/issues/155555")
        );
        assert_eq!(d.notes[1].section, "Cargo");
        assert_eq!(d.notes[1].pr_number, Some(16800));
        assert_eq!(
            d.notes[1].pr_url.as_deref(),
            Some("https://github.com/rust-lang/cargo/pull/16800")
        );
    }
}
