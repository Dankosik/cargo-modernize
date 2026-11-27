use cargo_modernize_core::inventory::RustMinorVersion;
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LangFeatureRecord {
    pub feature: String,
    pub since: RustMinorVersion,
    pub issue: Option<u32>,
    pub summary: Option<String>,
}

fn strip_line_comment(s: &str) -> &str {
    let bytes = s.as_bytes();
    let mut in_str = false;
    let mut esc = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_str = true;
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            return s[..i].trim_end();
        }
        i += 1;
    }
    s.trim_end()
}

/// Parses `compiler/rustc_feature/src/accepted.rs` strictly inside the
/// `accepted features` group (excluding the `for testing purposes` group).
pub(crate) fn parse_accepted_rs(src: &str) -> BTreeMap<RustMinorVersion, Vec<LangFeatureRecord>> {
    let mut by_version: BTreeMap<RustMinorVersion, Vec<LangFeatureRecord>> = BTreeMap::new();
    let mut in_accepted_group = false;
    let mut doc_lines: Vec<String> = Vec::new();
    let mut pending_entry: Option<(String, usize)> = None;
    let mut saw_bare_open_paren = false;

    let update_paren_depth = |depth: &mut usize, s: &str| {
        let mut in_str = false;
        let mut esc = false;
        for ch in s.chars() {
            if in_str {
                if esc {
                    esc = false;
                } else if ch == '\\' {
                    esc = true;
                } else if ch == '"' {
                    in_str = false;
                }
                continue;
            }
            match ch {
                '"' => in_str = true,
                '(' => *depth += 1,
                ')' => *depth = depth.saturating_sub(1),
                _ => {}
            }
        }
    };

    for raw_line in src.lines() {
        let line = raw_line.trim();
        if line.contains("feature-group-start: accepted features") {
            in_accepted_group = true;
            doc_lines.clear();
            pending_entry = None;
            saw_bare_open_paren = false;
            continue;
        }
        if line.contains("feature-group-end: accepted features") {
            break;
        }
        if !in_accepted_group {
            continue;
        }

        if let Some((buf, depth)) = pending_entry.as_mut() {
            let code = strip_line_comment(line);
            if !code.is_empty() {
                buf.push(' ');
                buf.push_str(code);
                update_paren_depth(depth, code);
                if *depth == 0 {
                    let (completed, _) = pending_entry.take().expect("just checked");
                    parse_accepted_entry_line(&completed, &mut doc_lines, &mut by_version);
                }
            }
            continue;
        }

        if saw_bare_open_paren {
            saw_bare_open_paren = false;
            let code = strip_line_comment(line);
            if code.starts_with("accepted,") {
                let joined = format!("({code}");
                let mut depth = 0usize;
                update_paren_depth(&mut depth, &joined);
                if depth == 0 {
                    parse_accepted_entry_line(&joined, &mut doc_lines, &mut by_version);
                } else {
                    pending_entry = Some((joined, depth));
                }
                continue;
            }
            doc_lines.clear();
        }

        if let Some(doc) = line.strip_prefix("///") {
            let cleaned = doc.trim();
            if !cleaned.is_empty() {
                doc_lines.push(cleaned.to_string());
            }
            continue;
        }

        if line.starts_with("//") || line.is_empty() {
            if line.is_empty() {
                doc_lines.clear();
            }
            continue;
        }

        let code = strip_line_comment(line);
        if code == "(" {
            saw_bare_open_paren = true;
        } else if code.starts_with("(accepted,") {
            let mut depth = 0usize;
            update_paren_depth(&mut depth, code);
            if depth == 0 {
                parse_accepted_entry_line(code, &mut doc_lines, &mut by_version);
            } else {
                pending_entry = Some((code.to_string(), depth));
            }
        } else {
            doc_lines.clear();
        }
    }

    for list in by_version.values_mut() {
        list.sort_by(|a, b| a.feature.cmp(&b.feature));
    }
    by_version
}

fn parse_accepted_entry_line(
    line: &str,
    doc_lines: &mut Vec<String>,
    by_version: &mut BTreeMap<RustMinorVersion, Vec<LangFeatureRecord>>,
) {
    if let Some(inner) = line
        .strip_prefix("(accepted,")
        .and_then(|s| s.trim_end_matches(',').trim_end().strip_suffix(')'))
    {
        let parts: Vec<&str> = inner.splitn(3, ',').map(str::trim).collect();
        if parts.len() == 3 {
            let feature = parts[0].to_string();
            let ver_raw = parts[1].trim_matches('"');
            let issue_raw = parts[2].trim_end_matches(',').trim();
            let issue = issue_raw
                .strip_prefix("Some(")
                .and_then(|s| s.strip_suffix(')'))
                .and_then(|n| n.trim().parse::<u32>().ok());
            if let Some(since) = RustMinorVersion::parse_relaxed(ver_raw) {
                let summary = if doc_lines.is_empty() {
                    None
                } else {
                    Some(doc_lines.join(" "))
                };
                by_version
                    .entry(since)
                    .or_default()
                    .push(LangFeatureRecord {
                        feature,
                        since,
                        issue,
                        summary,
                    });
            }
        }
    }
    doc_lines.clear();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skips_testing_group_and_parses_docs() {
        let sample = r#"
declare_features! (
    // feature-group-start: for testing purposes
    /// Fake feature.
    (accepted, test_accepted_feature, "1.98.0", None),
    // feature-group-end: for testing purposes
    // feature-group-start: accepted features
    /// Allows `extern "custom" fn()`.
    (accepted, abi_custom, "1.100.0", Some(140829)),
    /// Allows `let ... else` statements.
    (accepted, let_else, "1.65.0", Some(87335)),
    // feature-group-end: accepted features
);
"#;
        let parsed = parse_accepted_rs(sample);
        assert!(!parsed.contains_key(&RustMinorVersion::new(1, 98)));
        let v100 = &parsed[&RustMinorVersion::new(1, 100)];
        assert_eq!(v100.len(), 1);
        assert_eq!(v100[0].feature, "abi_custom");
        assert_eq!(v100[0].issue, Some(140829));
        assert_eq!(
            v100[0].summary.as_deref(),
            Some("Allows `extern \"custom\" fn()`.")
        );
    }

    #[test]
    fn parses_multiline_accepted_entries() {
        let sample = r#"
declare_features! (
    // feature-group-start: accepted features
    /// Multi-line entry doc.
    (
        accepted,
        multiline_feat,
        "1.95.0",
        Some(123456), // see RFC (draft
    ),
    (accepted,
     compact_multiline,
     "1.96.0",
     None)
    // feature-group-end: accepted features
);
"#;
        let parsed = parse_accepted_rs(sample);
        assert_eq!(parsed[&RustMinorVersion::new(1, 95)].len(), 1);
        assert_eq!(
            parsed[&RustMinorVersion::new(1, 95)][0].feature,
            "multiline_feat"
        );
        assert_eq!(parsed[&RustMinorVersion::new(1, 95)][0].issue, Some(123456));
        assert_eq!(parsed[&RustMinorVersion::new(1, 96)].len(), 1);
        assert_eq!(
            parsed[&RustMinorVersion::new(1, 96)][0].feature,
            "compact_multiline"
        );
    }
}
