use cargo_modernize_core::inventory::RustMinorVersion;
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LangFeatureRecord {
    pub feature: String,
    pub since: RustMinorVersion,
    pub issue: Option<u32>,
    pub summary: Option<String>,
}

/// Parses `compiler/rustc_feature/src/accepted.rs` strictly inside the
/// `accepted features` group (excluding the `for testing purposes` group).
pub(crate) fn parse_accepted_rs(src: &str) -> BTreeMap<RustMinorVersion, Vec<LangFeatureRecord>> {
    let mut by_version: BTreeMap<RustMinorVersion, Vec<LangFeatureRecord>> = BTreeMap::new();
    let mut in_accepted_group = false;
    let mut doc_lines: Vec<String> = Vec::new();

    for raw_line in src.lines() {
        let line = raw_line.trim();
        if line.contains("feature-group-start: accepted features") {
            in_accepted_group = true;
            doc_lines.clear();
            continue;
        }
        if line.contains("feature-group-end: accepted features") {
            break;
        }
        if !in_accepted_group {
            continue;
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

        if let Some(inner) = line
            .strip_prefix("(accepted,")
            .and_then(|s| s.strip_suffix("),"))
        {
            let parts: Vec<&str> = inner.splitn(3, ',').map(str::trim).collect();
            if parts.len() == 3 {
                let feature = parts[0].to_string();
                let ver_raw = parts[1].trim_matches('"');
                let issue_raw = parts[2];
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
            doc_lines.clear();
        } else {
            doc_lines.clear();
        }
    }

    for list in by_version.values_mut() {
        list.sort_by(|a, b| a.feature.cmp(&b.feature));
    }
    by_version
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
}
