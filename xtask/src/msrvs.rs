use cargo_modernize_core::inventory::RustMinorVersion;
use std::collections::BTreeMap;

/// Parses `msrv_aliases! { 1,99,0 { BOX_INTO_NON_NULL } ... }` from `clippy_utils/src/msrvs.rs`.
pub(crate) fn parse_clippy_msrvs(src: &str) -> BTreeMap<RustMinorVersion, Vec<String>> {
    let mut map: BTreeMap<RustMinorVersion, Vec<String>> = BTreeMap::new();
    let Some(macro_idx) = src.find("msrv_aliases!") else {
        return map;
    };
    let rest = &src[macro_idx + "msrv_aliases!".len()..];
    let Some(open_brace) = rest.find('{') else {
        return map;
    };
    let mut depth = 0usize;
    let mut end_brace = None;
    for (idx, ch) in rest[open_brace..].char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    end_brace = Some(open_brace + idx);
                    break;
                }
            }
            _ => {}
        }
    }
    let Some(end_brace) = end_brace else {
        return map;
    };
    let body = &rest[open_brace + 1..end_brace];

    let mut cursor = body;
    while let Some(inner_open) = cursor.find('{') {
        let header = cursor[..inner_open].trim();
        // Take the last line of `header` in case comments preceded it.
        let ver_line = header
            .lines()
            .rev()
            .map(str::trim)
            .find(|l| !l.is_empty() && !l.starts_with("//"))
            .unwrap_or("");
        let after_open = &cursor[inner_open + 1..];
        let Some(inner_close) = after_open.find('}') else {
            break;
        };
        let names_blob = &after_open[..inner_close];
        let nums: Vec<u32> = ver_line
            .split(',')
            .filter_map(|p| p.trim().parse::<u32>().ok())
            .collect();
        if nums.len() >= 2 {
            let ver = RustMinorVersion::new(nums[0], nums[1]);
            let entry = map.entry(ver).or_default();
            for raw_name in names_blob.lines() {
                let clean_line = raw_name.split("//").next().unwrap_or("");
                for tok in clean_line.split(',') {
                    let ident = tok.trim();
                    if !ident.is_empty()
                        && ident
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                    {
                        entry.push(ident.to_string());
                    }
                }
            }
        }
        cursor = &after_open[inner_close + 1..];
    }

    for list in map.values_mut() {
        list.sort();
        list.dedup();
    }
    map
}

/// Matches Clippy MSRV gate constants from `ver` to a feature name or canonical item paths.
pub(crate) fn match_msrvs_for_entry(
    gates_in_release: &[String],
    feature: Option<&str>,
    paths: &[String],
) -> Vec<String> {
    if gates_in_release.is_empty() {
        return Vec::new();
    }
    let feat_lower = feature.unwrap_or("").to_ascii_lowercase();
    let tail_tokens: Vec<String> = paths
        .iter()
        .filter_map(|p| p.rsplit("::").next())
        .map(|s| s.to_ascii_lowercase())
        .collect();

    let mut matched = Vec::new();
    for gate in gates_in_release {
        let g = gate.to_ascii_lowercase();
        let g_stripped = g.strip_prefix("const_").unwrap_or(&g);
        let hit = (!feat_lower.is_empty()
            && (g == feat_lower
                || g_stripped == feat_lower
                || feat_lower.contains(g_stripped)
                || g_stripped.contains(&feat_lower)))
            || tail_tokens
                .iter()
                .any(|t| t.len() >= 4 && (g_stripped == t || g_stripped.ends_with(t)));
        if hit {
            matched.push(gate.clone());
        }
    }
    matched.sort();
    matched.dedup();
    matched
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_msrv_aliases_block() {
        let sample = r#"
msrv_aliases! {
    1,91,0 { DURATION_FROM_MINUTES_HOURS }
    1,87,0 { INT_MIDPOINT, UNSIGNED_IS_MULTIPLE_OF, INTEGER_SIGN_CAST }
}
"#;
        let map = parse_clippy_msrvs(sample);
        assert_eq!(
            map[&RustMinorVersion::new(1, 87)],
            vec![
                "INTEGER_SIGN_CAST",
                "INT_MIDPOINT",
                "UNSIGNED_IS_MULTIPLE_OF"
            ]
        );
        let hits = match_msrvs_for_entry(
            &map[&RustMinorVersion::new(1, 87)],
            Some("integer_sign_cast"),
            &["u32::cast_signed".to_string()],
        );
        assert_eq!(hits, vec!["INTEGER_SIGN_CAST"]);
    }
}
