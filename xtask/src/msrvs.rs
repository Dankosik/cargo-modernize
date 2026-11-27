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

fn camel_to_snake(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for (i, ch) in s.chars().enumerate() {
        if ch.is_ascii_uppercase() {
            if i > 0 {
                out.push('_');
            }
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push(ch);
        }
    }
    out
}

fn owner_prefixes_for_path(path: &str) -> Vec<String> {
    let mut out = Vec::new();
    let segs: Vec<&str> = path.split("::").collect();
    if segs.len() < 2 {
        return out;
    }
    for &raw_seg in &segs[..segs.len() - 1] {
        let seg = raw_seg
            .trim()
            .trim_start_matches('<')
            .trim_end_matches('>')
            .split('<')
            .next()
            .unwrap_or(raw_seg)
            .trim();
        if seg.is_empty() {
            continue;
        }
        if seg.starts_with("*const") || seg.starts_with("*mut") {
            out.push("ptr".to_string());
            out.push("raw_ptr".to_string());
            out.push("pointer".to_string());
            continue;
        }
        if seg.starts_with('[') {
            out.push("slice".to_string());
            continue;
        }
        let lower = seg.to_ascii_lowercase();
        let snake = camel_to_snake(seg);
        match lower.as_str() {
            "u8" | "u16" | "u32" | "u64" | "u128" | "usize" => {
                out.push("uint".to_string());
                out.push("unsigned".to_string());
                out.push("int".to_string());
            }
            "i8" | "i16" | "i32" | "i64" | "i128" | "isize" => {
                out.push("int".to_string());
                out.push("signed".to_string());
            }
            "f16" | "f32" | "f64" | "f128" => {
                out.push("float".to_string());
            }
            _ => {}
        }
        out.push(lower);
        if snake != out.last().map(String::as_str).unwrap_or("") {
            out.push(snake);
        }
    }
    out
}

fn is_type_family_token(tok: &str) -> bool {
    matches!(
        tok,
        "int"
            | "uint"
            | "signed"
            | "unsigned"
            | "float"
            | "option"
            | "result"
            | "slice"
            | "str"
            | "char"
            | "ptr"
            | "raw"
            | "pointer"
    )
}

fn gate_matches_path(g_stripped: &str, path: &str) -> bool {
    let Some(tail) = path.rsplit("::").next() else {
        return false;
    };
    let t = tail.to_ascii_lowercase();
    if t.len() < 4 {
        return false;
    }
    if g_stripped == t {
        return true;
    }
    let owners = owner_prefixes_for_path(path);
    if let Some(prefix) = g_stripped
        .strip_suffix(&t)
        .and_then(|p| p.strip_suffix('_'))
    {
        if owners.iter().any(|o| o == prefix) {
            return true;
        }
        // Composite family prefixes like `UINT_FLOAT_MIDPOINT` or `OPTION_RESULT_INSPECT`.
        let parts: Vec<&str> = prefix.split('_').collect();
        if parts.len() >= 2
            && parts.iter().all(|p| is_type_family_token(p))
            && parts.iter().any(|p| owners.iter().any(|o| o == p))
        {
            return true;
        }
    }
    // Abbreviated plural method stems under matching owner prefix (e.g. `DURATION_FROM_MINUTES_HOURS` -> `Duration::from_mins`).
    if let Some(stem) = t.strip_suffix('s')
        && stem.len() >= 6
        && owners.iter().any(|o| {
            g_stripped
                .strip_prefix(o)
                .and_then(|r| r.strip_prefix('_'))
                .is_some_and(|rest| rest.contains(stem))
        })
    {
        return true;
    }
    false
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

    let mut matched = Vec::new();
    for gate in gates_in_release {
        let g = gate.to_ascii_lowercase();
        let g_stripped = g.strip_prefix("const_").unwrap_or(&g);
        let hit = (!feat_lower.is_empty()
            && (g == feat_lower
                || g_stripped == feat_lower
                || feat_lower.contains(g_stripped)
                || g_stripped.contains(&feat_lower)))
            || paths.iter().any(|p| gate_matches_path(g_stripped, p));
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

        // Regression: `ISOLATE_LOWEST_ONE` must NOT match `u32::lowest_one`, only `u32::isolate_lowest_one`.
        let gates_97 = vec!["ISOLATE_LOWEST_ONE".to_string(), "BIT_WIDTH".to_string()];
        assert!(
            match_msrvs_for_entry(
                &gates_97,
                Some("int_lowest_highest_one"),
                &[
                    "u32::lowest_one".to_string(),
                    "u32::highest_one".to_string()
                ],
            )
            .is_empty()
        );
        assert_eq!(
            match_msrvs_for_entry(
                &gates_97,
                Some("isolate_most_least_significant_one"),
                &["u32::isolate_lowest_one".to_string()],
            ),
            vec!["ISOLATE_LOWEST_ONE"]
        );

        // Positive: `DURATION_FROM_MINUTES_HOURS` matches `Duration::from_mins` / `from_hours`.
        assert_eq!(
            match_msrvs_for_entry(
                &map[&RustMinorVersion::new(1, 91)],
                Some("duration_constructors_lite"),
                &["core::time::Duration::from_mins".to_string()],
            ),
            vec!["DURATION_FROM_MINUTES_HOURS"]
        );
    }
}
