use crate::normalize::collapse_ws_outside_strings;
use cargo_modernize_core::{
    EditionChangeEntry, EditionInventoryFile, RustEdition, RustMinorVersion, TriageHint,
};
use std::fs;
use std::path::Path;

/// Parses `src/SUMMARY.md` and the corresponding markdown chapters for `rust-2021` or `rust-2024`
/// from an `edition-guide` tree (`<edition_guide_root>/src`).
pub(crate) fn extract_edition_inventory(
    edition_guide_src: &Path,
    edition: &str,
    rust_version: RustMinorVersion,
    source_ref: &str,
) -> Result<EditionInventoryFile, String> {
    let summary_path = edition_guide_src.join("SUMMARY.md");
    let summary_md = fs::read_to_string(&summary_path)
        .map_err(|e| format!("failed to read {}: {e}", summary_path.display()))?;

    let prefix_dir = format!("rust-{edition}/");
    let mut entries = Vec::new();
    let mut current_category = "General".to_string();
    let mut in_target_edition = false;

    for raw_line in summary_md.lines() {
        let trimmed = raw_line.trim_start();
        let indent = raw_line.len() - trimmed.len();
        let Some(rest) = trimmed
            .strip_prefix("- [")
            .or_else(|| trimmed.strip_prefix("* ["))
        else {
            continue;
        };
        let Some((title, after_bracket)) = rest.split_once("](") else {
            continue;
        };
        let Some((rel_md, _)) = after_bracket.split_once(')') else {
            continue;
        };
        let rel_md = rel_md.trim_start_matches("./");

        if rel_md == format!("rust-{edition}/index.md") {
            in_target_edition = true;
            current_category = "Overview".to_string();
            continue;
        }
        if in_target_edition && !rel_md.starts_with(&prefix_dir) {
            if indent == 0 {
                break;
            }
            continue;
        }
        if !rel_md.starts_with(&prefix_dir) {
            continue;
        }
        in_target_edition = true;

        let sub_rel = &rel_md[prefix_dir.len()..];
        if sub_rel == "index.md" {
            continue;
        }

        // Category grouping chapters (indent <= 2 or `.../index.md`) update `current_category`.
        let md_file = edition_guide_src.join(rel_md);
        let md_body = fs::read_to_string(&md_file).unwrap_or_default();

        // Check if this entry is purely a section container (`index.md` or parent bullet with no substantive rule).
        if indent <= 2
            && !sub_rel.contains('/')
            && has_child_chapters(&summary_md, rel_md, &prefix_dir)
        {
            current_category = title.trim().to_string();
            continue;
        }
        if sub_rel.ends_with("/index.md") {
            current_category = title.trim().to_string();
            continue;
        }

        let slug = sub_rel
            .strip_suffix(".md")
            .unwrap_or(sub_rel)
            .replace('/', "-");
        let html_rel = sub_rel.strip_suffix(".md").unwrap_or(sub_rel);
        let docs_url =
            format!("https://doc.rust-lang.org/edition-guide/rust-{edition}/{html_rel}.html");
        let summary =
            extract_first_prose_paragraph(&md_body).unwrap_or_else(|| title.trim().to_string());
        let lang_features = infer_edition_lang_features(&slug);
        let triage_hint = if slug.contains("prelude") {
            Some(TriageHint::PreludeOrPromotion)
        } else {
            None
        };

        entries.push(EditionChangeEntry {
            id: format!("edition-{edition}::{slug}"),
            category: current_category.clone(),
            title: title.trim().to_string(),
            chapter_path: rel_md.to_string(),
            lang_features,
            summary,
            docs_url,
            triage_hint,
        });
    }

    if entries.is_empty() {
        return Err(format!(
            "no chapters found for edition {edition} in {}",
            summary_path.display()
        ));
    }

    let parsed_edition: RustEdition = edition.parse()?;
    Ok(EditionInventoryFile {
        schema_version: 1,
        edition: parsed_edition,
        rust_version,
        source_ref: source_ref.to_string(),
        entries,
    })
}

fn has_child_chapters(summary_md: &str, parent_rel: &str, prefix_dir: &str) -> bool {
    let mut found_parent = false;
    let mut parent_indent = 0usize;
    for raw in summary_md.lines() {
        let trimmed = raw.trim_start();
        let indent = raw.len() - trimmed.len();
        if !trimmed.starts_with("- [") && !trimmed.starts_with("* [") {
            continue;
        }
        if found_parent {
            return indent > parent_indent && trimmed.contains(prefix_dir);
        }
        if trimmed.contains(&format!("({parent_rel})"))
            || trimmed.contains(&format!("./{parent_rel})"))
        {
            found_parent = true;
            parent_indent = indent;
        }
    }
    false
}

fn extract_first_prose_paragraph(md: &str) -> Option<String> {
    let mut para = Vec::new();
    let mut in_code = false;
    let mut in_comment = false;

    for raw in md.lines() {
        let t = raw.trim();
        if t.starts_with("```") {
            in_code = !in_code;
            continue;
        }
        if in_code {
            continue;
        }
        if t.starts_with("<!--") {
            if !t.contains("-->") {
                in_comment = true;
            }
            continue;
        }
        if in_comment {
            if t.contains("-->") {
                in_comment = false;
            }
            continue;
        }
        if t.starts_with('#') || t.starts_with('>') {
            if !para.is_empty() {
                break;
            }
            continue;
        }
        if t.is_empty() {
            if !para.is_empty() {
                break;
            }
            continue;
        }
        para.push(t);
    }

    if para.is_empty() {
        None
    } else {
        let joined = collapse_ws_outside_strings(&para.join(" "));
        Some(joined)
    }
}

fn infer_edition_lang_features(slug: &str) -> Vec<String> {
    match slug {
        "prelude" | "additions-to-the-prelude" => {
            vec!["prelude_2021".into(), "prelude_2024".into()]
        }
        "intoiterator-for-arrays" => vec!["array_into_iter".into()],
        "disjoint-capture-in-closures" => vec!["capture_disjoint_fields".into()],
        "panic-macro-consistency" | "non-fmt-panic" => vec!["non_fmt_panics".into()],
        "reserving-syntax" | "reserved-syntax" | "gen-keyword" => vec![],
        "rpit-lifetime-capture" => vec!["lifetime_capture_rules_2024".into()],
        "unsafe-extern" => vec!["unsafe_extern_blocks".into()],
        "unsafe-attributes" => vec!["unsafe_attributes".into()],
        "unsafe-op-in-unsafe-fn" => vec!["unsafe_block_in_unsafe_fn".into()],
        "never-type-fallback" => vec!["never_type_fallback".into()],
        "static-mut-references" => vec![],
        _ => Vec::new(),
    }
}
