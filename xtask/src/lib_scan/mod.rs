mod assemble;
mod expand;
mod extract;
mod relaxation;
mod resolve;

pub(crate) use assemble::assemble_library_entries_for_release;
pub(crate) use relaxation::{SignatureRecord, diff_bound_relaxations};

use cargo_modernize_core::{CrateTier, ItemKind, RustMinorVersion};
use expand::{
    collect_file_macros, record_direct_ast_attr_offsets, scan_raw_token_trees_for_zero_loss,
};
use extract::{
    ContainerScope, StabilityAttrKind, extract_items_from_container, extract_stability_attr,
};
use ra_ap_mbe::DeclarativeMacro;
use ra_ap_span::Edition as SpanEdition;
use ra_ap_syntax::{AstNode, Edition, SourceFile, ast};
use resolve::{
    CratePathResolver, collect_module_metadata, collect_pub_use_rewrites, file_rel_to_mod_path,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub(crate) struct ExtractedAttrItem {
    pub crate_tier: CrateTier,
    pub stable_feat: Option<(String, RustMinorVersion)>,
    pub const_feat: Option<(String, RustMinorVersion)>,
    pub deprecated: Option<(RustMinorVersion, Option<String>)>,
    pub module_stability: Option<(String, RustMinorVersion)>,
    pub item_kind: ItemKind,
    pub canonical_path: String,
    pub trait_ref: Option<String>,
    pub self_ty: Option<String>,
    pub where_bounds: Option<String>,
    pub reexport_of: Option<String>,
    pub is_prelude: bool,
    pub signature_at_item_stab: String,
    pub signature_const_enabled: Option<String>,
    pub body: Option<String>,
    pub has_trivial_body: bool,
    pub methods: Vec<String>,
    pub has_default_body: bool,
}

#[derive(Debug, Default)]
pub(crate) struct LibraryScanSnapshot {
    pub items: Vec<ExtractedAttrItem>,
    pub raw_tt_stable: BTreeMap<(RustMinorVersion, String), Vec<String>>,
    pub raw_tt_const: BTreeMap<(RustMinorVersion, String), Vec<String>>,
    pub signatures: BTreeMap<(ItemKind, String), SignatureRecord>,
    pub parse_error_files: usize,
}

struct ScanContext<'a> {
    db: &'a salsa::DatabaseImpl,
    tier: CrateTier,
    ref_ver_for_docs: RustMinorVersion,
    resolver: &'a CratePathResolver,
    crate_macros: &'a BTreeMap<String, Vec<DeclarativeMacro>>,
    upstream_macros: &'a BTreeMap<String, Vec<DeclarativeMacro>>,
}

/// Scans `library/{core,alloc,std,proc_macro}/src` at a single checked-out tree.
pub(crate) fn scan_library_tree(
    lib_root: &Path,
    ref_ver_for_docs: RustMinorVersion,
) -> Result<LibraryScanSnapshot, String> {
    let mut snapshot = LibraryScanSnapshot::default();
    let db = salsa::DatabaseImpl::default();
    let ed = SpanEdition::Edition2024;

    let tiers = [
        (CrateTier::Core, "core"),
        (CrateTier::Alloc, "alloc"),
        (CrateTier::Std, "std"),
        (CrateTier::ProcMacro, "proc_macro"),
    ];

    let mut upstream_macros: BTreeMap<String, Vec<DeclarativeMacro>> = BTreeMap::new();

    for (tier, dir_name) in tiers {
        let src_dir = lib_root.join(dir_name).join("src");
        if !src_dir.is_dir() {
            continue;
        }
        let mut files = Vec::new();
        walk_rs_excluding_tests(&src_dir, &mut files)?;
        files.sort();

        let mut parsed_files: Vec<(PathBuf, String, String, String, ast::SourceFile)> = Vec::new();
        let mut crate_macros: BTreeMap<String, Vec<DeclarativeMacro>> = BTreeMap::new();
        let mut file_local_macros: BTreeMap<PathBuf, BTreeMap<String, DeclarativeMacro>> =
            BTreeMap::new();
        let mut resolver = CratePathResolver::default();

        for f in &files {
            let src = fs::read_to_string(f)
                .map_err(|e| format!("failed to read {}: {e}", f.display()))?;
            let rel = f
                .strip_prefix(&src_dir)
                .unwrap_or(f)
                .to_string_lossy()
                .replace('\\', "/");
            let mod_path = file_rel_to_mod_path(tier.as_str(), &rel);
            let parsed = SourceFile::parse(&src, Edition::Edition2024);
            if !parsed.errors().is_empty() {
                snapshot.parse_error_files += 1;
            }
            let root = parsed.tree();

            if let Some((feat, since)) =
                extract_stability_attr(root.syntax(), StabilityAttrKind::Inner)
            {
                resolver
                    .module_stability
                    .insert(mod_path.clone(), (feat, since));
            }

            let local_map = collect_file_macros(root.syntax(), ed, &mut crate_macros);
            file_local_macros.insert(f.clone(), local_map);

            collect_module_metadata(root.syntax(), &mod_path, &mut resolver);

            parsed_files.push((f.clone(), rel, mod_path, src, root));
        }

        for (_, _, mod_path, _, root) in &parsed_files {
            collect_pub_use_rewrites(root.syntax(), mod_path, tier, &mut resolver);
        }

        let ctx = ScanContext {
            db: &db,
            tier,
            ref_ver_for_docs,
            resolver: &resolver,
            crate_macros: &crate_macros,
            upstream_macros: &upstream_macros,
        };

        for (f, rel, mod_path, src, root) in &parsed_files {
            let rel_with_crate = format!("{}/{rel}", tier.as_str());
            let mut seen_attr_hash_offsets = BTreeSet::new();
            record_direct_ast_attr_offsets(root.syntax(), &mut seen_attr_hash_offsets);
            scan_raw_token_trees_for_zero_loss(
                root.syntax(),
                src,
                &rel_with_crate,
                &seen_attr_hash_offsets,
                &mut snapshot.raw_tt_stable,
                &mut snapshot.raw_tt_const,
            );

            let inherited_mod_stab = resolver.effective_module_stability(mod_path);
            let scope = ContainerScope {
                mod_path,
                mod_stability: inherited_mod_stab.as_ref(),
                enclosing_impl: None,
                file_macros: &file_local_macros[f],
                depth: 0,
            };
            extract_items_from_container(&ctx, &scope, root.syntax(), &mut snapshot);
        }

        for (k, v) in crate_macros {
            upstream_macros.entry(k).or_default().extend(v);
        }
    }

    Ok(snapshot)
}

fn walk_rs_excluding_tests(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = fs::read_dir(dir)
        .map_err(|e| format!("failed to read directory {}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("failed to read entry in {}: {e}", dir.display()))?;
        let p = entry.path();
        let name = p
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        if p.is_dir() {
            if matches!(
                name.as_str(),
                "tests" | "benches" | "stdarch" | "std_detect"
            ) {
                continue;
            }
            walk_rs_excluding_tests(&p, out)?;
        } else if p.extension().is_some_and(|e| e == "rs") {
            out.push(p);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn walk_rs_excluding_tests_propagates_read_dir_errors() {
        let mut out = Vec::new();
        let err = walk_rs_excluding_tests(
            Path::new("/nonexistent/cargo-modernize-lib-scan-dir"),
            &mut out,
        )
        .expect_err("unreadable directory must return error");
        assert!(err.contains("failed to read directory"), "got: {err}");
    }
}
