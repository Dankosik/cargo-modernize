//! Thread-safe `OnceLock<Option<Arc<ModuleScopeSummary>>>` cache implementing `ParentScopeLoader`
//! across workspace files, child out-of-line modules, crate roots, and nested inline module chains.

use crate::scan_scope::{BoundedRead, MAX_FILE_BYTES, read_bounded_utf8};
use crate::scope::{ModuleScopeSummary, ParentScopeLoader, summarize_source_file_scopes};
use crate::syntax_adapter::{RustEdition, Utf8BomText, parse_source_file};
use rustc_hash::{FxHashMap, FxHashSet};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

/// Parent attachment of an out-of-line module file `child.rs` (`mod child;` inside `parent_display_path`
/// at `inline_module_chain`, e.g. `["inner"]` for `mod inner { mod child; }`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct ParentAttachment {
    pub parent_display_path: String,
    pub inline_module_chain: Vec<String>,
    /// Rust identifier of the `mod <name>;` declaration in the parent scope.
    pub child_mod_name: String,
}

impl ParentAttachment {
    pub(crate) fn parent_scope_key(&self) -> String {
        if self.inline_module_chain.is_empty() {
            self.parent_display_path.clone()
        } else {
            format!(
                "{}::{}",
                self.parent_display_path,
                self.inline_module_chain.join("::")
            )
        }
    }
}

struct CachedFileEntry {
    disk_path: PathBuf,
    edition: RustEdition,
    has_parent: bool,
    /// True for crate roots and parent modules that other files may query via `super::` / `crate::`.
    /// Leaf files skip eager seeding in `runner.rs` so finished leaf scopes are freed immediately.
    is_parent_or_root: bool,
    cell: OnceLock<Option<Arc<ModuleScopeSummary>>>,
}

/// Workspace-wide lazy, lock-free (`OnceLock` per file) cache of `Arc<ModuleScopeSummary>`.
pub(crate) struct WorkspaceScopeCache {
    /// Keyed by `display_path` (workspace-relative `/` path).
    files: FxHashMap<String, CachedFileEntry>,
    /// Keyed by child `display_path` -> parent attachments (empty/absent for crate roots;
    /// multiple entries when a file is shared across multiple crate roots/parents).
    parents: FxHashMap<String, Vec<ParentAttachment>>,
    /// Reverse index `parent_scope_key -> child_mod_name -> Vec<child_display_path>`.
    children: FxHashMap<String, FxHashMap<String, Vec<String>>>,
}

impl WorkspaceScopeCache {
    pub(crate) fn with_multi_parents(
        file_entries: impl IntoIterator<
            Item = (
                String,
                PathBuf,
                RustEdition,
                Option<Arc<ModuleScopeSummary>>,
            ),
        >,
        parents: HashMap<String, Vec<ParentAttachment>>,
    ) -> Self {
        let parents: FxHashMap<String, Vec<ParentAttachment>> = parents.into_iter().collect();
        let mut children: FxHashMap<String, FxHashMap<String, Vec<String>>> = FxHashMap::default();
        let mut parent_files: FxHashSet<&str> = FxHashSet::default();
        for (child_display_path, atts) in &parents {
            for att in atts {
                parent_files.insert(att.parent_display_path.as_str());
                if att.child_mod_name.is_empty() {
                    continue;
                }
                let list = children
                    .entry(att.parent_scope_key())
                    .or_default()
                    .entry(att.child_mod_name.clone())
                    .or_default();
                if !list.contains(child_display_path) {
                    list.push(child_display_path.clone());
                }
            }
        }

        let mut files = FxHashMap::default();
        for (display_path, disk_path, edition, precomputed_scope) in file_entries {
            let has_parent = parents.get(&display_path).is_some_and(|v| !v.is_empty());
            let is_parent_or_root = !has_parent || parent_files.contains(display_path.as_str());
            let cell = OnceLock::new();
            if let Some(scope) = precomputed_scope
                && scope.external_parent_key.is_some() == has_parent
            {
                let _ = cell.set(Some(scope));
            }
            files.insert(
                display_path,
                CachedFileEntry {
                    disk_path,
                    edition,
                    has_parent,
                    is_parent_or_root,
                    cell,
                },
            );
        }

        Self {
            files,
            parents,
            children,
        }
    }

    /// Returns `true` when `display_path` is a crate root or parent module whose scope summary
    /// should be retained for other files; leaf files return `false` so their scopes drop immediately.
    #[inline]
    pub(crate) fn should_cache_scope(&self, display_path: &str) -> bool {
        self.files
            .get(display_path)
            .is_some_and(|e| e.is_parent_or_root)
    }

    /// Seeds `display_path`'s root scope summary when a worker has already built it, avoiding a redundant parse.
    pub(crate) fn seed_file_root_scope(&self, display_path: &str, scope: Arc<ModuleScopeSummary>) {
        if let Some(entry) = self.files.get(display_path) {
            let _ = entry.cell.set(Some(scope));
        }
    }

    /// Gets or lazily parses and summarizes `display_path` at most once across all worker threads.
    pub(crate) fn get_file_root_scope(
        &self,
        display_path: &str,
    ) -> Option<Arc<ModuleScopeSummary>> {
        let entry = self.files.get(display_path)?;
        entry
            .cell
            .get_or_init(|| {
                let raw = match read_bounded_utf8(&entry.disk_path, MAX_FILE_BYTES) {
                    BoundedRead::Ok(s) => s,
                    _ => return None,
                };
                let bom = Utf8BomText::new(&raw);
                let parsed = parse_source_file(bom.body, entry.edition);
                let ext_key = entry.has_parent.then(|| display_path.to_string());
                Some(summarize_source_file_scopes(
                    &parsed.root,
                    display_path,
                    ext_key,
                ))
            })
            .clone()
    }
}

impl ParentScopeLoader for WorkspaceScopeCache {
    fn load_parent_scope(&self, child_scope_key: &str) -> Option<Arc<ModuleScopeSummary>> {
        self.load_parent_scopes(child_scope_key).into_iter().next()
    }

    fn load_parent_scopes(&self, child_scope_key: &str) -> Vec<Arc<ModuleScopeSummary>> {
        let Some(attachments) = self.parents.get(child_scope_key) else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(attachments.len());
        for attachment in attachments {
            let Some(mut curr) = self.get_file_root_scope(&attachment.parent_display_path) else {
                continue;
            };
            let mut ok = true;
            for seg in &attachment.inline_module_chain {
                if let Some(next) = curr.inline_children.get(seg).cloned() {
                    curr = next;
                } else {
                    ok = false;
                    break;
                }
            }
            if ok {
                out.push(curr);
            }
        }
        out
    }

    fn load_child_scopes(
        &self,
        parent_scope_key: &str,
        child_mod_name: &str,
    ) -> Vec<Arc<ModuleScopeSummary>> {
        let Some(paths) = self
            .children
            .get(parent_scope_key)
            .and_then(|by_child| by_child.get(child_mod_name))
        else {
            return Vec::new();
        };
        paths
            .iter()
            .filter_map(|p| self.get_file_root_scope(p))
            .collect()
    }

    fn load_crate_root_scope(&self, crate_root_key: &str) -> Option<Arc<ModuleScopeSummary>> {
        self.get_file_root_scope(crate_root_key)
    }

    fn has_external_parent(&self, scope_key: &str) -> bool {
        self.files.get(scope_key).map_or_else(
            || self.parents.get(scope_key).is_some_and(|v| !v.is_empty()),
            |e| e.has_parent,
        )
    }

    fn get_cached_file_scope(&self, display_path: &str) -> Option<Arc<ModuleScopeSummary>> {
        self.files
            .get(display_path)
            .and_then(|e| e.cell.get())
            .and_then(Clone::clone)
    }
}
