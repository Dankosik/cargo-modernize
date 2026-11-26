//! Thread-safe `OnceLock<Option<Arc<ModuleScopeSummary>>>` cache implementing `ParentScopeLoader`
//! across workspace files, child out-of-line modules, crate roots, and nested inline module chains
//! (`design.md §4.6`, `T03`, `Р2-6`, `Р3-3`).

use crate::scope::{ModuleScopeSummary, ParentScopeLoader, summarize_source_file_scopes};
use crate::syntax_adapter::{RustEdition, Utf8BomText, parse_source_file};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

/// Parent attachment of an out-of-line module file `child.rs` (`mod child;` inside `parent_display_path`
/// at `inline_module_chain`, e.g. `["inner"]` for `mod inner { mod child; }`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ParentAttachment {
    pub parent_display_path: String,
    pub inline_module_chain: Vec<String>,
    /// Rust identifier of the `mod <name>;` declaration in the parent scope (`Р3-3`).
    pub child_mod_name: String,
}

impl ParentAttachment {
    pub fn parent_scope_key(&self) -> String {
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
    preloaded_text: Option<Arc<str>>,
    cell: OnceLock<Option<Arc<ModuleScopeSummary>>>,
}

/// Workspace-wide lazy, lock-free (`OnceLock` per file) cache of `Arc<ModuleScopeSummary>`.
pub struct WorkspaceScopeCache {
    /// Keyed by `display_path` (workspace-relative `/` path).
    files: HashMap<String, CachedFileEntry>,
    /// Keyed by child `display_path` -> parent attachments (empty/absent for crate roots;
    /// multiple entries when a file is shared across multiple crate roots/parents).
    parents: HashMap<String, Vec<ParentAttachment>>,
    /// Reverse index `(parent_scope_key, child_mod_name) -> Vec<child_display_path>` (`Р3-3`).
    children: HashMap<(String, String), Vec<String>>,
}

impl WorkspaceScopeCache {
    pub fn new(
        file_entries: impl IntoIterator<Item = (String, PathBuf, RustEdition)>,
        single_parents: HashMap<String, ParentAttachment>,
    ) -> Self {
        let multi = single_parents
            .into_iter()
            .map(|(k, v)| (k, vec![v]))
            .collect();
        Self::with_multi_parents(file_entries, multi)
    }

    pub fn with_multi_parents(
        file_entries: impl IntoIterator<Item = (String, PathBuf, RustEdition)>,
        parents: HashMap<String, Vec<ParentAttachment>>,
    ) -> Self {
        Self::with_multi_parents_and_buffers(
            file_entries.into_iter().map(|(d, p, e)| (d, p, e, None)),
            parents,
        )
    }

    pub fn with_multi_parents_and_buffers(
        file_entries: impl IntoIterator<Item = (String, PathBuf, RustEdition, Option<Arc<str>>)>,
        parents: HashMap<String, Vec<ParentAttachment>>,
    ) -> Self {
        let mut files = HashMap::new();
        for (display_path, disk_path, edition, preloaded_text) in file_entries {
            let has_parent = parents.get(&display_path).is_some_and(|v| !v.is_empty());
            files.insert(
                display_path,
                CachedFileEntry {
                    disk_path,
                    edition,
                    has_parent,
                    preloaded_text,
                    cell: OnceLock::new(),
                },
            );
        }

        let mut children: HashMap<(String, String), Vec<String>> = HashMap::new();
        for (child_display_path, atts) in &parents {
            for att in atts {
                if att.child_mod_name.is_empty() {
                    continue;
                }
                let list = children
                    .entry((att.parent_scope_key(), att.child_mod_name.clone()))
                    .or_default();
                if !list.contains(child_display_path) {
                    list.push(child_display_path.clone());
                }
            }
        }

        Self {
            files,
            parents,
            children,
        }
    }

    /// Seeds `display_path`'s root scope summary when a worker has already built it (`Р5 §3.2`).
    pub fn seed_file_root_scope(&self, display_path: &str, scope: Arc<ModuleScopeSummary>) {
        if let Some(entry) = self.files.get(display_path) {
            let _ = entry.cell.set(Some(scope));
        }
    }

    /// Gets or lazily parses and summarizes `display_path` at most once across all worker threads.
    pub fn get_file_root_scope(&self, display_path: &str) -> Option<Arc<ModuleScopeSummary>> {
        let entry = self.files.get(display_path)?;
        entry
            .cell
            .get_or_init(|| {
                let owned_bytes;
                let raw: &str = if let Some(ref pre) = entry.preloaded_text {
                    pre.as_ref()
                } else {
                    owned_bytes = fs::read(&entry.disk_path).ok()?;
                    if owned_bytes.len() > 2 * 1024 * 1024 {
                        return None;
                    }
                    std::str::from_utf8(&owned_bytes).ok()?
                };
                let bom = Utf8BomText::new(raw);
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
            .get(&(parent_scope_key.to_string(), child_mod_name.to_string()))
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
}
