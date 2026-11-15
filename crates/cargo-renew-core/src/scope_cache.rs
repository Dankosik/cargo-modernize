//! Thread-safe `OnceLock<Option<Arc<ModuleScopeSummary>>>` cache implementing `ParentScopeLoader`
//! across workspace files and nested inline module chains (`design.md §4.6`, `T03`, `Р2-6`).

use crate::scope::{ModuleScopeSummary, ParentScopeLoader, summarize_source_file_scopes};
use crate::syntax_adapter::{RustEdition, Utf8BomText, parse_source_file};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

/// Parent attachment of an out-of-line module file `child.rs` (`mod child;` inside `parent_display_path`
/// at `inline_module_chain`, e.g. `["inner"]` for `mod inner { mod child; }`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParentAttachment {
    pub parent_display_path: String,
    pub inline_module_chain: Vec<String>,
}

struct CachedFileEntry {
    disk_path: PathBuf,
    edition: RustEdition,
    has_parent: bool,
    cell: OnceLock<Option<Arc<ModuleScopeSummary>>>,
}

/// Workspace-wide lazy, lock-free (`OnceLock` per file) cache of `Arc<ModuleScopeSummary>`.
pub struct WorkspaceScopeCache {
    /// Keyed by `display_path` (workspace-relative `/` path).
    files: HashMap<String, CachedFileEntry>,
    /// Keyed by child `display_path` -> parent attachment (`None` or absent for crate roots).
    parents: HashMap<String, ParentAttachment>,
}

impl WorkspaceScopeCache {
    pub fn new(
        file_entries: impl IntoIterator<Item = (String, PathBuf, RustEdition)>,
        parents: HashMap<String, ParentAttachment>,
    ) -> Self {
        let mut files = HashMap::new();
        for (display_path, disk_path, edition) in file_entries {
            let has_parent = parents.contains_key(&display_path);
            files.insert(
                display_path,
                CachedFileEntry {
                    disk_path,
                    edition,
                    has_parent,
                    cell: OnceLock::new(),
                },
            );
        }
        Self { files, parents }
    }

    /// Gets or lazily parses and summarizes `display_path` at most once across all worker threads.
    pub fn get_file_root_scope(&self, display_path: &str) -> Option<Arc<ModuleScopeSummary>> {
        let entry = self.files.get(display_path)?;
        entry
            .cell
            .get_or_init(|| {
                let bytes = fs::read(&entry.disk_path).ok()?;
                if bytes.len() > 2 * 1024 * 1024 {
                    return None;
                }
                let raw = std::str::from_utf8(&bytes).ok()?;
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
        let attachment = self.parents.get(child_scope_key)?;
        let mut curr = self.get_file_root_scope(&attachment.parent_display_path)?;
        for seg in &attachment.inline_module_chain {
            curr = curr.inline_children.get(seg)?.clone();
        }
        Some(curr)
    }
}
