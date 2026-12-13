//! Thread-safe `OnceLock`-backed scope cache implementing `ParentScopeLoader` across workspace
//! files, child out-of-line modules, crate roots, nested inline module chains, and multi-edition
//! shared files, with panic-retry isolation and bounded retained-scope capacity.

use crate::fs_util::{MAX_FILE_BYTES, read_bounded_utf8};
use crate::panic_util::run_with_silent_catch_unwind;
use crate::scope::{
    ExternalAliasSummary, ModuleScopeSummary, ParentScopeLoader, summarize_source_file_scopes,
};
use crate::syntax_adapter::{RustEdition, Utf8BomText, parse_source_file};
use rustc_hash::{FxHashMap, FxHashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock, PoisonError, RwLock};

const DEFAULT_MAX_RETAINED_SCOPES: usize = 4096;
const DEFAULT_MAX_RETAINED_LEAF_SCOPES: usize = 256;
const DEFAULT_MAX_SECONDARY_EDITION_CELLS: usize = 256;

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

#[derive(Debug, Clone)]
enum CachedScope {
    Ready(Arc<ModuleScopeSummary>),
    LoadFailed,
    Panicked,
}

enum LoadAttempt {
    Loaded(Arc<ModuleScopeSummary>),
    Failed,
}

enum CellRead {
    Hit(Option<Arc<ModuleScopeSummary>>),
    Empty,
}

struct ScopeCell(OnceLock<CachedScope>);

impl ScopeCell {
    const fn new() -> Self {
        Self(OnceLock::new())
    }

    fn try_read(&self) -> CellRead {
        match self.0.get() {
            Some(CachedScope::Ready(scope)) => CellRead::Hit(Some(Arc::clone(scope))),
            Some(CachedScope::LoadFailed | CachedScope::Panicked) => CellRead::Hit(None),
            None => CellRead::Empty,
        }
    }

    fn get_ready(&self) -> Option<Arc<ModuleScopeSummary>> {
        match self.0.get()? {
            CachedScope::Ready(scope) => Some(Arc::clone(scope)),
            CachedScope::LoadFailed | CachedScope::Panicked => None,
        }
    }

    fn seed_if_empty(&self, scope: Arc<ModuleScopeSummary>) -> bool {
        self.0.set(CachedScope::Ready(scope)).is_ok()
    }

    fn record_failure_if_empty(&self, failure: CachedScope) {
        if matches!(failure, CachedScope::LoadFailed | CachedScope::Panicked) {
            let _ = self.0.set(failure);
        }
    }

    fn get_or_load(
        &self,
        loader: impl FnOnce() -> LoadAttempt,
    ) -> (Option<Arc<ModuleScopeSummary>>, bool) {
        let mut stored_ready = false;
        let state = self.0.get_or_init(|| {
            let outcome = run_load_isolated(loader);
            if matches!(outcome, CachedScope::Ready(_)) {
                stored_ready = true;
            }
            outcome
        });
        let scope = match state {
            CachedScope::Ready(scope) => Some(Arc::clone(scope)),
            CachedScope::LoadFailed | CachedScope::Panicked => None,
        };
        (scope, stored_ready)
    }
}

fn run_load_isolated(loader: impl FnOnce() -> LoadAttempt) -> CachedScope {
    match run_with_silent_catch_unwind(loader) {
        Ok(LoadAttempt::Loaded(scope)) => CachedScope::Ready(scope),
        Ok(LoadAttempt::Failed) => CachedScope::LoadFailed,
        Err(_) => CachedScope::Panicked,
    }
}

struct CapacityPermit<'a> {
    counter: &'a AtomicUsize,
    committed: bool,
}

impl<'a> CapacityPermit<'a> {
    fn try_acquire(counter: &'a AtomicUsize, limit: usize) -> Option<Self> {
        counter
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                (cur < limit).then_some(cur + 1)
            })
            .ok()
            .map(|_| Self {
                counter,
                committed: false,
            })
    }

    fn commit(mut self) {
        self.committed = true;
    }
}

impl Drop for CapacityPermit<'_> {
    fn drop(&mut self) {
        if !self.committed {
            self.counter.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

struct ScopePermits<'a> {
    total: CapacityPermit<'a>,
    leaf: Option<CapacityPermit<'a>>,
}

impl ScopePermits<'_> {
    fn commit(self) {
        self.total.commit();
        if let Some(leaf) = self.leaf {
            leaf.commit();
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct EditionScopeKey {
    display_path: String,
    edition: RustEdition,
}

/// Input descriptor for seeding one discovered module file into `WorkspaceScopeCache`.
pub(crate) struct ScopeCacheEntryInput {
    pub display_path: String,
    pub disk_path: PathBuf,
    pub edition: RustEdition,
    pub precomputed_scope: Option<Arc<ModuleScopeSummary>>,
    pub alias_summary: Option<ExternalAliasSummary>,
}

#[derive(Default)]
struct ComponentAliasState {
    summary: ExternalAliasSummary,
    file_count: u32,
    untracked_count: u32,
}

fn uf_find(parent: &mut [usize], mut x: usize) -> usize {
    while parent[x] != x {
        parent[x] = parent[parent[x]];
        x = parent[x];
    }
    x
}

struct CachedFileEntry {
    disk_path: PathBuf,
    edition: RustEdition,
    has_parent: bool,
    is_parent_or_root: bool,
    component_id: usize,
    is_untracked_alias: bool,
    cell: ScopeCell,
}

/// Workspace-wide lazy, bounded, edition-aware cache of `Arc<ModuleScopeSummary>` with lock-free
/// primary-edition `OnceLock` singleflight and panic-retry isolation.
pub(crate) struct WorkspaceScopeCache {
    files: FxHashMap<String, CachedFileEntry>,
    components: Vec<ComponentAliasState>,
    secondary_editions: RwLock<FxHashMap<EditionScopeKey, Arc<ScopeCell>>>,
    parents: FxHashMap<String, Vec<ParentAttachment>>,
    children: FxHashMap<String, FxHashMap<String, Vec<String>>>,
    retained_scopes: AtomicUsize,
    retained_leaf_scopes: AtomicUsize,
    max_retained_scopes: usize,
    max_retained_leaf_scopes: usize,
    max_secondary_edition_cells: usize,
}

impl WorkspaceScopeCache {
    #[cfg(test)]
    pub(crate) fn with_multi_parents(
        file_entries: impl IntoIterator<
            Item = (
                String,
                PathBuf,
                RustEdition,
                Option<Arc<ModuleScopeSummary>>,
            ),
        >,
        parents: FxHashMap<String, Vec<ParentAttachment>>,
    ) -> Self {
        Self::with_alias_summaries(
            file_entries.into_iter().map(
                |(display_path, disk_path, edition, precomputed_scope)| ScopeCacheEntryInput {
                    display_path,
                    disk_path,
                    edition,
                    alias_summary: precomputed_scope.as_ref().map(|s| s.tree_alias_summary),
                    precomputed_scope,
                },
            ),
            parents,
        )
    }

    pub(crate) fn with_alias_summaries(
        file_entries: impl IntoIterator<Item = ScopeCacheEntryInput>,
        parents: FxHashMap<String, Vec<ParentAttachment>>,
    ) -> Self {
        Self::with_capacity_limits(
            file_entries,
            parents,
            DEFAULT_MAX_RETAINED_SCOPES,
            DEFAULT_MAX_RETAINED_LEAF_SCOPES,
            DEFAULT_MAX_SECONDARY_EDITION_CELLS,
        )
    }

    fn with_capacity_limits(
        file_entries: impl IntoIterator<Item = ScopeCacheEntryInput>,
        parents: FxHashMap<String, Vec<ParentAttachment>>,
        max_retained_scopes: usize,
        max_retained_leaf_scopes: usize,
        max_secondary_edition_cells: usize,
    ) -> Self {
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

        let mut files: FxHashMap<String, CachedFileEntry> = FxHashMap::default();
        let mut entry_aliases: Vec<Option<ExternalAliasSummary>> = Vec::new();
        let mut secondary_editions: FxHashMap<EditionScopeKey, Arc<ScopeCell>> =
            FxHashMap::default();
        let mut retained_scopes = 0usize;
        let mut retained_leaf_scopes = 0usize;

        for input in file_entries {
            let ScopeCacheEntryInput {
                display_path,
                disk_path,
                edition,
                precomputed_scope,
                alias_summary,
            } = input;
            let has_parent = parents.get(&display_path).is_some_and(|v| !v.is_empty());
            let is_parent_or_root = !has_parent || parent_files.contains(display_path.as_str());
            let resolved_alias =
                alias_summary.or_else(|| precomputed_scope.as_ref().map(|s| s.tree_alias_summary));
            let valid_precomputed =
                precomputed_scope.filter(|scope| scope.external_parent_key.is_some() == has_parent);

            if let Some(existing) = files.get(&display_path) {
                let slot = existing.component_id;
                if let Some(acc) = entry_aliases.get_mut(slot) {
                    match (acc.as_mut(), resolved_alias) {
                        (Some(existing_alias), Some(extra)) => existing_alias.merge_from(&extra),
                        (Some(_), None) => *acc = None,
                        (None, _) => {}
                    }
                }
                if existing.edition == edition {
                    if let Some(scope) = valid_precomputed
                        && retained_scopes < max_retained_scopes
                        && (existing.is_parent_or_root
                            || retained_leaf_scopes < max_retained_leaf_scopes)
                        && existing.cell.seed_if_empty(scope)
                    {
                        retained_scopes += 1;
                        if !existing.is_parent_or_root {
                            retained_leaf_scopes += 1;
                        }
                    }
                } else if let Some(scope) = valid_precomputed
                    && retained_scopes < max_retained_scopes
                    && retained_leaf_scopes < max_retained_leaf_scopes
                {
                    let key = EditionScopeKey {
                        display_path,
                        edition,
                    };
                    if secondary_editions.contains_key(&key)
                        || secondary_editions.len() < max_secondary_edition_cells
                    {
                        let cell = secondary_editions
                            .entry(key)
                            .or_insert_with(|| Arc::new(ScopeCell::new()));
                        if cell.seed_if_empty(scope) {
                            retained_scopes += 1;
                            retained_leaf_scopes += 1;
                        }
                    }
                }
                continue;
            }

            let cell = ScopeCell::new();
            if let Some(scope) = valid_precomputed
                && retained_scopes < max_retained_scopes
                && (is_parent_or_root || retained_leaf_scopes < max_retained_leaf_scopes)
                && cell.seed_if_empty(scope)
            {
                retained_scopes += 1;
                if !is_parent_or_root {
                    retained_leaf_scopes += 1;
                }
            }
            let file_index = entry_aliases.len();
            entry_aliases.push(resolved_alias);
            files.insert(
                display_path,
                CachedFileEntry {
                    disk_path,
                    edition,
                    has_parent,
                    is_parent_or_root,
                    component_id: file_index,
                    is_untracked_alias: false,
                    cell,
                },
            );
        }

        let mut uf: Vec<usize> = (0..entry_aliases.len()).collect();
        for (child_display_path, atts) in &parents {
            let Some(child_entry) = files.get(child_display_path) else {
                continue;
            };
            let child_idx = child_entry.component_id;
            for att in atts {
                if let Some(parent_entry) = files.get(&att.parent_display_path) {
                    let rc = uf_find(&mut uf, child_idx);
                    let rp = uf_find(&mut uf, parent_entry.component_id);
                    if rc != rp {
                        uf[rc] = rp;
                    }
                }
            }
        }

        let mut root_to_comp: FxHashMap<usize, usize> = FxHashMap::default();
        let mut components: Vec<ComponentAliasState> = Vec::new();
        for entry in files.values_mut() {
            let idx = entry.component_id;
            let root = uf_find(&mut uf, idx);
            let comp_id = *root_to_comp.entry(root).or_insert_with(|| {
                let id = components.len();
                components.push(ComponentAliasState::default());
                id
            });
            entry.component_id = comp_id;
            let comp = &mut components[comp_id];
            comp.file_count = comp.file_count.saturating_add(1);
            match entry_aliases.get(idx).copied().flatten() {
                Some(summary) => {
                    entry.is_untracked_alias = false;
                    comp.summary.merge_from(&summary);
                }
                None => {
                    entry.is_untracked_alias = true;
                    comp.untracked_count = comp.untracked_count.saturating_add(1);
                }
            }
        }

        Self {
            files,
            components,
            secondary_editions: RwLock::new(secondary_editions),
            parents,
            children,
            retained_scopes: AtomicUsize::new(retained_scopes),
            retained_leaf_scopes: AtomicUsize::new(retained_leaf_scopes),
            max_retained_scopes,
            max_retained_leaf_scopes,
            max_secondary_edition_cells,
        }
    }

    /// Returns a conservative `ExternalAliasSummary` covering all external modules reachable
    /// from `display_path` (its connected module-tree component and any distinct `crate_root_keys`).
    pub(crate) fn external_alias_summary(
        &self,
        display_path: &str,
        crate_root_keys: &[String],
    ) -> ExternalAliasSummary {
        let mut out = ExternalAliasSummary::NONE;
        let mut self_comp: Option<usize> = None;
        if let Some(entry) = self.files.get(display_path)
            && let Some(comp) = self.components.get(entry.component_id)
        {
            self_comp = Some(entry.component_id);
            if comp.file_count > 1 {
                if comp.untracked_count > u32::from(entry.is_untracked_alias) {
                    return ExternalAliasSummary::ALL;
                }
                out.merge_from(&comp.summary);
            }
        }
        for root_key in crate_root_keys {
            if root_key == display_path {
                continue;
            }
            if let Some(root_entry) = self.files.get(root_key.as_str())
                && self_comp != Some(root_entry.component_id)
                && let Some(comp) = self.components.get(root_entry.component_id)
            {
                if comp.untracked_count > 0 {
                    return ExternalAliasSummary::ALL;
                }
                out.merge_from(&comp.summary);
            }
        }
        out
    }

    /// Returns `true` when `display_path` is a crate root or parent module whose scope summary
    /// should be retained for other files; leaf files return `false` so their scopes drop immediately.
    #[inline]
    pub(crate) fn should_cache_scope(&self, display_path: &str) -> bool {
        self.files
            .get(display_path)
            .is_some_and(|e| e.is_parent_or_root)
    }

    /// Seeds `display_path`'s primary-edition root scope summary when a worker has already built it.
    pub(crate) fn seed_file_root_scope(&self, display_path: &str, scope: Arc<ModuleScopeSummary>) {
        if let Some(entry) = self.files.get(display_path) {
            self.seed_file_root_scope_for_edition(display_path, entry.edition, scope);
        }
    }

    /// Seeds `display_path`'s root scope summary for a specific `edition`, respecting cache capacity.
    pub(crate) fn seed_file_root_scope_for_edition(
        &self,
        display_path: &str,
        edition: RustEdition,
        scope: Arc<ModuleScopeSummary>,
    ) {
        let Some(entry) = self.files.get(display_path) else {
            return;
        };
        if entry.edition == edition {
            self.seed_cell_bounded(&entry.cell, scope, !entry.is_parent_or_root);
            return;
        }
        if let Some(cell) = self.get_or_create_secondary_cell(display_path, edition) {
            self.seed_cell_bounded(&cell, scope, true);
        }
    }

    /// Gets or lazily parses and summarizes `display_path` under its primary edition at most once
    /// across all worker threads.
    pub(crate) fn get_file_root_scope(
        &self,
        display_path: &str,
    ) -> Option<Arc<ModuleScopeSummary>> {
        let entry = self.files.get(display_path)?;
        self.get_file_root_scope_for_edition(display_path, entry.edition)
    }

    /// Gets or lazily parses and summarizes `display_path` under `edition`, maintaining an
    /// isolated cache cell when `edition` differs from the file's primary entry.
    pub(crate) fn get_file_root_scope_for_edition(
        &self,
        display_path: &str,
        edition: RustEdition,
    ) -> Option<Arc<ModuleScopeSummary>> {
        let entry = self.files.get(display_path)?;
        let load =
            || load_file_scope_from_disk(&entry.disk_path, display_path, edition, entry.has_parent);
        if entry.edition == edition {
            return self.load_cell_bounded(&entry.cell, !entry.is_parent_or_root, load);
        }
        if let Some(cell) = self.get_or_create_secondary_cell(display_path, edition) {
            return self.load_cell_bounded(&cell, true, load);
        }
        match run_load_isolated(load) {
            CachedScope::Ready(scope) => Some(scope),
            CachedScope::LoadFailed | CachedScope::Panicked => None,
        }
    }

    /// Returns an already-cached root `ModuleScopeSummary` for `(display_path, edition)` without
    /// performing disk I/O or parsing.
    pub(crate) fn get_cached_file_scope_for_edition(
        &self,
        display_path: &str,
        edition: RustEdition,
    ) -> Option<Arc<ModuleScopeSummary>> {
        let entry = self.files.get(display_path)?;
        if entry.edition == edition {
            return entry.cell.get_ready();
        }
        let key = EditionScopeKey {
            display_path: display_path.to_string(),
            edition,
        };
        let cell = {
            let map = self
                .secondary_editions
                .read()
                .unwrap_or_else(PoisonError::into_inner);
            map.get(&key).cloned()
        }?;
        cell.get_ready()
    }

    fn get_or_create_secondary_cell(
        &self,
        display_path: &str,
        edition: RustEdition,
    ) -> Option<Arc<ScopeCell>> {
        let key = EditionScopeKey {
            display_path: display_path.to_string(),
            edition,
        };
        {
            let map = self
                .secondary_editions
                .read()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(cell) = map.get(&key) {
                return Some(Arc::clone(cell));
            }
        }
        let mut map = self
            .secondary_editions
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(cell) = map.get(&key) {
            return Some(Arc::clone(cell));
        }
        if map.len() >= self.max_secondary_edition_cells {
            return None;
        }
        let cell = Arc::new(ScopeCell::new());
        map.insert(key, Arc::clone(&cell));
        Some(cell)
    }

    fn try_acquire_permits(&self, is_leaf: bool) -> Option<ScopePermits<'_>> {
        let total = CapacityPermit::try_acquire(&self.retained_scopes, self.max_retained_scopes)?;
        let leaf = if is_leaf {
            Some(CapacityPermit::try_acquire(
                &self.retained_leaf_scopes,
                self.max_retained_leaf_scopes,
            )?)
        } else {
            None
        };
        Some(ScopePermits { total, leaf })
    }

    fn seed_cell_bounded(&self, cell: &ScopeCell, scope: Arc<ModuleScopeSummary>, is_leaf: bool) {
        if matches!(cell.try_read(), CellRead::Hit(_)) {
            return;
        }
        let Some(permits) = self.try_acquire_permits(is_leaf) else {
            return;
        };
        if cell.seed_if_empty(scope) {
            permits.commit();
        }
    }

    fn load_cell_bounded(
        &self,
        cell: &ScopeCell,
        is_leaf: bool,
        loader: impl FnOnce() -> LoadAttempt,
    ) -> Option<Arc<ModuleScopeSummary>> {
        if let CellRead::Hit(existing) = cell.try_read() {
            return existing;
        }

        if let Some(permits) = self.try_acquire_permits(is_leaf) {
            let (scope, stored_ready) = cell.get_or_load(loader);
            if stored_ready {
                permits.commit();
            }
            return scope;
        }

        match run_load_isolated(loader) {
            CachedScope::Ready(scope) => Some(scope),
            failure @ (CachedScope::LoadFailed | CachedScope::Panicked) => {
                cell.record_failure_if_empty(failure);
                None
            }
        }
    }
}

fn load_file_scope_from_disk(
    disk_path: &Path,
    display_path: &str,
    edition: RustEdition,
    has_parent: bool,
) -> LoadAttempt {
    let Ok(raw) = read_bounded_utf8(disk_path, MAX_FILE_BYTES) else {
        return LoadAttempt::Failed;
    };
    let bom = Utf8BomText::new(&raw);
    let parsed = parse_source_file(bom.body, edition);
    let ext_key = has_parent.then(|| display_path.to_string());
    LoadAttempt::Loaded(summarize_source_file_scopes(
        &parsed.root,
        display_path,
        ext_key,
    ))
}

impl ParentScopeLoader for WorkspaceScopeCache {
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
        let entry = self.files.get(display_path)?;
        self.get_cached_file_scope_for_edition(display_path, entry.edition)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn scope_cell_caches_panics_and_failures_without_retry_amplification() {
        let panic_cell = ScopeCell::new();
        let panic_calls = AtomicUsize::new(0);
        for _ in 0..5 {
            let (res, stored_ready) = panic_cell.get_or_load(|| {
                panic_calls.fetch_add(1, Ordering::SeqCst);
                panic!("simulated parser panic");
            });
            assert!(res.is_none());
            assert!(!stored_ready);
        }
        assert_eq!(
            panic_calls.load(Ordering::SeqCst),
            1,
            "panicking loader must execute once and cache Panicked state"
        );

        let fail_cell = ScopeCell::new();
        let fail_calls = AtomicUsize::new(0);
        for _ in 0..5 {
            let (res, stored_ready) = fail_cell.get_or_load(|| {
                fail_calls.fetch_add(1, Ordering::SeqCst);
                LoadAttempt::Failed
            });
            assert!(res.is_none());
            assert!(!stored_ready);
        }
        assert_eq!(
            fail_calls.load(Ordering::SeqCst),
            1,
            "failing loader must execute once and cache LoadFailed state"
        );

        let cache = WorkspaceScopeCache::with_capacity_limits(
            std::iter::empty(),
            FxHashMap::default(),
            4,
            2,
            2,
        );
        let bounded_cell = ScopeCell::new();
        let bounded_calls = AtomicUsize::new(0);
        for _ in 0..5 {
            assert!(
                cache
                    .load_cell_bounded(&bounded_cell, true, || {
                        bounded_calls.fetch_add(1, Ordering::SeqCst);
                        panic!("bounded panic");
                    })
                    .is_none()
            );
        }
        assert_eq!(bounded_calls.load(Ordering::SeqCst), 1);
        assert_eq!(cache.retained_scopes.load(Ordering::Acquire), 0);
        assert_eq!(cache.retained_leaf_scopes.load(Ordering::Acquire), 0);
    }

    #[test]
    fn failed_disk_load_is_cached_and_not_retried() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing_path = dir.path().join("ephemeral.rs");

        let cache = WorkspaceScopeCache::with_multi_parents(
            vec![(
                "src/ephemeral.rs".to_string(),
                missing_path.clone(),
                RustEdition::Edition2024,
                None,
            )],
            FxHashMap::default(),
        );

        assert!(cache.get_file_root_scope("src/ephemeral.rs").is_none());
        assert_eq!(cache.retained_scopes.load(Ordering::Acquire), 0);

        fs::write(&missing_path, "use std::time::Duration;\n").expect("write after failure");
        assert!(
            cache.get_file_root_scope("src/ephemeral.rs").is_none(),
            "cached LoadFailed entry must not re-read disk on subsequent queries"
        );
    }

    #[test]
    fn multi_edition_shared_file_maintains_distinct_cached_scopes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let shared_path = dir.path().join("shared.rs");
        fs::write(
            &shared_path,
            "use std::time::Duration;\nmod gen {\n    pub use std::path::PathBuf;\n}\n",
        )
        .expect("write shared.rs");

        let cache = WorkspaceScopeCache::with_multi_parents(
            vec![(
                "src/shared.rs".to_string(),
                shared_path,
                RustEdition::Edition2021,
                None,
            )],
            FxHashMap::default(),
        );

        let scope_2021 = cache
            .get_file_root_scope_for_edition("src/shared.rs", RustEdition::Edition2021)
            .expect("Edition 2021 scope");
        let scope_2024 = cache
            .get_file_root_scope_for_edition("src/shared.rs", RustEdition::Edition2024)
            .expect("Edition 2024 scope");

        assert!(
            scope_2021.inline_children.contains_key("gen"),
            "`mod gen` must parse as an inline module in Edition 2021"
        );
        assert!(
            !scope_2024.inline_children.contains_key("gen"),
            "`gen` is a reserved keyword in Edition 2024 and must not parse as `mod gen`"
        );

        let cached_2021 = cache
            .get_cached_file_scope_for_edition("src/shared.rs", RustEdition::Edition2021)
            .expect("cached 2021");
        let cached_2024 = cache
            .get_cached_file_scope_for_edition("src/shared.rs", RustEdition::Edition2024)
            .expect("cached 2024");
        assert!(Arc::ptr_eq(&scope_2021, &cached_2021));
        assert!(Arc::ptr_eq(&scope_2024, &cached_2024));
    }

    #[test]
    fn with_multi_parents_preserves_precomputed_scopes_across_editions() {
        let dir = tempfile::tempdir().expect("tempdir");
        let shared_path = dir.path().join("shared.rs");
        let src = "mod gen { pub use std::path::PathBuf; }\n";
        fs::write(&shared_path, src).expect("write shared.rs");

        let parsed_2021 = parse_source_file(src, RustEdition::Edition2021);
        let parsed_2024 = parse_source_file(src, RustEdition::Edition2024);
        let pre_2021 = summarize_source_file_scopes(&parsed_2021.root, "src/shared.rs", None);
        let pre_2024 = summarize_source_file_scopes(&parsed_2024.root, "src/shared.rs", None);

        let cache = WorkspaceScopeCache::with_multi_parents(
            vec![
                (
                    "src/shared.rs".to_string(),
                    shared_path.clone(),
                    RustEdition::Edition2021,
                    Some(Arc::clone(&pre_2021)),
                ),
                (
                    "src/shared.rs".to_string(),
                    shared_path,
                    RustEdition::Edition2024,
                    Some(Arc::clone(&pre_2024)),
                ),
            ],
            FxHashMap::default(),
        );

        let got_2021 = cache
            .get_cached_file_scope_for_edition("src/shared.rs", RustEdition::Edition2021)
            .expect("precomputed 2021");
        let got_2024 = cache
            .get_cached_file_scope_for_edition("src/shared.rs", RustEdition::Edition2024)
            .expect("precomputed 2024");
        assert!(Arc::ptr_eq(&got_2021, &pre_2021));
        assert!(Arc::ptr_eq(&got_2024, &pre_2024));
    }

    #[test]
    fn bounded_leaf_capacity_caps_retained_memory_while_serving_transient_loads() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root_path = dir.path().join("lib.rs");
        fs::write(&root_path, "mod a;\nmod b;\nmod c;\n").expect("write lib.rs");

        let mut entries = vec![ScopeCacheEntryInput {
            display_path: "src/lib.rs".to_string(),
            disk_path: root_path,
            edition: RustEdition::Edition2024,
            precomputed_scope: None,
            alias_summary: None,
        }];
        let mut parents = FxHashMap::default();
        for name in ["a", "b", "c"] {
            let p = dir.path().join(format!("{name}.rs"));
            fs::write(&p, "use std::time::Duration;\n").expect("write leaf");
            let disp = format!("src/{name}.rs");
            entries.push(ScopeCacheEntryInput {
                display_path: disp.clone(),
                disk_path: p,
                edition: RustEdition::Edition2024,
                precomputed_scope: None,
                alias_summary: None,
            });
            parents.insert(
                disp,
                vec![ParentAttachment {
                    parent_display_path: "src/lib.rs".to_string(),
                    inline_module_chain: Vec::new(),
                    child_mod_name: name.to_string(),
                }],
            );
        }

        let cache = WorkspaceScopeCache::with_capacity_limits(entries, parents, 10, 2, 2);
        assert!(!cache.should_cache_scope("src/a.rs"));

        let sa = cache.get_file_root_scope("src/a.rs").expect("load a");
        let sb = cache.get_file_root_scope("src/b.rs").expect("load b");
        let sc = cache.get_file_root_scope("src/c.rs").expect("load c");

        assert!(sa.bindings.contains_key("Duration"));
        assert!(sb.bindings.contains_key("Duration"));
        assert!(sc.bindings.contains_key("Duration"));
        assert_eq!(cache.retained_leaf_scopes.load(Ordering::Acquire), 2);
        assert!(cache.get_cached_file_scope("src/a.rs").is_some());
        assert!(cache.get_cached_file_scope("src/b.rs").is_some());
        assert!(
            cache.get_cached_file_scope("src/c.rs").is_none(),
            "leaf load past capacity must be served transiently without retaining in cache"
        );
    }

    #[test]
    fn external_alias_summary_isolates_components_and_fails_open_on_untracked_peers() {
        let mut crate_a_alias = ExternalAliasSummary::NONE;
        crate_a_alias.record_use_ident("is", crate::rules::filter_ident_table());

        let mut parents = FxHashMap::default();
        parents.insert(
            "a/src/child.rs".to_string(),
            vec![ParentAttachment {
                parent_display_path: "a/src/lib.rs".to_string(),
                inline_module_chain: Vec::new(),
                child_mod_name: "child".to_string(),
            }],
        );
        parents.insert(
            "b/src/child.rs".to_string(),
            vec![ParentAttachment {
                parent_display_path: "b/src/lib.rs".to_string(),
                inline_module_chain: Vec::new(),
                child_mod_name: "child".to_string(),
            }],
        );

        let cache = WorkspaceScopeCache::with_alias_summaries(
            vec![
                ScopeCacheEntryInput {
                    display_path: "a/src/lib.rs".to_string(),
                    disk_path: PathBuf::from("a/src/lib.rs"),
                    edition: RustEdition::Edition2024,
                    precomputed_scope: None,
                    alias_summary: Some(crate_a_alias),
                },
                ScopeCacheEntryInput {
                    display_path: "a/src/child.rs".to_string(),
                    disk_path: PathBuf::from("a/src/child.rs"),
                    edition: RustEdition::Edition2024,
                    precomputed_scope: None,
                    alias_summary: None,
                },
                ScopeCacheEntryInput {
                    display_path: "b/src/lib.rs".to_string(),
                    disk_path: PathBuf::from("b/src/lib.rs"),
                    edition: RustEdition::Edition2024,
                    precomputed_scope: None,
                    alias_summary: Some(ExternalAliasSummary::NONE),
                },
                ScopeCacheEntryInput {
                    display_path: "b/src/child.rs".to_string(),
                    disk_path: PathBuf::from("b/src/child.rs"),
                    edition: RustEdition::Edition2024,
                    precomputed_scope: None,
                    alias_summary: Some(ExternalAliasSummary::NONE),
                },
            ],
            parents,
        );

        let a_child = cache.external_alias_summary("a/src/child.rs", &["a/src/lib.rs".to_string()]);
        assert!(a_child.may_alias_use_ident("is"));
        assert!(!a_child.may_alias_use_ident("assert_matches"));

        let a_lib = cache.external_alias_summary("a/src/lib.rs", &["a/src/lib.rs".to_string()]);
        assert_eq!(
            a_lib,
            ExternalAliasSummary::ALL,
            "peer a/src/child.rs is untracked so a/src/lib.rs must fail open"
        );

        let b_child = cache.external_alias_summary("b/src/child.rs", &["b/src/lib.rs".to_string()]);
        assert_eq!(
            b_child,
            ExternalAliasSummary::NONE,
            "disjoint crate B must not inherit aliases from crate A"
        );
    }
}
