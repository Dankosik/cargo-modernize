//! Silent worker `catch_unwind` guard and CLI panic-hook installation.

use std::cell::Cell;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Once;

thread_local! {
    static SILENT_PANIC_GUARD: Cell<bool> = const { Cell::new(false) };
}

static INSTALL_PANIC_HOOK: Once = Once::new();

struct SilentPanicScope {
    prev: bool,
}

impl SilentPanicScope {
    fn enter() -> Self {
        let prev = SILENT_PANIC_GUARD.with(|c| c.replace(true));
        Self { prev }
    }
}

impl Drop for SilentPanicScope {
    fn drop(&mut self) {
        SILENT_PANIC_GUARD.with(|c| c.set(self.prev));
    }
}

/// Installs a panic-hook wrapper that suppresses default `stderr` output while a scan worker's
/// `catch_unwind` scope is active. Must only be called by the CLI binary (`crates/cargo-modernize/src/main.rs`),
/// never implicitly inside library calls.
pub fn install_cli_silent_panic_hook() {
    INSTALL_PANIC_HOOK.call_once(|| {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let suppress = SILENT_PANIC_GUARD.with(Cell::get);
            if !suppress {
                prev(info);
            }
        }));
    });
}

pub(crate) fn run_with_silent_catch_unwind<F, R>(f: F) -> Result<R, String>
where
    F: FnOnce() -> R,
{
    let _guard = SilentPanicScope::enter();
    let res = catch_unwind(AssertUnwindSafe(f));
    res.map_err(|payload| {
        if let Some(s) = payload.downcast_ref::<&str>() {
            (*s).to_string()
        } else if let Some(s) = payload.downcast_ref::<String>() {
            s.clone()
        } else {
            "unexpected panic".to_string()
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn silent_panic_scope_restores_previous_state_when_nested() {
        assert!(!SILENT_PANIC_GUARD.with(Cell::get));
        {
            let _outer = SilentPanicScope::enter();
            assert!(SILENT_PANIC_GUARD.with(Cell::get));
            {
                let _inner = SilentPanicScope::enter();
                assert!(SILENT_PANIC_GUARD.with(Cell::get));
            }
            assert!(
                SILENT_PANIC_GUARD.with(Cell::get),
                "dropping inner scope must preserve outer silent guard"
            );
        }
        assert!(
            !SILENT_PANIC_GUARD.with(Cell::get),
            "dropping outer scope must restore false"
        );
    }

    #[test]
    fn run_with_silent_catch_unwind_isolates_panic_and_restores_guard() {
        let res: Result<(), String> = run_with_silent_catch_unwind(|| {
            panic!("synthetic panic");
        });
        assert_eq!(res.expect_err("panic must be caught"), "synthetic panic");
        assert!(!SILENT_PANIC_GUARD.with(Cell::get));
    }
}
