//@ no-compile
//@ msrv: 1.101

use core::pin::Pin;
use sync_wrapper::SyncWrapper;
use sync_wrapper::SyncWrapper as Sw;

pub struct Holder<T> {
    pub field: SyncWrapper<T>, //~ sync-view
    pub aliased: Sw<T>, //~ sync-view
}

pub fn inferred_constructors(v: &mut u32, p: Pin<&mut u32>, opt: Option<u32>) {
    let w = sync_wrapper::SyncWrapper::new(1u32); //~ sync-view
    let _r = sync_wrapper::SyncWrapper::from_mut(v); //~ sync-view
    let _p = Sw::from_pin_mut(p); //~ sync-view
    let _inner = SyncWrapper::into_inner(w); //~ sync-view
    let _from = SyncWrapper::from(1u32); //~ sync-view
    let _default = SyncWrapper::<u32>::default(); //~ sync-view
    let _mapped = opt.map(SyncWrapper::new); //~ sync-view
    let _aliased_mapped = opt.map(Sw::from); //~ sync-view
}

pub fn single_diagnostic_on_typed_let() {
    let _typed: SyncWrapper<u32> = SyncWrapper::new(1); //~ sync-view
    let _typed_default: SyncWrapper<u32> = SyncWrapper::default(); //~ sync-view
    let _typed_fn: fn(u32) -> SyncWrapper<u32> = SyncWrapper::new; //~ sync-view
}

pub fn already_migrated(v: u32) -> core::sync::SyncView<u32> {
    core::sync::SyncView::new(v)
}

pub fn local_block_shadow() {
    struct SyncWrapper<T>(T);

    impl<T> SyncWrapper<T> {
        fn new(v: T) -> Self {
            Self(v)
        }
    }

    let _w: SyncWrapper<u32> = SyncWrapper::new(1);
    let _inferred = SyncWrapper::new(2);
}

mod local_shadow {
    pub struct SyncWrapper<T>(pub T);

    impl<T> SyncWrapper<T> {
        pub fn new(v: T) -> Self {
            Self(v)
        }
    }

    pub fn use_local(opt: Option<u32>) -> SyncWrapper<u32> {
        let _w: SyncWrapper<u32> = SyncWrapper::new(1);
        let _mapped = opt.map(SyncWrapper::new);
        SyncWrapper::new(2)
    }
}
