#![allow(
    unsafe_code,
    reason = "measure allocations at the production provider selection entry point"
)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use concord_config::provider::ProxyProviderDef;
use concord_config::{LoadOptions, RawConfig, load_raw};
use serde_json::{Value, json};

struct Counting;

thread_local! {
    static ALLOCATED: Cell<usize> = const { Cell::new(0) };
}

// SAFETY: allocation and deallocation are delegated to System with unchanged arguments.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let _ = ALLOCATED.try_with(|total| total.set(total.get() + layout.size()));
        // SAFETY: the caller satisfies GlobalAlloc's contract for this layout.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: the block was allocated through System with this layout.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

#[test]
fn selecting_proxies_does_not_recompile_the_definition_filters() {
    fn definition(include: &str, exclude: &str) -> ProxyProviderDef {
        let Value::Object(mapping) = json!({"type":"file", "path":"providers.yaml", "filter":include, "exclude-filter":exclude})
        else {
            unreachable!()
        };
        let mut raw = RawConfig::default();
        raw.proxy_providers.insert("p".into(), mapping);
        load_raw(raw, &LoadOptions::default())
            .unwrap()
            .proxy_providers
            .pop()
            .unwrap()
    }

    let simple = definition("hk", "jp");
    let complex = definition(
        r"^(?:hk|jp|sg)\d{1,6}$",
        r"^(?:test|local|regional)\d{1,4}$",
    );
    let allocated = |definition: &ProxyProviderDef| {
        ALLOCATED.set(0);
        let error = definition.select_proxies(Vec::new()).unwrap_err();
        let bytes = ALLOCATED.get();
        assert_eq!(
            error.message(),
            "doesn't match any proxy, please check your filter"
        );
        bytes
    };
    assert_eq!(allocated(&simple), allocated(&complex));
}
