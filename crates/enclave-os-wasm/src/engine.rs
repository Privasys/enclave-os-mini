// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! Wasmtime engine setup and WASI-linked Component Linker.
//!
//! [`WasmEngine`] is the central runtime object.  It owns a configured
//! wasmtime [`Engine`] and a [`Component`][`Linker`] pre-populated with
//! the WASI host function implementations backed by the enclave OS.
//!
//! ## SGX considerations
//!
//! The wasmtime Privasys fork contains the `sys::sgx` runtime backend
//! (from commit `fbbcd2ac`) which replaces `mmap`/`mprotect`/signals
//! with SGX-compatible primitives:
//!
//! | Capability        | SGX backend                                  |
//! |-------------------|----------------------------------------------|
//! | Memory allocation | code: RWX pool (`.wasm_code`), data: heap    |
//! | Memory protection | No-op; EXEC refused outside the pool         |
//! | Trap handling     | `sgx_register_exception_handler` (VEH)       |
//! | Thread-local      | `std::thread_local!` (→ `sgx_tstd`)         |
//! | Unwind            | Stub (no-op)                                 |
//! | Page size         | 4096 (hardcoded)                             |
//!
//! [`Engine`]: wasmtime::Engine
//! [`Linker`]: wasmtime::component::Linker

use std::collections::BTreeMap;
use std::string::String;
use std::vec::Vec;

use wasmtime::component::{Component, Linker};
use wasmtime::{Config, Engine, Store};

use crate::wasi::AppContext;
use enclave_os_common::types::AEAD_KEY_SIZE;

/// Fuel a guest call consumes between two yields to the event loop: a few
/// milliseconds of compute.
const FUEL_YIELD_INTERVAL: u64 = 1_000_000;

// ---------------------------------------------------------------------------
//  WasmEngine
// ---------------------------------------------------------------------------

/// Central WASM runtime — wraps wasmtime's [`Engine`] and a pre-configured
/// [`Linker`] with WASI host functions.
///
/// Create one per enclave lifetime.  Individual apps share the engine but
/// get their own [`Store`] + [`Instance`].
///
/// ## AOT-only
///
/// Cranelift is **not** compiled into the enclave.  WASM components must
/// be pre-compiled outside the enclave with `Engine::precompile_component`
/// or `Component::serialize`.  Inside the enclave we only call
/// `Component::deserialize` — no code generation happens at runtime.
///
/// [`Instance`]: wasmtime::component::Instance
pub struct WasmEngine {
    engine: Engine,
    linker: Linker<AppContext>,
}

impl WasmEngine {
    /// Create a new `WasmEngine` with SGX-appropriate wasmtime settings.
    ///
    /// The engine is configured for **AOT-only** operation:
    /// - No Cranelift compiler (pre-compiled components only)
    /// - Component Model enabled
    /// - Conservative memory limits suitable for SGX EPC
    /// - No CoW image init (no mmap file backing in SGX)
    pub fn new() -> Result<Self, String> {
        let mut config = Config::new();

        // ── Core settings ──────────────────────────────────────────
        config.wasm_component_model(true);
        config.wasm_multi_memory(true);
        config.wasm_simd(true);

        // ── SGX-appropriate limits ─────────────────────────────────
        // SGX Enclave Page Cache (EPC) is limited.  Conservative defaults
        // prevent a single WASM app from exhausting enclave memory.
        //
        // memory_reservation:
        //   Max size of a single linear memory.  4 MiB is generous for
        //   most apps and avoids over-committing EPC.
        config.memory_reservation(4 * 1024 * 1024);

        // memory_guard_size:
        //   Guard pages after each memory.  Reduced from the default 2 GiB
        //   because SGX doesn't have virtual memory overcommit.
        config.memory_guard_size(64 * 1024);

        // ── No CoW / no disk-backed images ─────────────────────────
        config.memory_init_cow(false);

        // ── Pinned WASM proposal set ───────────────────────────────
        // Set the enabled proposals explicitly rather than inheriting
        // wasmtime's shifting per-version defaults. This MUST stay in lock-step
        // with the AOT compiler's `build_engine_config` (enclave-os-wasm-compile
        // / wasm-precompile): a mismatch makes `Component::deserialize` reject
        // the `.cwasm`.
        //
        // (The `threads` proposal is compiled out — the `threads` cargo feature
        // is not enabled — so shared-memory threads are already unavailable,
        // which suits SGX's single-thread-per-TCS model.)
        // Exception-handling proposal (wasmtime 47+, requires the `gc` feature).
        // Enabled so apps can use try/catch; unwinding uses wasmtime's tail-call
        // exception ABI (the `unwinder` crate), not the host unwinder — so it
        // works even though our host `UnwindRegistration` is a no-op in SGX.
        config.wasm_gc(true);
        config.wasm_function_references(true);
        config.wasm_exceptions(true);

        // Fuel metering — compute billing's primary dimension. Without this,
        // set_fuel/get_fuel error (silently .ok()'d) and every call meters 0
        // fuel, leaving compute unbilled and the per-call max_fuel budget
        // unenforced (a runaway call could spin forever). Enabled in
        // lock-step with the reproducible-app-builder AOT config: a
        // fuel-enabled runtime rejects .cwasm artifacts compiled without
        // fuel support, so apps built before the builder flag must be
        // rebuilt before deploying to this runtime.
        config.consume_fuel(true);
        // The host unwinder is a no-op stub in SGX (see sgx_platform.rs), so the
        // native `.eh_frame` unwind tables baked into each `.cwasm` are dead
        // weight — drop them to shrink artefacts and EPC footprint.
        config.native_unwind_info(false);
        // Force explicit (PC-based) bounds checks instead of guard-page signal
        // traps. In SGX every wasm trap then becomes an explicit trap opcode at a
        // known PC inside the RWX code pool, which the VEH forwards to wasmtime
        // uniformly (see sgx_platform.rs) — no faulting-address recovery needed,
        // and no reliance on SGX guard-page semantics.
        config.signals_based_traps(false);

        // ── Fibers ─────────────────────────────────────────────────
        // Every call runs on a fiber (see `executor`), so an async host
        // function can suspend the guest. A fiber stack holds the guest's
        // frames (at most `max_wasm_stack`) and the host code the guest calls
        // into, e.g. a TLS handshake for `https.fetch`. The fiber stack has
        // no guard page, so the headroom must cover the deepest host path:
        // measured at 86 KiB for a fetch; 512 KiB leaves ample margin.
        config.max_wasm_stack(512 * 1024);
        config.async_stack_size(1024 * 1024);
        config.with_host_stack(std::sync::Arc::new(crate::executor::FiberStacks));

        let engine =
            Engine::new(&config).map_err(|e| format!("wasmtime engine init failed: {:#}", e))?;

        // ── Build Linker with WASI host functions ──────────────────
        let mut linker = Linker::<AppContext>::new(&engine);
        crate::wasi::add_wasi_to_linker(&mut linker)
            .map_err(|e| format!("WASI linker setup failed: {:#}", e))?;

        // ── Register Enclave OS SDK interfaces ─────────────────────
        crate::enclave_sdk::add_to_linker(&mut linker)
            .map_err(|e| format!("Enclave SDK linker setup failed: {:#}", e))?;

        Ok(Self { engine, linker })
    }

    /// Access the underlying wasmtime [`Engine`].
    pub fn engine(&self) -> &Engine {
        &self.engine
    }

    /// Access the pre-configured [`Linker`].
    pub fn linker(&self) -> &Linker<AppContext> {
        &self.linker
    }

    /// Deserialize a pre-compiled component from AOT bytes.
    ///
    /// The `precompiled_bytes` must have been produced by
    /// `Engine::precompile_component()` or `Component::serialize()`
    /// **outside** the enclave with matching engine settings.
    ///
    /// # Safety
    ///
    /// The bytes are native code: they run with the enclave's full access,
    /// and the WASM sandbox holds only if wasmtime's compiler produced them
    /// from a `.wasm`. Wasmtime validates the header and rejects corrupt
    /// data, but it cannot tell hand-made code from a compile.
    pub fn deserialize(&self, precompiled_bytes: &[u8]) -> Result<Component, String> {
        // SAFETY: only a manager-role caller loads code (lib.rs), and the
        // control plane deploys only `.cwasm` files the reproducible builder
        // compiled from a `.wasm` (decision of 2026-12-01: the control plane
        // is trusted for this). The enclave does NOT check the bytes' origin
        // itself; it only records their hash, which it attests.
        unsafe {
            Component::deserialize(&self.engine, precompiled_bytes)
                .map_err(|e| format!("WASM deserialization failed: {:#}", e))
        }
    }

    /// Create a new [`Store`] with a fresh [`AppContext`] scoped to an app.
    ///
    /// Each app instance gets its own store, which encapsulates all
    /// wasm-visible state (memories, tables, globals, app context).
    /// The `app_name` is used to namespace all KV store operations.
    /// `fuel` sets the per-call fuel budget.
    /// `egress` is the app's outbound allowlist; it is in place before any
    /// guest code runs, including component initialisation.
    pub fn new_store(
        &self,
        app_name: &str,
        master_key: [u8; AEAD_KEY_SIZE],
        fuel: u64,
        egress: Option<Vec<String>>,
    ) -> Result<Store<AppContext>, String> {
        let mut host = AppContext::with_app(app_name, master_key);
        host.egress = egress;
        let mut store = Store::new(&self.engine, host);

        // ── Fuel / resource limits ─────────────────────────────
        // The budget ends a runaway call; the yield interval keeps a long
        // one from monopolising the enclave: the guest suspends every
        // interval, and a call running as a request task lets the event loop
        // serve other connections before carrying on.
        store
            .set_fuel(fuel)
            .map_err(|e| format!("WASM fuel installation failed: {:#}", e))?;
        store
            .fuel_async_yield_interval(Some(FUEL_YIELD_INTERVAL))
            .map_err(|e| format!("WASM fuel yield setup failed: {:#}", e))?;

        Ok(store)
    }

    /// Instantiate a compiled [`Component`] in a fresh store.
    ///
    /// Returns `(Store, Instance)` ready for function calls.
    pub fn instantiate(
        &self,
        app_name: &str,
        master_key: [u8; AEAD_KEY_SIZE],
        fuel: u64,
        component: &Component,
        egress: Option<Vec<String>>,
    ) -> Result<(Store<AppContext>, wasmtime::component::Instance), String> {
        let mut store = self.new_store(app_name, master_key, fuel, egress)?;
        let instance =
            crate::executor::block_on(self.linker.instantiate_async(&mut store, component))
                .map_err(|e| format!("WASM instantiation failed: {:#}", e))?;
        Ok((store, instance))
    }

    /// Discover exported functions from a compiled [`Component`].
    ///
    /// Returns `(function_name, param_count, result_count)` for each
    /// exported function at the root level and within exported instances.
    pub fn discover_exports(&self, component: &Component) -> Vec<(String, usize, usize)> {
        use wasmtime::component::types::ComponentItem;

        let ty = component.component_type();
        let mut exports = Vec::new();

        for (name, item) in ty.exports(&self.engine) {
            // wasmtime 47: `exports()` yields `ComponentExtern`, whose `.ty`
            // field carries the `ComponentItem` (was yielded directly in 46).
            match item.ty {
                ComponentItem::ComponentFunc(func_ty) => {
                    exports.push((
                        name.to_string(),
                        func_ty.params().len(),
                        func_ty.results().len(),
                    ));
                }
                ComponentItem::ComponentInstance(inst_ty) => {
                    // Recurse into exported instances to find nested functions.
                    // WIT interfaces appear as exported instances, e.g.
                    //   export my-api: interface { process: func(...) }
                    for (func_name, nested) in inst_ty.exports(&self.engine) {
                        if let ComponentItem::ComponentFunc(func_ty) = nested.ty {
                            let qualified = format!("{}/{}", name, func_name);
                            exports.push((
                                qualified,
                                func_ty.params().len(),
                                func_ty.results().len(),
                            ));
                        }
                    }
                }
                _ => {} // resources, types — skip
            }
        }

        exports
    }

    /// Discover exported functions with **full WIT type information**.
    ///
    /// Unlike [`discover_exports()`](Self::discover_exports) which only
    /// returns counts, this method extracts the complete type signature
    /// for every parameter and return value.  The result is an
    /// [`AppSchema`](crate::protocol::AppSchema) suitable for serving
    /// via `wasm_schema` and generating MCP tool manifests.
    ///
    /// If `wasm_bytes` is provided, the `package-docs` custom section
    /// is parsed and `///` doc comments are attached to functions and
    /// parameters in the schema.
    pub fn discover_exports_typed(
        &self,
        app_name: &str,
        hostname: &str,
        component: &Component,
        wasm_bytes: Option<&[u8]>,
        provided_docs: Option<std::collections::BTreeMap<String, String>>,
    ) -> crate::protocol::AppSchema {
        use wasmtime::component::types::ComponentItem;

        // Use caller-provided docs (from wasm_load JSON) when available;
        // fall back to parsing the package-docs custom section from the
        // binary (works for non-AOT WASM but not for .cwasm).
        // Provided docs use flat keys ("hello", "hello.param") — normalise
        // them to the "func:" / "param:" convention the schema builder expects.
        let docs = provided_docs
            .map(|d| {
                let val = serde_json::to_value(&d).unwrap_or_default();
                let mut normalised = BTreeMap::new();
                crate::wasm_docs::normalise_package_docs(&val, &mut normalised);
                normalised
            })
            .unwrap_or_else(|| wasm_bytes.map(parse_package_docs).unwrap_or_default());

        let ty = component.component_type();
        let mut functions = Vec::new();
        let mut interfaces = Vec::new();

        for (name, item) in ty.exports(&self.engine) {
            // wasmtime 47: `exports()` yields `ComponentExtern`, whose `.ty`
            // field carries the `ComponentItem` (was yielded directly in 46).
            match item.ty {
                ComponentItem::ComponentFunc(func_ty) => {
                    functions.push(func_type_to_schema(&name, &func_ty, &docs));
                }
                ComponentItem::ComponentInstance(inst_ty) => {
                    let mut iface_fns = Vec::new();
                    for (func_name, nested) in inst_ty.exports(&self.engine) {
                        if let ComponentItem::ComponentFunc(func_ty) = nested.ty {
                            iface_fns.push(func_type_to_schema(&func_name, &func_ty, &docs));
                        }
                    }
                    if !iface_fns.is_empty() {
                        interfaces.push(crate::protocol::InterfaceSchema {
                            name: name.to_string(),
                            functions: iface_fns,
                            description: docs.get(&format!("interface:{}", name)).cloned(),
                        });
                    }
                }
                _ => {}
            }
        }

        crate::protocol::AppSchema {
            name: app_name.to_string(),
            hostname: hostname.to_string(),
            functions,
            interfaces,
            mcp_enabled: true,
            egress: None,
        }
    }
}

// ---------------------------------------------------------------------------
//  WIT type conversion helpers
// ---------------------------------------------------------------------------

/// Convert a wasmtime [`ComponentFunc`] type to a [`FunctionSchema`].
///
/// The `docs` map is consulted for `///` doc comments extracted from
/// the `package-docs` custom section. Keys use the convention:
/// - `"func:<name>"` for function-level descriptions
/// - `"param:<func>.<param>"` for parameter descriptions
fn func_type_to_schema(
    name: &str,
    func_ty: &wasmtime::component::types::ComponentFunc,
    docs: &BTreeMap<String, String>,
) -> crate::protocol::FunctionSchema {
    let params = func_ty
        .params()
        .map(|(pname, ty)| {
            let desc = docs.get(&format!("param:{}.{}", name, pname)).cloned();
            crate::protocol::ParamSchema {
                name: pname.to_string(),
                ty: wit_type_from(&ty),
                description: desc,
            }
        })
        .collect();
    let results = func_ty
        .results()
        .enumerate()
        .map(|(i, ty)| crate::protocol::ParamSchema {
            name: format!("ret{}", i),
            ty: wit_type_from(&ty),
            description: None,
        })
        .collect();
    crate::protocol::FunctionSchema {
        name: name.to_string(),
        params,
        results,
        description: docs.get(&format!("func:{}", name)).cloned(),
        // Attached from the measured permissions after registration (the
        // schema builder has no permissions context here).
        price: None,
    }
}

/// Convert a wasmtime Component Model [`Type`] to a serialisable [`WitType`].
fn wit_type_from(ty: &wasmtime::component::types::Type) -> crate::protocol::WitType {
    use crate::protocol::WitType;
    use wasmtime::component::types::Type;

    match ty {
        Type::Bool => WitType::Bool,
        Type::S8 => WitType::S8,
        Type::U8 => WitType::U8,
        Type::S16 => WitType::S16,
        Type::U16 => WitType::U16,
        Type::S32 => WitType::S32,
        Type::U32 => WitType::U32,
        Type::S64 => WitType::S64,
        Type::U64 => WitType::U64,
        Type::Float32 => WitType::Float32,
        Type::Float64 => WitType::Float64,
        Type::Char => WitType::Char,
        Type::String => WitType::String,
        Type::List(l) => WitType::List {
            element: Box::new(wit_type_from(&l.ty())),
        },
        Type::Record(r) => WitType::Record {
            fields: r
                .fields()
                .map(|f| crate::protocol::FieldSchema {
                    name: f.name.to_string(),
                    ty: wit_type_from(&f.ty),
                })
                .collect(),
        },
        Type::Tuple(t) => WitType::Tuple {
            elements: t.types().map(|ty| wit_type_from(&ty)).collect(),
        },
        Type::Variant(v) => WitType::Variant {
            cases: v
                .cases()
                .map(|c| crate::protocol::CaseSchema {
                    name: c.name.to_string(),
                    ty: c.ty.map(|t| wit_type_from(&t)),
                })
                .collect(),
        },
        Type::Enum(e) => WitType::Enum {
            names: e.names().map(|n| n.to_string()).collect(),
        },
        Type::Option(o) => WitType::Option {
            inner: Box::new(wit_type_from(&o.ty())),
        },
        Type::Result(r) => WitType::Result {
            ok: r.ok().map(|t| Box::new(wit_type_from(&t))),
            err: r.err().map(|t| Box::new(wit_type_from(&t))),
        },
        Type::Flags(f) => WitType::Flags {
            names: f.names().map(|n| n.to_string()).collect(),
        },
        // Resources — not yet supported in the wire protocol.
        _ => WitType::String,
    }
}

// ---------------------------------------------------------------------------
//  package-docs custom section parser
// ---------------------------------------------------------------------------

/// Parse the `package-docs` WASM custom section into a documentation map.
///
use crate::wasm_docs::parse_package_docs;
