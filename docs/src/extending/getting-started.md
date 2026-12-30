# Extension System

Open Sesame provides a WASM-based extension system composed of two crates: `extension-host` (the
runtime) and `extension-sdk` (the authoring toolkit). Extensions are distributed as OCI artifacts.

## Current Implementation Status

Both crates are scaffolds: neither has a dependency, runtime logic, bindings or type definitions
beyond its crate root. The rest of this page describes the intended design.

## extension-host

The `extension-host` crate will be the Wasmtime-backed runtime for WASM component model extensions
with capability-based sandboxing. Each extension runs in its own `Store` with capabilities enforced
from its manifest.

### Planned Architecture

- **Wasmtime engine with pooling allocator:** `wasmtime` is the WebAssembly execution engine. Pooling
  allocation pre-allocates memory slots for extension instances, reducing per-instantiation
  overhead.
- **WASI component model:** `wasmtime-wasi` gives extensions controlled access to filesystem,
  networking, clocks, and random number generation through capability handles.
- **Capability sandbox:** Each extension's `Store` is configured with capabilities declared in its
  manifest. Extensions cannot access resources beyond what their manifest declares.
- **IPC bus integration:** Extensions reach the daemons over the Noise IK encrypted bus
  (`sesame-bus`), subject to clearance checks.

## extension-sdk

The `extension-sdk` crate will provide the types, host function bindings, and WIT interface
definitions that extension authors use to build WASM component model extensions targeting the
extension host.

### WIT Bindings

`wit-bindgen` generates Rust bindings from WIT (WebAssembly Interface Type) definitions. WIT defines
the contract between extensions (guests) and the extension host: what functions the host exports to
extensions, what functions extensions must implement, and the types exchanged across the boundary.

## OCI Distribution

Extensions are packaged and distributed as OCI (Open Container Initiative) artifacts. The
`OciReference` type in `core-types` (defined in `core-types/src/oci.rs`) provides the addressing
scheme:

```text
registry/principal/scope:revision[@provenance]
```

Examples:

- `registry.example.com/org/extension:1.0.0`
- `registry.example.com/org/extension:1.0.0@sha256:abc123`

The `OciReference` type parses and validates this format, requiring at least three path segments
(registry, principal, scope), a non-empty revision after `:`, and an optional provenance hash after
`@`. It implements `FromStr` and `Display`.

The OCI distribution model allows extensions to be:

- **Published** to any OCI-compliant registry (Docker Hub, GitHub Container Registry, self-hosted
  registries).
- **Content-addressed** via the optional provenance field for integrity verification.
- **Version-pinned** via the revision field for reproducible deployments.
- **Scoped** by principal (organization/user) and scope (extension name) for namespace isolation.

## Extension Lifecycle

The planned extension lifecycle follows five phases:

1. **Discover:** Resolve an `OciReference` to a registry, pull the extension artifact, and verify its
   provenance hash if present.
2. **Load:** Parse the WASM component from the artifact. Validate the component's WIT imports against
   what the host can provide.
3. **Sandbox:** Create a Wasmtime `Store` with WASI capabilities scoped to the extension's manifest.
   Configure resource limits (memory, fuel/instruction count, file descriptors).
4. **Execute:** Instantiate the component in the store. Call the extension's exported entry points.
   The extension communicates with daemons via host-provided IPC functions.
5. **Teardown:** Drop the store, releasing all resources. The pooling allocator reclaims the memory
   slot for reuse.
