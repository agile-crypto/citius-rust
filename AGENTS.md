# citius-rust

## About this repo

<!-- Owned by people. Agents propose changes by pull request (factory-knowledge skill). -->

- **Purpose:** `libagilecrypto`, the Rust implementation of the citius-c-api `agc_*` C API, called from C. C applications link it; it follows the domains and orchestrators of citius-core and the behaviour of the Go server.
- **Layout:**
  - `src/ffi/` - the C boundary and the only layer that knows the C types: `exports/` (the `agc_*` functions, unimplemented ones in `stubs.rs`), error to `agc_rc` mapping, `agc_last_error`.
  - `src/app/` - orchestrators, one method per use case. `src/domain/` - core, key, policy, provider, template.
  - `src/adapters/` - `providers/` (RustCrypto, Go interop export) and `storage/` (memory and file key stores, catalog loader). `src/wire/` - the metadata and scope byte formats.
  - `tests/` - `architecture.rs` (layering rules), `headers_pin.rs`, and `c/` (the C test suite). `examples/c/` - three C programs.
  - `xtask/` - `cargo xtask` (test-c, miri, tsan, memcheck, interop, install, all). `catalog/` - the compiled-in template catalog. `interop/go/` - the Go side of the interop test.
- **Build and test:** `.github/workflows/ci.yml` runs `cargo clippy --workspace --all-targets -- -D warnings -A dead_code`, `cargo test --workspace`, `cargo xtask test-c`, then `cargo xtask miri` and `cargo xtask tsan` on `nightly-2026-10-26` (`XTASK_NIGHTLY`), and `cargo audit`. Needs a Rust toolchain, libclang (bindgen) and a C compiler; Miri/TSan need a nightly with `miri` and `rust-src`. `build.rs` reads the headers from `../citius-c-api/include/agc` (`build.rs:14`) and the descriptor from `../citius-c-api/conformance/` (`build.rs:27`), so check out citius-c-api next to this repo at the revision in `HEADERS_PIN`, or set `AGC_INCLUDE_DIR`. `cargo xtask interop` (not in CI) also needs Go and `../citius-server` or `CITIUS_SERVER_DIR` (`xtask/src/main.rs:500-502`).
- **Uses / used by:** Uses citius-c-api (headers and pinned descriptor); `catalog/standard_algorithms.json` is copied from agile-crypto/api v0.3.0 (`catalog/PROVENANCE.md`); interop checks against citius-server's software provider. No agile-crypto build depends on it; citius-c-api's Tier 4 ABI check can take its library through `-DAGC_ABI_LIB`.
- **Pitfalls:**
  - `tests/headers_pin.rs` fails unless `../citius-c-api` is at exactly `HEADERS_PIN` with no local changes in `include/agc` (`tests/headers_pin.rs:29-30`); it skips the check when `AGC_INCLUDE_DIR` is set (`tests/headers_pin.rs:24-26`).
  - `cargo test` does not rebuild the cdylib; use `cargo xtask test-c` for C tests, or C links stale code (`README.md:62-63`).
  - Many functions exist only to link: `src/ffi/exports/stubs.rs` returns `AGC_ERR_NOT_IMPLEMENTED` for operations the Go server does not implement (`src/ffi/exports/stubs.rs:1-5`).
  - Every `unsafe` block needs a `// SAFETY:` comment: `src/lib.rs:1` denies `clippy::undocumented_unsafe_blocks` and `unsafe_op_in_unsafe_fn`. Only `ffi` may touch the C types (`tests/architecture.rs:8`).
  - The pre-push hook runs clippy without `-A dead_code` (`.githooks/pre-push:14`), so it can fail where CI passes (`.github/workflows/ci.yml:49`).
- **Ask the graph:**
  - `graphify query "how does an ffi export reach the app orchestrator and key domain"`
  - `graphify explain "not_implemented()"`
  - `graphify query "file key store wrapping key sealed AES-256-GCM"`

<!-- factory-console:skills -->
## Project knowledge

- Design goals of Citius-Agent-Project: [citius-plans/DESIGN_GOALS.md](https://github.com/agile-crypto/citius-plans/blob/HEAD/DESIGN_GOALS.md). Read them before you plan, spec or review a change.
- This repo in Citius-Agent-Project: The C API implemented in Rust (libagilecrypto).. Uses `citius-c-api`.
- People own the "About this repo" section of this file, outside these markers: purpose, layout, build and test, pitfalls.
- Find your way with the code graph before grepping: `graphify update .`, then `graphify query "..."` (`code-graph` skill). `graphify-out/` is local: never commit it.
- Learned something that will still be true next month? Propose it by a small docs-only pull request: facts about this repo go in "About this repo" (outside these markers, which the console rewrites), goals and decisions in the design goals file. Agent memory holds only short working notes.

## Skills

People and agents working here use these skills, kept in `.agents/skills/`. The factory console
installs and updates them from the project's catalog by pull request; change them there, not in this repo.

- `code-graph`: Use before grepping or reading many files in a repo: build or refresh the repo's graphify knowledge graph and ask it where something is defined, who calls it, what a change affects and how a flow runs; then read only what it points to.
- `factory-knowledge`: Use at the start of every card and whenever you are unsure what a project wants: where the project's design goals, each repo's facts and rules, the card's own history and your notes live, which one wins, and how to change what agents know (by pull request, never by memory).
<!-- /factory-console:skills -->
