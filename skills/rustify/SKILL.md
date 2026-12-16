---
name: rustify
description: >-
  Architectural migration, porting, and FFI bridging (`cbindgen`, `cxx`, `PyO3`, `napi-rs`) of C, C++, Go, Python,
  TS/JS, Ruby, Java/Kotlin, PHP, C#, PowerShell, or Swift into memory-safe, compiler-verified Rust (`rustc`, `clippy`, `miri`,
  sanitizers). Invoke with /rustify or on "rust'a çevir", "rust'a taşı", "c/c++'dan rust'a". Not for intra-Rust
  hardening (use 'rust-harden' or 'refactoring'), Rust tuning (use 'sweetspot'), Cargo bumps (use 'harness'
  dependency-upgrade), or non-Rust legacy revival (use 'renew').
---

# Rustify: Architectural Migration & Memory-Safe Interop Discipline

Line-by-line translation from C, C++, Go, Python, TS/JS, Ruby, Java/Kotlin, PHP, C#, PowerShell, or Swift (top-level functions) into Rust produces "source-language code in Rust syntax": ubiquitous `Arc<Mutex<T>>`, raw `*mut T` pointer math, `.unwrap()` panic traps, silent `as` truncations, FFI marshaling regressions, and broken `ABI` layouts. `rustify` governs cross-language transformation so ownership, lifetimes, semantic parity, binary layouts, and zero-panic guarantees are locked incrementally with compiler and runtime proof.

---

## 1. Adjacent-Skill Boundaries & Co-Loading Map

* **vs. `~/.gemini/config/skills/rust-harden/SKILL.md`, `~/.gemini/config/skills/refactoring/SKILL.md` & `~/.gemini/config/skills/sweetspot/SKILL.md`:** `rustify` handles cross-language porting and `FFI` bridges into Rust. Once code is in Rust, use `rust-harden` (`--internal`, `--contract`, `--greenfield`) for intra-Rust ownership debt, panic removal, async cancellation, greenfield workspace scaffolding, and `#![no_std]`/kernel `unsafe` narrowing; `refactoring` for language-agnostic moves with zero contract shift; and `sweetspot` for post-parity profiling/tuning (`--time`, `--memory`, `--disk`, `--net`). Never mix premature `SIMD` or custom-allocator tuning into the initial migration pass.
* **Sequential Post-Parity Handoff to `rust-harden` (`Anti-Mixing Sequencing Rule`):** Preserve `~/.gemini/config/skills/harness/references/context-and-artifacts.md` §1's `Anti-Mixing Sequencing Rule`: complete `rustify` Stage 5 differential parity to `100%` green first (and drive strangler-fig fallback to `0%` on whole-app cutovers) before intra-Rust hardening. Then hand off sequentially to `~/.gemini/config/skills/rust-harden/SKILL.md` (`--internal` default preserving `pub`/ABI/golden contracts, or user-authorized `--contract` for public Rust API tightening; run `--greenfield` separately if a new standalone workspace skeleton is needed).
* **vs. `~/.gemini/config/skills/harness/references/dependency-upgrade.md`:** Use for crate version bumps or Edition (`2021` -> `2024`) upgrades in existing Rust repos.
* **vs. `~/.gemini/config/skills/renew/SKILL.md`:** Use `rustify` directly on buildable codebases; **co-load** `renew` for obsolete/unbuildable 15+ year legacy software or classic games (merge Stage 1 autopsies, one `<= 4`-question Stage 2 gate, apply `renew` Stage 4.2 security sanitization alongside Stage 4, pass both Stage 5 gates).
* **On-Demand Reference Modules (Load Only What Matches the Source Language):**
  * *C, C++, `#![no_std]`, MMIO, Edition 2024/1.100.0 FFI syntax, C++ STL mapping & `code_map.py` C/C++ limits:* [references/c-cpp-abi-and-embedded.md](./references/c-cpp-abi-and-embedded.md).
  * *Go, Python (`PyO3`/`maturin`), TS/JS (`napi-rs`/`wasm`), Ruby, Java/Kotlin, PHP, C#, PowerShell, Swift bridges, `--batch`/`FnIndex`, semantic traps, oracle noise taxonomy, strangler-fig cutover & optional `rust-anything` `=6.1.0 --locked`:* [references/managed-go-python.md](./references/managed-go-python.md).
* **Co-Loaded Capabilities When Applicable:** Optional pinned `rust-anything` (`=6.1.0 --locked`, version-verified; never `--agent`) automates Stages 1–5 per [references/managed-go-python.md](./references/managed-go-python.md) §6 (fall back immediately to full manual discipline when absent, mismatched, failing, or on C++/`#![no_std]`/embedded/`safety-critical`). Co-load `reverse-engineer-anything` (`rea_rea` MCP) for sourceless binaries; `~/.gemini/config/skills/harness/references/mistake-proofing.md` (+ `~/.gemini/config/skills/harness/references/mistake-proofing-languages.md`) for typestates; `~/.gemini/config/skills/harness/references/marathon.md` + `~/.gemini/config/skills/harness/references/adr.md` for `>8`-file migrations.

---

## 2. Stage 1: Silent Build, Layout & Dependency Autopsy (Before Asking Questions)

Never ask facts visible in the repository (`GEMINI.md` Rule 11). Inspect build manifests (`Makefile`, `CMakeLists.txt`, `meson.build`, `compile_commands.json`, `pyproject.toml`, `go.mod`, `package.json`, `Cargo.toml`, `build.rs`, etc.) via `read_file` before running build tools (`cargo check` executes `build.rs`/proc-macros with full user privileges; `GEMINI.md` Rule 12). Map dependencies via `plumb-guard code-map profile|blast-radius <symbol>` (if available; cross-checking C/C++ against `compile_commands.json`/`clangd`/`nm -gC` per [references/c-cpp-abi-and-embedded.md](./references/c-cpp-abi-and-embedded.md) §5):

1. **Source Dialect & Build Seam:** Compiler/overflow/float flags (`-fno-strict-aliasing`, `-fwrapv`, `-ffast-math`/`-ffp-contract`), VM/runtime ABI, `setjmp`/`longjmp` or C++ exception paths, static vs. shared linkage, and existing test runners.
2. **Binary & Hardware Coupling:** Wire/file/shared-memory/`MMIO` structs, ISRs, thread/lock topology, and global mutable state.
3. **Dependency Graph (`Leaf -> Intermediate -> Root`):** Leaf = pure kernels/math/types; Intermediate = parsers/state machines/codecs; Root = I/O loops, async orchestrators, ISRs, and external `FFI` entry points.
4. **Bridge-Overhead Profiling:** Measure caller-inclusive hot paths (including FFI marshaling) before selecting units. Never port a tiny hot-loop helper whose crossing cost exceeds compute saved; widen the boundary or batch via `--batch`/`FnIndex` ([references/managed-go-python.md](./references/managed-go-python.md)).

---

## 3. Stage 2: The Migration Contract Gate (`ask_question`, Max 3 Decisions)

Unless already specified, ask **at most 3 pointed questions** via `ask_question` with `(Recommended)` defaults grounded in Stage 1 (in runtimes lacking `ask_question`, emit `<= 3` numbered plain-text questions with `2–3` options and `1` `(Recommended)` default, then stop):

1. **Target Profile:**
   * *`standard-service`:* Full `std`, `thiserror` at library seams, `anyhow` at app roots, bounded concurrency (`tokio`/`rayon`).
   * *`embedded-no-std`:* `#![no_std]` (`#![cfg_attr(not(test), no_std)]` on pure domain crates for host testing), `heapless`, `embedded-hal`, `critical-section`.
   * *`safety-critical` (ISO 26262 / DO-178C / MISRA):* Strict `#![no_std]`, zero post-init heap allocation, **Zero-Panic Guarantee** in production (no `.unwrap()`, `.expect()`, `panic!()`, `todo!()`, unchecked `slice[i]`), and bounded formal proof harnesses.
2. **Cutover & Interop Strategy:**
   * *`idiomatic-rewrite`:* End-to-end safe Rust preserving external CLI/wire/file contracts.
   * *`incremental-ffi` (Strangler Bridge) & Binding End-State:* Keep host running while replacing one module at a time behind a verified `ABI` seam, locking each unit's **binding end-state** (`replace`: delete original after cutover; `bindings`: keep callers importing permanent bindings as public API; `scaffold`: temporary bridge deleted at whole-app `lift`). Use 3-crate split for pure C (`*-sys`, `*-core`, `*-ffi`), `#[cxx::bridge]` for C++, `bindgen`/`cbindgen`, `PyO3`/`maturin`, `napi-rs`/`wasm`, Magnus, JNI, `ext-ffi`, P/Invoke, C ABI JSON dispatcher (Swift), or Go `cgo`. For whole-app strangler-fig migrations, drive **fallback rate** monotonically to `0%` behind per-unit runtime **kill switch** controls and isolated shadow checks before standalone lift and optional **post-lift reshape** ([references/managed-go-python.md](./references/managed-go-python.md) §6).
3. **Legacy Defect, Overflow & Float Policy ("Port Bugs Included" First):** Preserve original behavior (known bugs included) until Stage 5 differential parity passes `100%`; never mix translation and bug fixes in one pass. Land approved fixes or `Authorized Sanitization Transitions` only post-gate (recording approved deltas in `known-diffs.jsonl`), and confirm bit-for-bit requirements (unsigned wraparound, rounding mode, division, insertion order, ASCII regex `\w`, `0` ULP `-ffp-contract=off`).

Default migrated crates to **Rust `2024` Edition** targeting **Rust `1.100.0`+** unless pinned older MSRV: enforce Edition 2024 `#[unsafe(no_mangle)]` / `#[unsafe(export_name)]` / `#[unsafe(link_section)]`, `unsafe extern "C"`, `static_mut_refs`, `unsafe_op_in_unsafe_fn`, plus `1.100.0`'s `DropGuard`, `Allocator`, and stable `!` **never type** (watch pre-2024 `()` -> `!` fallback changes; details in [references/c-cpp-abi-and-embedded.md](./references/c-cpp-abi-and-embedded.md)). Pin every Cargo crate (`=x.y.z`, `Cargo.lock`, `--locked`), set publish-age cooldowns in `.cargo/config.toml` (`[registry] global-min-publish-age = 259200` / `[registries.crates-io] min-publish-age = 259200`, `[resolver] incompatible-publish-age = "deny"`; explicit documented per-version exemption only for pinned zero-day security advisories), enable `[lints.cargo] unused_dependencies = "warn"` (`rust-version >= "1.79.0"`), and lock choices into `AC-1..N` (`~/.gemini/config/skills/harness/SKILL.md` §4.E).

---

## 4. Stage 3: Differential Pinning & Leaf-to-Root Redesign

1. **Pin Source Oracle First (`~/.gemini/config/skills/refactoring/SKILL.md` §3 & `~/.gemini/config/skills/harness/references/test-design.md`):**
   * Capture golden edge-case vectors from the untouched source (empty buffers, `0`/`INT_MIN`/`INT_MAX`/`UINT_MAX`, malformed frames, non-UTF-8 bytes, cross-language traps in [references/managed-go-python.md](./references/managed-go-python.md)) or write `scratch/equivalence_ledger.md` when the source cannot execute locally.
   * **Two-Run Oracle Noise Taxonomy & `known-diffs.jsonl`:** Run the untouched source oracle twice to classify `values`/`order`/`lines` nondeterminism; record only explicitly user-approved deltas in `<crate>/known-diffs.jsonl` (`expected` + `approved_in` provenance; never self-authored in Stage 5 retries per `GEMINI.md` Rule 9; [references/managed-go-python.md](./references/managed-go-python.md) §6).
   * **Immutable Cross-Language Test Discipline (`GEMINI.md` Rule 9):** Never delete, comment out, or weaken existing source-language tests. Keep legacy tests running across `incremental-ffi` seams until replacement Rust tests are green, user authorizes `## Authorized Test Modifications` (`[Legacy Test Transition Request]`), and the operator seals a fresh `plumb-guard test-boundary snapshot` (when installed).
2. **Redesign Data Models Before Function Bodies (`~/.gemini/config/skills/harness/references/mistake-proofing-languages.md`):**
   * Replace nullable pointers/sentinels with `Option<T>` (`NonNull<T>` inside low-level wrappers); replace `errno`/out-params/exceptions with `#[must_use]` `Result<T, DomainError>` plus `Vec::try_reserve_exact` and explicit byte caps on untrusted wire lengths.
   * Replace flag combos and closed `virtual` OOP trees with algebraic `enum`s (`trait`/`dyn Trait` only for genuinely open seams); map templates/STL views/`std::move`/`goto cleanup`/arenas/ordered dicts via [references/c-cpp-abi-and-embedded.md](./references/c-cpp-abi-and-embedded.md) (`DropGuard`, `Allocator`) and [references/managed-go-python.md](./references/managed-go-python.md) (`indexmap`).
3. **Execute Strictly Leaf-to-Root in Narrow Vertical Slices:** Port leaf kernels first (`<= 3` tightly coupled files per planned forward slice, an explicit `GEMINI.md` Rule 13 forward-slice carve-out, while retry loops on failing gates remain capped at `max(1 file, ~10%)`), then intermediate parsers/state machines, then root I/O & `FFI` glue.

---

## 5. Stage 4: Two-Stage `unsafe` Purification & Six Red Lines

Never combine behavioral translation and `unsafe` refactoring in one unverified leap:

1. **Stage A (Behavioral Parity Seam):** Establish a compiling, test-pinned slice behind a narrow private `unsafe` boundary matching Stage 3 golden vectors.
2. **Stage B (Safe Purification):** Shrink/eliminate `unsafe` by replacing `(ptr, len)` with slices (`&[T]`/`&mut [T]`), iterators, `split_at_mut`, or typed arena indices.
3. **Mandatory Invariant Documentation:** Every remaining unavoidable `unsafe` block sits inside a minimal private safe wrapper with an explicit `// SAFETY:` comment proving boundary preconditions.

### Six Strictly Prohibited Anti-Patterns (Red Lines)
1. **The `Arc<Mutex<T>>` / `Rc<RefCell<T>>` Reflex:** Assign a single owner, borrow `&T`/`&mut T`, or transfer ownership via bounded channels.
2. **Hidden Panics as Error Handling:** Never map source errors/exceptions to `.unwrap()`, `.expect()`, or unchecked `buf[idx]`. Return `Err(...)`; reserve `// INFALLIBLE: <why>` strictly for non-`safety-critical` non-FFI states proven impossible in both source and Rust, paired with `#[expect(clippy::expect_used, reason = "...")]` on `.expect(...)` (banning bare `.unwrap()`; `safety-critical` enforces zero production panics).
3. **Silent Narrowing `as` Casts & Blind Overflow Rules:** Use `TryFrom`; preserve intentional C unsigned wraparound (`wrapping_add`/`Wrapping<u32>`) vs. checked/saturating arithmetic.
4. **Unannotated Cross-Boundary Struct Layouts:** Enforce explicit `#[repr(C)]` or `#[repr(transparent)]` plus compile-time size/offset assertions ([references/c-cpp-abi-and-embedded.md](./references/c-cpp-abi-and-embedded.md)).
5. **Bidirectional Unwinding Across Foreign Boundaries:** Guard `std` `extern "C"` exports with `std::panic::catch_unwind` (`#![no_std]` enforces `panic = "abort"` + panic-freedom lints; `PyO3` keeps `panic = "unwind"`), and trap C `setjmp`/`longjmp` or C++ exceptions inside thin C/C++ shims.
6. **Premature Lifetime Proliferation & Blind UTF-8 Assumptions:** Prefer owned domain structs and borrowed params unless measured zero-copy needs `'a`; never call `.to_str()?` on raw C `CStr`/OS bytes without a proven UTF-8 contract, and map UTF-16 code units explicitly at JS/Java seams.

---

## 6. Stage 5: Three-Tier Verification Ladder & Independent Auditor Gate

Treat Rust and native toolchains as mandatory co-verifiers (route `>500`-line or twice-failing borrow/trait traces to `build-error-resolver` per `~/.gemini/config/skills/harness/SKILL.md` §3.B):

### Tier V1: Mandatory Universal Compiler, Lint & Differential Parity Gate
Run on every slice and before delivery (for `#![no_std]` hardware crates, target `--lib --bins` on `<embedded-triple>` and run host tests on the `#![cfg_attr(not(test), no_std)]` domain crate):
```bash
cargo check --all-targets
cargo clippy --all-targets -- -D warnings -W clippy::pedantic -W clippy::undocumented_unsafe_blocks
cargo test
```
* Under `safety-critical`, run production-target panic/truncation bans (`cargo clippy --lib --bins -- -D clippy::unwrap_used -D clippy::expect_used -D clippy::panic -D clippy::indexing_slicing -D clippy::ptr_as_ptr -D clippy::cast_possible_truncation`).
* Pass all Stage 3 golden-vector and differential parity suites to `100%` (user-approved `<crate>/known-diffs.jsonl` with `approved_in` only, never self-authored in Stage 5 retries).
* **Anti-Gaming, Integrity, Stall Breaker, `3x + 50` SLOC & `#[expect]` Rules:**
  * Never hardcode oracle outputs (`GEMINI.md` Rule 9 `C9`), verify **held-out** perturbed inputs, never tamper with `cases.jsonl`, `recorded-from.json`, `.rust-anything/tests.json`, `[[size]]`, `known-failures.txt`, or `gate-settings.json`, never reduce assertion/coverage counts, require user authorization to widen float tolerance `> 1e-6` or accept shrunk recordings/known diffs/failures, and prune stale `known-diffs.jsonl` rows.
  * Before reflexively inserting `.clone()` to clear a Rust move diagnostic (`E0382`), verify whether two original callers observe writes through aliased references to the same handle (or run `rust-anything explain rust <CODE>` when using `rust-anything`). On passing replays, audit numeric interval gaps (`coverage`), evidence freshness (`confidence`), zero-accepted-diff recording digests (`contract --check`), and JS/TS N-API mutation survivors (`mutate`; review survivors/inconclusive trials with a human, since local assessments never approve rollout).
  * Reach every deliberate original error path via recorded failing cases returning `Err(...)`; halt and escalate if `3` consecutive edits gain `0` newly matching cases (`trend.stalled`, `GEMINI.md` Rule 13).
  * Audit any ported unit whose non-test production SLOC exceeds `3x` the original line count plus `50` lines (excluding `#[cfg(test)]` modules and `// SAFETY:` comments; `GEMINI.md` Rules 4 & 18).
  * Silence justified lints via `#[expect(lint, reason = "...")]` on Rust `1.81+` (falling back to `#[allow(lint)] // MSRV < 1.81: <reason>` only when pinned MSRV `< 1.81.0`).
  * Benchmark `incremental-ffi` bridges *caller-inclusively* over `>= 30` post-warmup iterations; never ship `> 5%` median/p95 regression without `--batch`/`FnIndex` or widening the boundary (a `bench --batch-sweep` win never replaces the scalar benchmark or approves activation).

### Tier V2: Mandatory Memory & Boundary Sanitizer Gate (Whenever `unsafe` or Foreign Interop Exists)
* **Pure-Rust `unsafe`:** Run `cargo +nightly miri test` (aliasing, alignment, uninitialized reads, OOB pointers).
* **Mixed C/C++ <-> Rust:** Run linked integration tests with `AddressSanitizer` and `UndefinedBehaviorSanitizer` plus `>= 1,000` `proptest` cases or `>= 10,000` `cargo fuzz` runs (`>= 30 s`).
* **Managed FFI Bridges (`JNI`, `napi-rs`, `PyO3`, `magnus`, `wasm`):** Run JVM `-Xcheck:jni` + handle-leak tests, Node `--expose-gc` + ASan/Valgrind addon smoke tests, `PyO3` refcount/GIL concurrency tests, or `wasm` OOB/memory-growth tests alongside `miri` on pure-Rust `unsafe`.

### Tier V3: Safety-Critical Bounded Formal Verification Gate (`cargo kani`)
* For `safety-critical` and `embedded-no-std` kernels/wrappers, author `#[kani::proof]` harnesses and run `cargo kani` when `cargo-kani` is installed.
* **Fail-Closed Verification Gap (`GEMINI.md` Rule 8):** If `miri`, sanitizers on new `unsafe`/interop seams, or `cargo-kani` under `safety-critical` cannot run on the host, declare the exact unrun sensor in the Verification Gap Declaration and halt in `BLOCKED` status pending user review.

### Pre-Delivery Auditor Dispatch & Delivery Block
Dispatch read-only `security-boundary-verifier`, `silent-failure-hunter`, `contract-change-auditor`, and `test-adequacy-auditor` (plus `spec-consistency-auditor` on `safety-critical` specs and `simplicity-auditor` on Tier 3 migrations) on `FFI`, `unsafe`, public ABI/API, `safety-critical`, or `>8`-file migrations. Report Target Profile, Interop Strategy, strangler fallback rate, differential parity counts, remaining `unsafe` count with `file:line` `// SAFETY:` coordinates, executed tiers (`V1`/`V2`/`V3`), and host-unavailable checks in the Delivery Block.

