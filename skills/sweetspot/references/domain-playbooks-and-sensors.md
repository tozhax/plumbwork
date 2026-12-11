# Sweetspot: Multi-Axis Benchmark Sensors, Domain Playbooks & Experiment Ledger Examples

> Deep-dive companion to [../SKILL.md](../SKILL.md) (which holds the Core Invariants, Axis Flags, 3-Zone Sweet-Spot Gate, Single-Hypothesis Atomic Slices, Simplicity Criterion, and 3-Strike Circuit Breaker). Load on demand during Step 1 sensor design and Step 3 Zone 1 execution.

---

## 1. Detailed 4-Axis Benchmark Sensors (Step 1 Reference)

Construct a deterministic measurement command capturing all active axes in **Holistic Mode** (`Time + Memory + Disk`, plus **Axis 4: `Network`** whenever network boundaries exist) or the primary axis plus guardrail checks in **Single-Axis Mode**:

* **Axis 1 — Execution Speed & Latency (Time):**
  * *Scripts, Functions & Backends:* Wall-clock execution time (`p50` median and `p95` tail latency across `N >= 5` runs after warm-up) using `hyperfine`, `time`, or `go test -bench`, plus query execution plans (`EXPLAIN ANALYZE`).
  * *Real-Time Games & Interactive Loops:* Frame-step execution time in milliseconds (`stepTick` / `update` + `render` budget against `16.67 ms` for 60 frames per second (`FPS`) or `8.33 ms` for 120 frames per second).
  * *Command-Line Interface (`CLI`) Tools & Executables:* Cold-start versus warm-start launch latency (`time`, `hyperfine`, `python3 -X importtime`) and dynamic library load count.
* **Axis 2 — Memory Footprint (`RAM`):**
  * *Peak & Retained Memory:* Peak Resident Set Size (`RSS` via `/usr/bin/time -v` or `ps`) and peak heap allocation (`tracemalloc`, `go test -benchmem`, `valgrind --tool=massif`, or runtime heap snapshots).
  * *Hot-Loop & Per-Request Allocation Churn:* Allocation count and bytes allocated per frame, tick, or request (`~/.gemini/config/skills/game-engineering/SKILL.md`), verifying that retained heap plateaus across repeated iterations rather than growing unboundedly.
* **Axis 3 — Disk, Bundle & Storage Footprint (Space):**
  * *Compiled Executables & Libraries:* On-disk binary size (`stat`, `size`, `bloaty`) and section breakdown (`.text`, `.rodata`, `.data`, debug symbols) across the target Operating System (`OS`); if inspecting a stripped or packaged binary artifact whose internal bloat cannot be resolved from source or `size`, use `reverse-engineer-anything` (`inspect_binary_layout` or `inspect_artifact`).
  * *Application Bundles, Packages & Containers:* Bundled asset and script/stylesheet payload sizes (uncompressed and compressed via `gzip` or `brotli`), dependency tree weight, and container image layer sizes (or `analyze_web_bundle` / `analyze_javascript_application` when analyzing packaged web or Electron artifacts).
  * *Runtime Persistent Storage:* On-disk database, cache, and state file footprint (`du -b`, SQLite page count and freelist ratio) under a deterministic workload.
* **Axis 4 — Network I/O: Download/Upload Bandwidth & Round-Trip Latency (Conditional in `--all` Holistic Mode; Primary in `--net` Mode):**
  * *Download & Upload Payload Volume (Ingress / Egress Bytes):* Total uncompressed and wire-compressed (`gzip`, `brotli`, `zstd`) download and upload bytes transferred per user journey, request cycle, or state sync, plus payload schema bloat (over-fetching unused fields or duplicate metadata).
  * *Round-Trip Time (`RTT`) & Request Waterfall Depth:* Sequential round-trip depth, connection and Transport Layer Security (`TLS`) handshake count, `N+1` request waterfalls, and local loopback `p50` median and `p95` tail latency (or `inspect_web_network_capture` / `inspect_packet_capture` when inspecting captured browser or packet traces).
  * *Real-Time Netcode & Streaming Throughput:* Packet or message frequency (tick/snapshot rate), header-to-payload ratio, and stream backpressure under a deterministic workload.
  * *Deterministic Loopback & Counter Rule (`GEMINI.md` Rule 8):* Never benchmark against live external internet jitter; measure against a deterministic local loopback server, recorded replay fixture, or exact wire-byte, request-count, and waterfall-depth counters so the `< 1%` noise floor holds.
  * *Network Controllability Boundary (`--net` Triage):* Partition every network latency or throughput bottleneck before proposing code edits:
    * **Controllable Layer (Code, Wire & Local Operating System):** Sequential `N+1` waterfalls, over-fetched payloads, missing compression (`brotli`/`gzip`/`zstd`), connection churn (`Keep-Alive`/`HTTP/2`/`HTTP/3` pooling), client-side caching (`ETag`/`304`), and local socket/MTU/congestion parameters when host config is in scope.
    * **Uncontrollable External Path Layer:** Client Internet Service Provider (`ISP`) last-mile bandwidth ceiling, geographic fiber speed-of-light `RTT`, third-party upstream API compute/rate-limit walls, and cellular/Wi-Fi radio jitter.

---

## 2. Domain Playbooks for Zone 1 Controlled Optimizations (Step 3 Reference)

When Zone 1 opportunities exist, prefer structural, readable wins in this order:

### A. Execution Speed: Scripts, Data Pipelines & Backend Services
* **Algorithmic & Lookup Complexity:** Replace repeated linear scans ($O(N \times M)$) inside loops with pre-indexed sets or hash maps ($O(N + M)$) when the index allocation stays within `< 1%` of peak memory (otherwise request Zone 2 trade-off approval).
* **Loop-Invariant Hoisting & Compilation:** Hoist regular expression compilation, configuration parsing, filesystem checks, and constant object construction out of inner loops.
* **Batching & Streaming:** Replace `N+1` sequential queries or network/disk calls with batched reads/writes; use iterators or streaming buffers instead of materializing multi-megabyte intermediate lists in memory when only aggregates are needed.
* **Cold-Start Import Hygiene (Python / Node.js):** Defer heavy, non-essential module imports (`pandas`, plotting libraries, cloud software development kits, optional subcommands) inside the specific functions that use them so `CLI` startup and `--help` remain instantaneous.

### B. Execution Speed & Allocation Churn: Real-Time Games & Interactive Simulations (`~/.gemini/config/skills/game-engineering/SKILL.md`)
* **Zero Per-Frame Heap Allocation:** Eliminate `.map()`, `.filter()`, object spreads, and temporary vector instantiations inside 60–120 Hz `update` and `render` loops; reuse pre-allocated scratch buffers across coupled loop modules.
* **Object Pooling & Broad-Phase Culling:** Pool transient entities (particles, projectiles, damage text) across entity producer and consumer modules, and apply spatial grid / bounding-box culling before narrow-phase collision math.
* **Render State Batching:** Group draw calls by texture/material/fillStyle and bridge state to Document Object Model (`DOM`) overlays only on discrete events rather than every animation frame.

### C. Execution Speed: Compiled Executables, Packaging & Cross-`OS` Responsiveness
* **Startup Critical-Path Trimming:** Defer non-critical disk scans, telemetry hooks, font/asset preloading, and background worker spawning until after the initial window render or first command response.
* **Semantics-Preserving Compiler & Linker Flags:** Enable release optimization levels (`-O2` / `-O3`, Rust `codegen-units = 1` with Link-Time Optimization (`LTO`) `lto = "thin"`, Go `-ldflags="-s -w"`, dead-section elimination `--gc-sections`) while strictly forbidding unsafe floating-point flags (`-ffast-math`) unless explicitly approved under Zone 2.
* **Packaging & Extraction Overhead:** Identify when slow executable launch on Linux, macOS, or Windows is caused by self-extracting archive decompression to a temporary directory on every cold start (such as single-file bundled runtimes). Report the measured extraction cost vs. actual application startup time, and seek Zone 2 approval before changing the distribution format.

### D. Memory Footprint (`RAM`) & Allocation Hygiene
* **Data Layout & Object Overhead Compaction:** Replace heavyweight dynamic dictionaries or boxed object wrappers on high-cardinality records with `__slots__`, `namedtuple`, compact `dataclass(slots=True)`, typed arrays (`array`, `Float64Array`), or flat parallel buffers.
* **Streaming & Generator Pipelines:** Replace full-file reads (`.read()`, `.readlines()`) and multi-pass list comprehensions with single-pass generators, chunked stream readers, or database cursors so peak memory stays $O(1)$ or $O(\text{chunk})$ instead of $O(N)$.
* **Reference Release & Duplicate Buffer Elimination:** Clear dead references to large intermediate buffers as soon as their scope ends, and avoid retaining duplicate raw, parsed, and serialized copies of the same payload in memory simultaneously. (Changing an unbounded cache to evict entries that callers rely on for state requires Zone 2 approval; bounding a pure memoization cache must preserve exact outputs.)
* **Lazy Asset & Module Materialization:** Load heavy lookup tables, localization bundles, or optional submodules only when the code path that requires them is actually invoked.

### E. Disk, Bundle & Persistent Storage Footprint
* **Binary Symbol & Dead-Section Pruning:** Strip non-essential symbol tables and debug sections in release builds (`strip`, Go `-ldflags="-s -w"`, Rust `strip = "symbols"`), enable `--gc-sections` with `-fdata-sections -ffunction-sections`, and avoid statically linking unused subsystems.
* **Bundle Tree-Shaking & Dependency Diet:** Replace monolithic barrel imports with direct submodule imports so bundlers can tree-shake dead code, and remove unused static assets, duplicate font weights, or orphaned lockfile dependencies verified to have zero callers via `plumb-guard code-map callers <symbol>`.
* **Lossless Storage & Database Compaction:** Reclaim fragmented freelist pages (`VACUUM` on SQLite when safe offline), deduplicate identical stored blobs via content-addressed references where the schema already supports it, and apply deterministic lossless compression to internal caches without altering public file formats. (Switching public file formats, applying lossy media compression, or truncating logs/history requires Zone 2 approval.)

### F. Network I/O: Download/Upload Bandwidth & Round-Trip Latency
* **Request Waterfall Flattening & Coalescing:** Collapse sequential `N+1` network round trips into batched queries, parallel independent fetches (`Promise.all`, `asyncio.gather`, `errgroup`), or single-trip bulk reads/writes, and deduplicate identical in-flight requests triggered simultaneously across components.
* **Connection Reuse & Multiplexing:** Reuse persistent client sessions (`HTTP Keep-Alive` connection pools, multiplexed `HTTP/2` or `HTTP/3` streams, persistent `gRPC` channels, or pooled database sockets) instead of paying fresh connection and handshake latency on every request.
* **Download & Upload Payload Diet (Zero-Semantic-Loss):** Enable standard lossless transport compression (`brotli`, `gzip`, `zstd`) when processor and memory overhead stays within `< 1%` guardrails, omit unused fields in internal queries (over-fetching elimination), and stream chunked uploads/downloads instead of buffering multi-megabyte request/response bodies in memory. (Mutating public wire schemas, introducing lossy payload quantization, or delaying real-time uploads via aggressive batching windows requires Zone 2 approval.)
* **Conditional Fetching & Delta Sync:** Leverage protocol-level cache revalidation (`ETag` / `If-None-Match` returning `304 Not Modified`) and send incremental state deltas rather than full-state snapshots across real-time WebSocket or multiplayer loops when wire compatibility is preserved.
* **Zone 3 Null-Action Network Boundary (`GEMINI.md` Rule 8):** When empirical measurements against deterministic local loopback or recorded capture fixtures prove that `>= 85%` of measured end-to-end latency or transfer delay sits in the Uncontrollable External Path Layer (`ISP` throughput, geographic `RTT`, upstream `API` compute, client `RF` loss) AND Controllable Layer fixes yield `< 1%` end-to-end improvement, classify the ceiling as **Zone 3 (Already at Controllable Sweet Spot)**, refuse placebo client/parser tweaks, report measured controllable vs. external millisecond shares honestly, and list infrastructure options (`CDN` edge placement, regional replicas, upstream `SLA`) read-only.

---

## 3. Canonical 7-Column Experiment Ledger Examples (Step 4 Reference)

```markdown
| Attempt | Zone | Hypothesis & Target (`file:line`) | Diff Summary | Baseline | Measured | Status: KEEP/REVERT |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `#1` | Zone 1 | Pool projectiles across loop (`entities.js:42`, `physics.js:118`) | Reuse pre-allocated pool instead of per-tick instantiation | `14.2 ms/tick, 96 MB` | `8.9 ms/tick (-37.3%), 54 MB (-43.8%)` | `KEEP` |
| `#2` | Zone 1 | Stream CSV rows (`loader.py:84`) | Replace `readlines()` list with generator | `312 MB RSS` | `28 MB RSS (-91.0%)` | `KEEP` |
| `#3` | Zone 1 | Strip release symbols (`Makefile:19`) | Add `-ldflags="-s -w"` to build target | `18.4 MB bin` | `12.1 MB bin (-34.2%)` | `KEEP` |
| `#4` | Zone 1 | Coalesce `N+1` user-item fetches & reuse session (`sync.py:61`, `api.py:29`) | Batch item IDs into single request over pooled `HTTP` session | `14 RTTs, 480 KB dl, 62 ms` | `2 RTTs (-85.7%), 112 KB dl (-76.7%), 11 ms (-82.3%)` | `KEEP` |
| `#5` | Zone 1 | Unroll 4-element matrix loop (`sim.py:188`) | Inline 4 multiply-add expressions | `3.8 ms/tick` | `3.78 ms/tick (-0.5%)` | `REVERT (Noise < 1%)` |
```
