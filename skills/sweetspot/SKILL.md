---
name: sweetspot
description: >-
  Behavior-preserving performance, RAM, disk/bundle size, and network I/O optimization with Pareto sweet-spot
  profiling (`--all`, `--time`, `--memory`, `--disk`, `--net`). Invoke with /sweetspot or /optimize, or on "optimize et",
  "hızlandır", "performans optimizasyonu", "bellek kullanımını düşür", "boyutunu küçült", "ağ optimizasyonu". Not for
  broken code or regressions (use 'diagnosing-bugs') or pure structural cleanup without resource goals (use 'refactoring').
---

# Sweetspot — Controlled Performance, Memory, Footprint & Network Optimization Gate

`sweetspot` enforces **controlled, behavior-preserving optimization** across three universal local resource axes—**Time (Speed/Latency)**, **Memory (`RAM` Footprint)**, and **Disk (Binary, Bundle & Storage Footprint)**—plus a **Conditional 4th Axis for networked systems—Network (`I/O` Download/Upload Bandwidth & Round-Trip Time (`RTT`) Latency)**, backed by multi-file hot-path discovery, repeatable measurements, explicit **Cross-Axis Trade-off** governance, and an honest stop condition when a system reaches its **Pareto Frontier** (the holistic sweet spot where all active axes meet without structural compromise).

---

## 1. Core Invariants

1. **Working Baseline Prerequisite:** Apply `sweetspot` only to systems whose functional behavior is currently working and stable. If tests fail or the system crashes, route to `~/.gemini/config/skills/diagnosing-bugs/SKILL.md` first.
2. **Behavior & Data Preservation (`GEMINI.md` Rule 9):** A controlled optimization leaves every observable contract identical: return values, output formatting, error boundaries, determinism, side effects, wire protocol compatibility, and stored data fidelity. Never delete user data, audit logs, or required assets to claim a memory, disk, or network reduction.
3. **Measure Before and After (`GEMINI.md` Rule 8):** Intuition holds zero evidentiary weight. Every optimization claim requires a repeatable before-and-after measurement on the target machine (using deterministic loopback harnesses or exact payload/request counters for network boundaries, never noisy live internet jitter).
4. **Holistic Multi-Axis Default, Explicit Axis Flags & Trade-Off Discipline:**
   * **Holistic Intersection Mode (`--all` / `--holistic`, or No Flag — Default):** Target `Time + Memory + Disk` automatically on purely local/offline codebases, expanding automatically to `Time + Memory + Disk + Network` whenever Step 1 detects network boundaries (`HTTP`, WebSocket, `gRPC`, sockets, remote DB/service queries, multiplayer netcode, or web bundle/asset delivery). First eliminate **joint slack** (dead work, per-frame allocation churn, duplicate buffers, unstreamed full-file reads, redundant `N+1` round trips, uncompressed payloads, unused dependencies/assets) that improves `>= 1` active axis by `>= 1%` with `0%` regression beyond `< 1%` noise on all remaining active axes until reaching the **Pareto Frontier**.
   * **Single-Axis Mode (`--time`, `--memory`, `--disk`, `--net` or Natural Language) & Cross-Axis Trade-Off Gate:** Focus on the requested primary axis while keeping all remaining active axes as non-regressing guardrails (`< 1%` noise floor). Any further gain trading away another axis beyond `< 1%` noise is **Zone 2** and requires explicit user approval before editing code.

| Flag | Alias | Mode & Primary Target Axis | Non-Regressing Guardrail Axes (`< 1%` Noise) |
| :--- | :--- | :--- | :--- |
| *(none)* or `--all` | `--holistic` | **Holistic Intersection (Default):** `Time + Memory + Disk` (plus **Conditional Axis 4: `Network`** when network boundaries exist) | All active axes remain `<= 0%` regression (`< 1%` noise) while at least one improves `>= 1%` |
| `--time` | `--speed` | **Axis 1 — Execution Speed & Latency** (wall time, frame rate, cold start) | `Memory`, `Disk`, and (if networked) `Network` |
| `--memory` | `--ram` | **Axis 2 — Memory Footprint** (peak `RSS`, retained heap, allocation churn) | `Time`, `Disk`, and (if networked) `Network` |
| `--disk` | `--size` | **Axis 3 — Disk, Bundle & Storage Footprint** (binary, bundle, database size) | `Time`, `Memory`, and (if networked) `Network` |
| `--net` | `--network` | **Axis 4 — Network I/O** (download/upload payload bytes, request count, `RTT`) | `Time`, `Memory`, and `Disk` |

5. **Domain Co-Loading & White-Box vs. Black-Box Tool Routing:**
   * **Real-Time Games & Simulations:** Co-load `~/.gemini/config/skills/game-engineering/SKILL.md` before Step 1 profiling so fixed-timestep determinism, zero per-frame allocation, and headless tick verification govern every measurement and edit.
   * **Source (`code_map.py`) vs. Shipped Artifact (`reverse-engineer-anything`):** Map white-box multi-file call graphs and dataflow via `plumb-guard code-map` and native profilers; never invoke `reverse-engineer-anything` on ordinary source repos. Route to `reverse-engineer-anything` (`inspect_artifact`, `inspect_binary_layout`, `analyze_javascript_application`, `analyze_web_bundle`) **only** for stripped/compiled binaries, mobile packages, or Electron/web bundles where source tools cannot explain internal bloat.
6. **Honest Sweet-Spot Declaration:** Proving no meaningful gain remains within scope—or that further gain requires shifting identity or trading away another resource—is a first-class successful outcome, never a failure to hide.

---

## 2. Step 1: Map Multi-File Architecture, Pin Behavior & Measure Baseline

Before proposing or writing any optimization edit:

1. **Map Multi-File Hot-Path, Network Boundaries & Dependency Graph (`plumb-guard code-map`):** Never optimize the first inspected file in isolation across multi-file systems. Map connected modules from the entrypoint/main loop via `plumb-guard code-map profile <symbol>`, `callers <symbol>`, `flow <symbol>`, and `blast-radius <symbol>` (or `python3 ~/.local/share/plumbwork/runtime/scripts/code_map.py`) to expose cross-file bottlenecks (producer allocation churn, redundant serialization, sequential network waterfalls).
2. **Pin Observable Behavior (`~/.gemini/config/skills/refactoring/SKILL.md` §3):** Run existing tests across coupled modules; if the hot path lacks seam tests, write characterization tests locking exact current outputs across representative and boundary inputs first.
3. **Establish a Repeatable Multi-Axis Benchmark Sensor:** Capture exact baseline numbers across all active axes (`Time`: `p50`/`p95` across `N >= 5` runs or `16.67 ms` / `8.33 ms` frame budget; `Memory`: peak `RSS`/heap + per-tick allocation churn; `Disk`: binary/bundle/DB footprint; `Network`: uncompressed & wire-compressed ingress/egress bytes, `RTT`/waterfall depth on deterministic loopback or exact counters — never live internet jitter) and partition network bottlenecks into **Controllable Layer** (code, wire, local OS) vs. **Uncontrollable External Path Layer** (`ISP`, geographic `RTT`, upstream API compute/rate limits, radio jitter). Locate true hotspots via native profilers, `plumb-guard code-map trace <script.py>`, `EXPLAIN ANALYZE`, or `python3 -X importtime`. Full sensor tooling catalog: [references/domain-playbooks-and-sensors.md](./references/domain-playbooks-and-sensors.md) §1.

---

## 3. Step 2: The 3-Zone Sweet-Spot Classification Gate

Classify every identified opportunity into one of three zones **before editing production code**:

| Zone | Classification | Defining Criteria | Required Agent Action |
| :--- | :--- | :--- | :--- |
| **Zone 1** | **Controlled Optimization (In-Scope / Pareto Sweet Spot)** | Preserves exact observable behavior, public interfaces, wire contracts, data fidelity, portability, and core architecture while improving `>= 1` active axis by `>= 1%` with `0%` regression beyond `< 1%` noise on all remaining active axes. | Present bottleneck proof and expected gain (or execute directly if in-scope optimization is already authorized) and verify via Step 4 until reaching the **Pareto Frontier**. |
| **Zone 2** | **Trade-Off or Identity-Shifting Optimization** | Further gain beyond the Pareto Frontier requires either: (a) a **cross-axis resource trade-off** beyond `< 1%` noise (e.g., extra RAM/disk caching to cut network round trips, heavy CPU compression to shrink wire bytes, upload batching raising latency, or cold-start decompression latency to shrink disk size); or (b) altering purpose, feature contract, numerical precision, lossy media compression, cache eviction semantics, public file/wire format, or deployment layout. | **STOP.** Do not modify code. Explain the exact trade-off (`Target Axis | Proposed Shift | Cross-Axis or Feature Cost | Expected Gain`) and ask for explicit user approval via `ask_question` or direct confirmation. |
| **Zone 3** | **Already at the Sweet Spot (Pareto Frontier) / Out of Scope** | (a) All joint Zone 1 opportunities are exhausted on the **Multi-Axis Pareto Frontier**, bounded by hardware, OS syscall floors, minimum runtime footprint, protocol headers, or entropy/Amdahl limits; (b) remaining hotspots lie outside permitted scope; or (c) remaining micro-tweaks yield `< 1%` gain while reducing code clarity. | **STOP (`GEMINI.md` Rule 8 Null-Action Invariant).** Modify zero further files. Deliver an honest **Sweet-Spot Report** with multi-axis profiling numbers proving why the system is at its optimal Pareto sweet spot. |

---

## 4. Step 3: Domain Playbooks for Zone 1 Controlled Optimizations

Load [references/domain-playbooks-and-sensors.md](./references/domain-playbooks-and-sensors.md) §2 for the complete step-by-step domain checklists when Zone 1 opportunities exist:

| Domain | Focus Areas in [references/domain-playbooks-and-sensors.md](./references/domain-playbooks-and-sensors.md) §2 |
| :--- | :--- |
| **A. Speed: Scripts, Pipelines & Backends** | Algorithmic indexing ($O(N \times M) \to O(N + M)$ within `< 1%` RAM), loop-invariant hoisting, batching/streaming, cold-start lazy imports |
| **B. Speed & Churn: Games & Simulations** | Zero per-frame heap allocation (`60–120 Hz`), object pooling, broad-phase culling, render batching & discrete DOM bridges (`~/.gemini/config/skills/game-engineering/SKILL.md`) |
| **C. Speed: Compiled Binaries & Packaging** | Startup critical-path trimming, semantics-preserving compiler/linker flags (`-O2`/`-O3`, thin LTO, `--gc-sections`, no `-ffast-math` without Zone 2), self-extracting archive overhead audit |
| **D. Memory (`RAM`) & Allocation Hygiene** | `__slots__`/compact typed arrays, single-pass streaming generators, dead-reference & duplicate-buffer release, lazy asset materialization |
| **E. Disk, Bundle & Storage Footprint** | Symbol/dead-section stripping, bundle tree-shaking & zero-caller dep pruning (`code-map callers`), lossless SQLite `VACUUM`/content-addressed dedup |
| **F. Network I/O: Bandwidth & `RTT`** | `N+1` waterfall flattening/coalescing, Keep-Alive/`HTTP/2`/`HTTP/3`/gRPC session reuse, lossless wire compression (`brotli`/`gzip`/`zstd`) & over-fetch pruning, `ETag`/`304` & delta sync |

* **Zone 3 Null-Action Network Boundary (`GEMINI.md` Rule 8):** When empirical measurements against deterministic loopback or recorded capture fixtures prove `>= 85%` of end-to-end latency/transfer delay sits in the **Uncontrollable External Path Layer** (`ISP`, geographic `RTT`, upstream API compute, RF loss) AND Controllable Layer fixes yield `< 1%` end-to-end gain, classify as **Zone 3**, refuse placebo tweaks, report controllable vs. external millisecond shares honestly, and list infrastructure options (`CDN` edge, regional replicas, upstream `SLA`) read-only.

---

## 5. Step 4: Single-Hypothesis Atomic Slices & Append-Only Experiment Ledger

Execute approved optimizations under strict experimental control (`~/.gemini/config/skills/diagnosing-bugs/SKILL.md` alignment):

1. **Single-Hypothesis Isolation (Including Coupled Cross-File Atomic Slices):** Apply one hypothesis at a time. When a single bottleneck spans coupled files (e.g., object pooling across loop modules or coalescing fetches with a pooled session), update only the minimal coupled cross-file atomic slice in one measured attempt and log all touched `file:line` coordinates. Never bundle unrelated hypotheses into one unmeasured diff.
2. **Re-Run Pinning Tests & Multi-Axis Benchmark:** Re-run characterization/unit tests (must exit `0` with zero modified assertions per `GEMINI.md` Rule 9) and re-run the exact Step 1 benchmark under identical load to verify primary gain and guardrail axes.
3. **Append-Only Experiment Ledger & Simplicity Criterion:** Record every attempt in the canonical 7-column ledger shared with `~/.gemini/config/skills/diagnosing-bugs/SKILL.md` (full 5-attempt multi-axis examples in [references/domain-playbooks-and-sensors.md](./references/domain-playbooks-and-sensors.md) §3):

```markdown
| Attempt | Zone | Hypothesis & Target (`file:line`) | Diff Summary | Baseline | Measured | Status: KEEP/REVERT |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `#1` | Zone 1 | Pool projectiles across loop (`entities.js:42`, `physics.js:118`) | Reuse pre-allocated pool instead of per-tick instantiation | `14.2 ms/tick, 96 MB` | `8.9 ms/tick (-37.3%), 54 MB (-43.8%)` | `KEEP` |
```

* **The Simplicity Criterion & Termination Cap (`GEMINI.md` Rule 13):**
  * Revert immediately (`REVERT`) any edit adding complexity for noise-level gain (`< 1%`) or regressing any guardrail axis beyond `< 1%` noise without Zone 2 approval.
  * Keep (`KEEP`) any edit simplifying code or deleting dead work/bloat at equal or better measured metrics (`>= 0%`).
  * Never stack a subsequent attempt on top of a reverted or unmeasured edit.
  * **3-Strike Sweet-Spot Circuit Breaker:** After 3 consecutive `REVERT` attempts (or once all profiled Zone 1 hotspots `>= 1%` are exhausted on the Pareto Frontier), halt edits immediately and deliver the **Zone 3 Sweet-Spot Report**.

---

## 6. Triggers and Invocations

* **Slash Commands & Axis Flags:**
  * `/sweetspot`, `/optimize`, `/sweetspot --all`, `/sweetspot --holistic` *(Holistic Default: 3-axis `Time + Memory + Disk`, auto-expanding to 4-axis with `Network` when network boundaries exist)*
  * `/sweetspot --time` (alias `--speed`), `/sweetspot --memory` (alias `--ram`), `/sweetspot --disk` (alias `--size`), `/sweetspot --net` (alias `--network`)
* **Natural Language Triggers:** *"sweetspot analizi yap"*, *"bu oyunu optimize et"*, *"bu yazılımı/projeyi optimize et"*, *"bunu yapıyı bozmadan hızlandır"*, *"performans optimizasyonu yap"*, *"kare hızını artır"*, *"daha hızlı açılsın"*, *"bellek kullanımını düşür"*, *"RAM optimizasyonu yap"*, *"disk alanını küçült"*, *"dosya/paket boyutunu küçült"*, *"ağ optimizasyonu yap"*, *"indirme ve yükleme boyutunu küçült"*, *"indirme/yükleme hızını optimize et"*, *"ağ gecikmesini (latency) düşür"*, *"bant genişliği optimizasyonu"*, *"optimize this game/app/project"*, *"optimize this for speed, memory, disk size, or network bandwidth/latency without breaking behavior"*.
