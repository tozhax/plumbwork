---
name: game-engineering
description: >-
  Deterministic fixed-timestep game loop architecture, entity state machines, zero per-frame allocation, seeded
  procedural generation, and game feel ("juice") for 2D/3D web, canvas, and engine games. Invoke with /game-engineering
  or on "oyun geliştir", "oyun motoru", "game loop", "game prototype", "oyun prototipi", "canvas oyun", "fizik
  döngüsü". Not for non-game single-file UX prototypes (use 'vibecoder') or non-game profiling (use 'sweetspot').
---

# Game Engineering & Real-Time Interactive Simulation Discipline

> **Upstream Attribution (MIT):** Cross-engine behavioral equivalence and replay verification patterns adapted from [erkamyaman/rea-games](https://github.com/erkamyaman/rea-games) (`v1.2.1`, MIT License, Copyright (c) 2026 Erkam Yaman), integrated into Plumbwork's deterministic game-engineering workflow. Full license notices ship in `THIRD_PARTY_NOTICES.md`.

Standard web CRUD habits break real-time games. Coupling physics to display refresh rates, allocating objects inside 60–120 Hz loops, scattering boolean flags (`isJumping && !isDead && isDashing`) across update handlers, leaking GPU/audio handles on scene transitions, and wrapping game HUDs in SaaS admin cards produce jittery, buggy prototypes. This skill enforces deterministic simulation architecture across two execution profiles, compile-time entity safety, asset verification, and tactile game feel ("juice").

### Execution Profiles & Progressive Reference Routing (Select Before Implementation)
* **Pre-Production Contract (`GAME_SPEC.md`):** For multi-screen or complex new games and major mechanics expansions without a locked spec, run `~/.gemini/config/skills/game-director/SKILL.md` first to lock `GAME_SPEC.md` (core 30s loop, feel constants, palette tokens, `<project>/assets/manifest.json`, capture scenarios, V1/V2 scope). Single-screen arcade or small prototypes may take `game-director`'s **Lightweight Fast-Path** (starting directly in `game-engineering` or writing a 1-page mini-spec).
* **Profile A — Web / `<canvas>` / WebGL / WebGPU:** Browser single-page apps, modular TypeScript games, or single-file HTML game prototypes (including legacy pre-ADR-0021 promoted builds). Load [web-2d-3d.md](./references/web-2d-3d.md). Enforces fixed-step `requestAnimationFrame` accumulators, `globalThis.__stepTick`, `globalThis.__gameDebugState`, `globalThis.__setDebugOverlay`, DOM/canvas separation, offline display fonts, and `check_ui_slop.py --mode game` on HTML/JSX/TSX/CSS layers.
* **Profile B — 3D & Native / Compiled Game Engines (Godot, Unity, Unreal, Bevy, SDL2/Raylib):** Load ONLY the active engine playbook: [godot4.md](./references/godot4.md), [unity.md](./references/unity.md), or [bevy-rust.md](./references/bevy-rust.md). Map simulation determinism onto the engine's fixed tick hook (`_physics_process`, `FixedUpdate`, `FixedUpdate` schedule in Bevy, or explicit sub-stepping) while keeping core rules/math pure so headless simulation tests run without spawning a GPU window. HTML-only `check_ui_slop.py` does **not** scan native engine scripts (`.gd`, `.cs`, `.cpp`, `.rs`); run `check_game_hygiene.py` and verify engine UI legibility, input remapping, and explicit GPU/native resource disposal (`queue_free`, `Destroy`/`Dispose`, manual mesh/texture/shader/audio-buffer release on scene unload) directly in engine gates.
* **On-Demand Production Modules:** Load [art-pipeline.md](./references/art-pipeline.md) when orchestrating `blender` MCP, `image-generator`, or `media-studio` assets behind `<project>/assets/manifest.json`, and [game-feel-and-level.md](./references/game-feel-and-level.md) for juice recipes, Rule 9 invariant-envelope testing, level solvability graphs, and Monte Carlo economy balancing.

---

## 1. Fixed-Timestep Simulation, Input Buffering & Render Decoupling

Never advance physics, movement, cooldowns, or AI directly by variable frame delta (`requestAnimationFrame` delta or unguarded engine frame time) without an accumulator. Variable frame steps make collision tunneling and jump heights depend on monitor refresh rate (60 Hz vs. 144 Hz) and tab-switch lag spikes.

### Required Architecture
1. **Fixed Simulation Tick (`update(dt)`):** Advance all game rules, physics, collisions, and AI in discrete fixed steps (for example, `FIXED_DT = 1 / 60` seconds = `16.6667 ms`).
2. **Clamped Frame Accumulator:** Clamp incoming frame deltas (for example, `Math.min(frameDelta, 0.25)`) before accumulating so background tab pauses never trigger a spiral-of-death freeze.
3. **Pure Render Pass (`render(alpha)`):** Rendering reads world state and interpolates visual positions using `alpha = accumulator / FIXED_DT`. Rendering must never mutate simulation state, decrement timers, or resolve collisions.
4. **Headless Step Seam (`stepTick(state, input)`):** Expose the fixed tick function (and alias `globalThis.__stepTick = globalThis.stepTick = stepTick` in browser/single-file HTML builds) so tests can run 1,000+ ticks synchronously in milliseconds without a browser, DOM, or GPU context.
5. **Input Buffering, High-Refresh Queuing & Shortcut Hygiene:** Enqueue every key/click/pointer event in order across render frames (including high-refresh `>= 75 Hz` frames that execute `0` simulation steps, never overwriting a single frame boolean) and drain the queue strictly inside `readInput` / `stepTick`, latching transient player actions (jump, dodge, attack, parry) inside fixed-duration tick buffers (for example, `5–7` ticks of jump coyote time and `4–6` ticks of pre-land input buffering). Never allow variable frame rate spikes to drop buffered actions or grant double triggers; in browser games, scope `preventDefault()` strictly to gameplay keys without swallowing `Ctrl`/`Cmd`/`Alt` browser shortcuts, and announce critical game state transitions (`gameover`, score/turn changes) for screen readers where web UI overlays exist.

### Architectural Seam Carve-Out (Efficiency Ladder Rung 7)
Single-call-site phase functions inside the hot loop (`readInput`, `stepPhysics`, `resolveCollisions`, `evaluateAi`, `stepCombat`, `renderWorld`, `renderHud`) are **architectural verification seams**, not speculative abstraction bloat. Do **not** inline them into a monolithic 800-line `tick()` function under `~/.gemini/config/skills/harness/SKILL.md` Efficiency Ladder Rung 7.

---

## 2. Hot-Path Memory & Frame-Budget Discipline (`16.6 ms` at 60 FPS)

Inside `update(dt)`, `render(alpha)`, and collision broad/narrow phases:

* **Zero Per-Frame Heap Allocation:** Do not allocate new arrays (`.map()`, `.filter()`, spread `[...entities]`), temporary vector objects (`new Vec2()`), closures, or DOM nodes inside per-frame loops. Mutate pre-allocated scratch vectors or iterate index-based over contiguous arrays/typed buffers.
* **Object Pooling for Transient Entities:** Projectiles, particles, floating damage numbers, and hit sparks must use fixed-capacity ring buffers or object pools (`acquire()` / `release()`), never per-shot instantiation and garbage collection.
* **DOM vs. Canvas Boundary (Profile A) & GPU/Native Disposal (Profile B):** Under Profile A, keep 60 Hz visual updates inside `<canvas>` / WebGL layers and bridge to DOM HUD overlays only on discrete state transitions (score change, inventory toggle, wave clear, game over). Under both profiles—especially Profile B (`WebGL`/`WebGPU` buffers, shaders, textures, native scenes, or audio voices)—keep total frame compute + draw submission within the `16.67 ms` (`60 FPS`) frame budget, explicitly release/dispose allocated GPU, physics, and audio resources on level unload or entity pool teardown, cap active shaders/render passes, and maintain Profile B text/UI legibility floors (`>= 4.5:1` contrast, `>= 14px` UI baseline).
* **Asset Preload & Initialization Gate:** Never block mid-gameplay ticks on lazy image/mesh decoding or audio fetching. Preload, decode, and verify all external assets in an explicit loading state before transitioning into the active play loop, exposing a bounded retry path (`<= 3` decode/fetch retries before entering an explicit terminal error state).

---

## 3. Entity State Machines & Mistake-Proofing (`~/.gemini/config/skills/harness/references/mistake-proofing.md`)

Boolean flag soup (`isGrounded`, `isDashing`, `isAttacking`, `isStunned`, `isDead`) creates $2^N$ implicit states where illegal combinations (attacking while dead, dashing while stunned) inevitably occur.

* **Discriminated State Unions:** Represent entity lifecycle and action states as explicit closed unions or state tables (`type ActorState = { kind: "idle" } | { kind: "dash"; remainingTicks: number } | { kind: "stunned"; recoveryTicks: number } | { kind: "dead" }`).
* **Exhaustive Transition Table:** Centralize state transitions in a single pure transition function (`transitionActor(state, event)`). Every state transition must explicitly define which events are legal and which are ignored.
* **Branded Coordinate & Unit Types:** When mixing coordinate spaces, distinguish `WorldPos`, `ScreenPos`, and `TileCoord` (or `Seconds` vs. `Ticks`) so passing tile indices into pixel-space collision functions is prevented or immediately announced.

---

## 4. Seeded Determinism & Economy Balance

Unseeded `Math.random()` makes procedural maps, loot drops, and enemy spawns impossible to reproduce when a bug occurs on tick 4,200.

* **Explicit Seeded PRNG:** Route all gameplay randomness (map generation, spawn tables, critical hit rolls, AI tie-breaking) through an explicit seeded pseudo-random number generator (`mulberry32`, `sfc32`, or `PCG`) stored in the simulation state (`state.rngSeed`).
* **Reproducible Replay & Save Schema Contract:** Given `(initialSeed, frameInputLog)`, running `stepTick` for $N$ ticks must produce bit-identical entity states, scores, and health values across runs. Persist every saved game or replay payload with an explicit integer `schemaVersion` field plus a deterministic migration or explicit corrupt/incompatible quarantine handler (rotating corrupted files non-destructively to `.corrupt.<timestamp>` before resetting or surface-prompting recovery) before deserializing into world state.
* **Closed-Form Economy Bounds:** Express damage, XP curves, wave scaling, and resource costs as named table constants or pure functions (`xpForLevel(level)`, `enemyHpForWave(wave)`), never magic numbers buried inside collision branches.

---

## 5. Game Feel ("Juice") & `MODE: GAME & INTERACTIVE` Vitality

A mechanically working game still feels like AI programmer art if inputs have no physical weight and the HUD looks like a SaaS dashboard. Apply `DESIGN.md` §2.1 (`MODE: GAME & INTERACTIVE`), `~/.gemini/config/skills/ui-refinery/SKILL.md` (`Game & Interactive Canvas Vitality`), and the following rules:

1. **Viewport Budget (`>= 85%` Canvas):** The interactive playfield owns at least 85% of the viewport. Never wrap a `<canvas>` inside a padded marketing page with a 3-card feature grid below it unless explicitly requested.
2. **Diegetic HUD Over SaaS Cards:** Anchor HUD indicators (health, ammo, score, minimap, cooldowns) to screen edges (`8px–16px` safe inset) using translucent dark plates (`var(--surface-hud-scrim)`, defined as `--surface-hud-scrim: rgba(10, 14, 23, 0.78)` in `DESIGN.md` §3), crisp `1px` specular borders, or angled/chamfered bars. Never use white SaaS `.card` boxes or `Inter` admin tables over the playfield.
3. **Cohesive Palette Over Raw Primaries (`UI-4`):** Never render entities or bars with uncalibrated RGB/CMY hex primaries (`#FF0000`, `#00FF00`, `#0000FF`, `#FFFF00`, `#FF00FF`, `#00FFFF`). Define a cohesive 5–7 color world palette (background depth layers, player focal hue, hazard hue, collectible hue, neutral structure) with distinct luminance AND shape silhouettes so colorblind players can read every threat by silhouette alone.
4. **Input Feedback Triad:** Every primary player action (jump, fire, hit, dash, collect, take damage) must trigger at least **two** synchronous feedback channels:
   * **Visual:** `80ms–140ms` transform/squash-stretch tween, 2–4 frame hit-flash, directional knockback impulse, or pooled particle burst.
   * **Spatial / Camera:** Decaying trauma-based screen shake (bounded amplitude, immediately disabled when `prefers-reduced-motion: reduce` is active) or brief hit-stop (`2–4` simulation freeze frames on heavy impact).
   * **Audio / Tactile Cue & External Asset Co-Load:** Synthesized WebAudio procedural SFX (`OscillatorNode` / noise burst envelope with a visible mute button) suffices for inline prototypes; whenever the game ships external audio clips, looping music stems, spritesheets, pixel art, textures, or cutscenes, **co-load** `~/.gemini/config/skills/media-studio/SKILL.md` and pass `media_qc.py` (`--game-sfx`, `--ogg-codec vorbis|opus`, `--check-loop`, `--pixel-art`, `--sprite-atlas`) before delivery.

---

## 6. Headless Verification, Visual Capture & Delivery Gate

Before declaring any game or interactive simulation task complete, run the verification checks below (plus check 7 for cross-engine ports and remakes):

1. **Headless Tick Invariant Test (`1,000+` Ticks — Rule 9 Envelope Discipline) & 5 Universal Playability Probes:** Write behavioral envelope tests ([game-feel-and-level.md](./references/game-feel-and-level.md) §2–§3 — avoiding brittle literal floats that break during balance tuning) stepping `1,000+` ticks across seeded scenarios (`idle`, `continuous movement`, `combat/collision saturation`, `boundary edges`) and asserting:
   * Zero `NaN` or `Infinity` values in any entity position, velocity, health, or score field.
   * All bounded entities remain within legal world/arena bounds (no collision tunneling out of bounds) and every level passes reachability (`spawn -> goal`).
   * Deterministic replay: running the same seed and input sequence twice yields identical state snapshots, and `resetWorld()` leaves zero leaked post-restart state.
   * Pool/entity cap holds: active entity count never exceeds the configured pool ceiling.
   * **5 Universal Playability Probes ([game-feel-and-level.md](./references/game-feel-and-level.md) §3):** score/progression reachability, idle-loss threat, zero-input win impossibility, fast-vs-delayed bot separation, and zero silent deadlock.
2. **State Machine Transition Coverage:** Verify every legal transition and confirm illegal transitions (for example, moving or attacking while in `"dead"` or `"gameover"` state) are rejected.
3. **Multi-Engine Hygiene & Structural UI Slop Gate:** Run `check_game_hygiene.py` across Profile A and B code, Godot `.tscn`/`.tres` scenes, and `<project>/assets/manifest.json` (`0` blocking `GAME-1`/`GAME-2`/`GAME-4`/`GAME-5`/`GAME-8` findings), and run `check_ui_slop.py --mode game` on HTML/JSX/TSX/CSS overlays (`0` `UI-1`–`UI-10` and `UI-11`–`UI-14` blocking findings):
   ```bash
   python3 ~/.gemini/config/skills/game-engineering/scripts/check_game_hygiene.py <paths> --profile auto
   plumb-guard ui-slop <web_paths> --mode game
   ```
4. **Iterative Play-Observe-Act Visual Capture & `game-visual-auditor` Gate:** Do not rely on blind single-frame snapshots. Under Profile A, drive `game_capture.py capture-web` iteratively with short declarative `--scenarios` JSON (`actions` for keyboard/mouse/drag/wheel/tap, Python-only `wait_until`/`assert_state` over `__gameDebugState()`, `expect_terminal_mode: true` on `gameover`, and multi-frame `burst_frames` strips), inspect the rendered Contact Sheet and `--json` evaluation report (honoring `software_renderer: true` / `unmeasured_software_renderer`), and issue follow-up action scenarios until the build is played end-to-end; under Profile B (Godot 4), pair `capture-godot --mode smoke --allow-empty-smoke` (or custom game-emitted scenarios) with `--mode movie` (`--write-movie` keyframes + `frame.wav`). Then dispatch strictly read-only `game-visual-auditor` (`0 CRITICAL`/`HIGH` findings):
   ```bash
   python3 ~/.gemini/config/skills/game-engineering/scripts/game_capture.py evaluate \
     --telemetry .capture/telemetry.json --frames-dir .capture/frames --sheet-out .capture/contact_sheet.png --json
   ```
5. **Honest Playtest Evidence & 4-Bucket Human Feedback Triage:**
   * Tag every gameplay/visual delivery claim explicitly as `[OBSERVED]` (backed by capture frame, telemetry, or passing probe) or `[UNVERIFIED: <reason>]`; never claim a build "plays well" without runtime evidence and **never emit AI numerical "fun scores"** (for example `"Fun: 8/10"`).
   * Split `GAME_SPEC.md` acceptance criteria into `[AUTOMATED]` vs. `[HUMAN-EYES]`, and always include the explicit verification-gap line **`Not yet playtested by a human`** until a human actually plays the build.
   * Route subjective human playtest feedback into four buckets before editing: **`Bug`** (broken invariant/crash/desync -> fix code), **`Tuning`** (feel/curve constant in `GAME_SPEC.md` -> adjust constants), **`Design`** (core loop/mechanic shift -> confirm scope with operator), or **`Unactionable`** (vague preference -> ask for a concrete example/moment).
6. **Type, Lint, Asset QC & Test Suite:** Pass the project's standard typecheck, lint, `media_qc.py` external asset checks (when applicable), and unit/headless simulation test gates with zero errors (`~/.gemini/config/skills/harness/SKILL.md` §3B).
   * **Single-File HTML Game Prototype Carve-Out:** When building a single-file HTML game prototype under Profile A, execute the `1,000+` tick invariant and state-transition checks via an ephemeral CLI one-liner or `<appDataDir>/brain/<conversation-id>/scratch/` probe against `globalThis.__stepTick` / `globalThis.stepTick` and run `check_game_hygiene.py` + `check_ui_slop.py --mode game` without creating persisted unit test files or requiring multi-file `harness` §3B test suites.
7. **Cross-Engine Behavioral Equivalence (`rea-games` `v1.2.1` Protocol — Ports & Remakes):** When porting or recreating an existing game across engines or languages (co-loaded with `~/.gemini/config/skills/renew/SKILL.md` when modernizing legacy runtimes):
   * Pin rules, fixed tick rate, state transitions, and RNG draw order in a project-local `GAME.md` specification before porting.
   * Drive reference and target builds from an **external non-mutating harness** across `>= 1,000` ticks with a deterministic **fake clock (`dt`)** and a **recorded gameplay RNG draw tape** (raising fail-fast `RngTapeMismatch` with tick and draw index on draw-count or tape-exhaustion divergence), isolating particles, screenshake, and audio pitch variation onto a **separate cosmetic RNG stream** so visual polish never breaks simulation parity. Stage golden recordings atomically into a temporary directory before swapping in (refusing mixed `.json` and `.json.gz` leftovers for the same case), run external port runners in dedicated process groups so child helpers terminate cleanly on timeout/abort, and preserve the original load error if cleanup fails.
   * For opaque-state builds where internal memory cannot be read directly, record normalized **draw-call traces** (sprite/mesh IDs, coordinates quantized to `<= 0.5 px` or `<= 1e-3` world units, transforms, HUD counters) as the behavioral oracle.
   * Evaluate equivalence with **parsed structural diffs** (tolerating only documented `<= 1e-6` float deltas, never brittle raw text matching — noting cross-runtime `Math.sin`/`Math.cos` `1 ULP` divergence between Node.js and Chrome/V8 requires a shared deterministic trig implementation or documented tolerance on trig-heavy ports) and run **3 planted-mutation checks** (deliberately breaking physics/collision, scoring/state transitions, and RNG/timer stepping) to confirm the parity suite catches regressions before trusting green.

---

## 7. Clean-Room Reference Extraction (`rea` Bridge) & Brownfield Modification Workflow

* **Clean-Room Behavior & Timing Reference (`reverse-engineer-anything` / `rea_rea`):** When analyzing an existing game binary, packaged archive (`.apk`, `.asar`, `.pak`, WebAssembly/JavaScript bundle), or binary save format to reconstruct deterministic mechanics or inspect timing/UI behavior, **co-load** `reverse-engineer-anything` (routing shipped artifact analysis through the `rea_rea` Model Context Protocol (`MCP`) tools such as `open_binary`, `inspect_artifact`, `analyze_javascript_application`, or `inspect_wasm_artifact`) strictly for **clean-room behavioral specification**, never copyright-protected asset redistribution. Pair extracted or recreated external game assets with `~/.gemini/config/skills/media-studio/SKILL.md` (`media_qc.py`).
* **Brownfield Game Modification Triage (`GEMINI.md` Rule 18 Surgical Scope):** Do not apply greenfield templates or rewrite whole scenes in an existing game repository. Route brownfield tasks cleanly by signal:
  * **Broken physics, state desync, softlock, or crash** -> `~/.gemini/config/skills/diagnosing-bugs/SKILL.md` (capture a deterministic `(initialSeed, frameInputLog)` reproducer first).
  * **Frame-time spikes, Garbage Collection (`GC`) stalls, shader/draw-call overhead, asset bundle bloat, or multiplayer netcode latency in a working game** -> `~/.gemini/config/skills/sweetspot/SKILL.md` (`--time`, `--memory`, `--disk`, `--net` with real frame/heap benchmarks).
  * **15+ year obsolete runtime/Flash/encoding revival or full cross-engine remake** -> `~/.gemini/config/skills/renew/SKILL.md` paired with `game-engineering` (`renew` classic-game rules).
