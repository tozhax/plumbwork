# Profile B — Bevy & Rust Game Engine Playbook (2D & 3D ECS)

For `~/.gemini/config/skills/game-engineering/SKILL.md`. Load this module when building Rust games with Bevy (or custom `wgpu`/Vulkan/SDL2/Raylib loops). Always co-load `~/.gemini/config/skills/rust-harden/SKILL.md` and `~/.gemini/config/skills/rust-harden/references/game-and-realtime.md` (plus `~/.gemini/config/templates/vulkan.SKILL.template.md` copied to `.agents/skills/vulkan/SKILL.md` when authoring custom Vulkan pipelines).

---

## 1. Deterministic ECS Scheduling & State Machines

* **`FixedUpdate` vs. `Update` Separation:** Put all simulation rules, movement, collision resolution, combat, and AI systems strictly in `FixedUpdate` (configured via `Time::<Fixed>::from_hz(60.0)`) with explicit `.chain()` or `SystemSet` ordering so system execution order never depends on thread scheduling.
* **Explicit Input Buffering:** Drain buffered player inputs (`Events` / `ButtonInput` latched into a `ResMut<InputBuffer>`) strictly inside `FixedUpdate` so high-refresh `Update` frames executing `0` fixed ticks never lose taps or double-trigger actions.
* **Closed State Machines (`States` / `SubStates`):** Model session lifecycle (`GamePhase::Title | Playing | Paused | GameOver`) and actor states with closed enums (`States` or component enums) and `in_state(...)` run conditions rather than boolean marker soup.
* **Seeded PRNG Resource (`GAME-1`):** Never call `rand::random()` or `rand::thread_rng()` in simulation systems. Store an explicit deterministic PRNG (`ResMut<SimRng>`, e.g., `StdRng::seed_from_u64` / `PCG`) in ECS resources and keep cosmetic VFX/audio randomness in a separate `ResMut<CosmeticRng>`.

---

## 2. Zero Per-Frame Allocation & Resource Cleanup

* **No Hot-Loop Allocations:** Reuse `Local<Vec<...>>` scratch buffers inside systems, avoid `.collect::<Vec<_>>()` per tick, and enforce hard pool ceilings (`ENTITY_POOL_CAP`) on spawned projectiles and particles.
* **Clean State Teardown (`OnExit`):** Tag session-scoped entities with a marker component (`#[derive(Component)] struct SessionEntity;`) and despawn all `SessionEntity` instances cleanly inside `OnExit(GamePhase::Playing)` / `reset_world` so `post_restart` matches `play_start` with zero leaked entities or stale timers.
* **Save / Replay Contract (`GAME-6`):** Persist replay/save payloads with an explicit integer `schema_version`, bounded deserialization ceilings (`rust-harden` `game-and-realtime.md`), and corrupt-file `.corrupt.<timestamp>` quarantine.

---

## 3. Headless `MinimalPlugins` Verification & Visual Capture

* **Fast Headless `1,000+`-Tick Tests:** Construct an isolated `App::new()` with `MinimalPlugins` + `StatesPlugin` + deterministic `TimeUpdateStrategy::ManualDuration(Duration::from_secs_f64(1.0 / 60.0))` to step `1,000+` ticks synchronously in `cargo test` with zero GPU window, asserting zero `NaN`/`Infinity`, arena bounds, entity pool ceiling, legal/illegal state transitions, and bit-identical replay hashes across runs.
* **Visual Capture & Hitbox Overlay:** Expose a debug gizmo system (`Gizmos::rect_2d` / `Gizmos::cuboid`) toggled by `DebugOverlay(bool)` and capture scenario PNGs (`Screenshot::primary_window()` or headless render target readback) + `telemetry.json`, then run `game_capture.py evaluate` and inspect `contact_sheet.png` via `game-visual-auditor`.

---

## 4. Bevy / Rust Verification Gate Sequence

1. `cargo check --all-targets` and `cargo clippy --all-targets -- -D warnings`.
2. `cargo test` (headless `MinimalPlugins` `1,000+`-tick invariant, replay parity, and level-solvability tests).
3. `python3 ~/.gemini/config/skills/game-engineering/scripts/check_game_hygiene.py src/ --profile bevy --manifest assets/manifest.json`.
4. `game_capture.py evaluate` + `game-visual-auditor` on `contact_sheet.png`.
