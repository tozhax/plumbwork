# Profile B — Godot 4 Engine Playbook (2D & 3D)

For `~/.gemini/config/skills/game-engineering/SKILL.md`. Load this module when authoring or modifying Godot 4 projects (`.gd`, `.tscn`, `.tres`, `.gdshader`, `project.godot`).

---

## 1. Simulation Determinism & Strict GDScript Discipline

* **Strict Static Typing:** Annotate every variable, parameter, and return type (`var speed: float = 260.0`, `func step_tick(dt: float) -> void:`) and enable typed warnings in `project.godot` so type mismatches fail early instead of throwing runtime `Nil` errors.
* **`_physics_process` vs. `_process` Boundary (`GAME-2`):** Run all physics, `move_and_slide()`, `apply_impulse()`, hit detection, cooldown ticks, and AI strictly inside `_physics_process(delta)` (configured at fixed `physics/common/physics_ticks_per_second=60`). Reserve `_process(delta)` solely for visual interpolation, camera smoothing, and cosmetic animation.
* **Seeded `RandomNumberGenerator` (`GAME-1`):** Never call global `randf()`, `randi()`, or `randf_range()` for gameplay logic. Instantiate an explicit `var rng := RandomNumberGenerator.new(); rng.seed = state.rng_seed` for simulation state and a separate `cosmetic_rng` for particles/pitch jitter.
* **Pure Simulation Core for Headless Tests:** Separate pure rules/economy/state-machine math (`RefCounted` scripts with zero `SceneTree` dependency) from `Node2D`/`Node3D` adapters so deterministic `1,000+`-tick tests run rapidly under `godot --headless`.

---

## 2. Text-First Scene Authoring (`.tscn` / `.tres`) & Resource Hygiene

* **Deterministic Scene Files & `GAME-8` Static Integrity:** Prefer clean, human-readable `.tscn` / `.tres` text formats (avoid opaque binary `.scn` / `.res`) with explicit `res://` `ext_resource` paths matching `<project>/assets/manifest.json`. Gate every scene edit with `check_game_hygiene.py --profile godot` (`GAME-8` blocks duplicate `[ext_resource]`/`[sub_resource]` IDs, dangling `ExtResource(...)`/`SubResource(...)` refs, and missing, non-`res://`, or escaping `path=` links before launching Godot).
* **Pooling Over Runtime `load()` / `instantiate()` (`GAME-3`):** Preload packed scenes (`const BULLET_SCENE := preload(...)`) and recycle transient projectiles, particles, and floating numbers through a pre-allocated ring pool (`visible = false`, `set_physics_process(false)` on release) rather than calling `load()` or `instantiate()`/`queue_free()` every frame.
* **Audio Bus & Voice Pooling:** Route SFX and music through named Audio Buses (`Master`, `SFX`, `Music`) with a fixed pool of `AudioStreamPlayer` / `AudioStreamPlayer2D` nodes and OGG Vorbis loops mastered via `media_qc.py master-audio --ogg-codec vorbis --target-lufs -26.0 --trim-loop` (desktop `-26.0` / mobile `-20.0`, aligned with Sony ASWG-R001 `-24.0`/`-18.0 LUFS` mix targets) and verified via `media_qc.py check --target-lufs -26.0 --lufs-tolerance 2.0 --check-loop`.
* **Signal & Teardown Hygiene:** Disconnect dynamic signals or rely on `CONNECT_ONE_SHOT` / `Node` ownership so scene reloads (`get_tree().reload_current_scene()` or custom `reset_world()`) leak zero orphan nodes (`Performance.get_monitor(Performance.OBJECT_ORPHAN_NODE_COUNT) == 0`).

---

## 3. Debug Hitbox Overlay, `capture-godot` Modes & Optional Runtime Bridge

* Expose a deterministic debug toggle (`--debug-hitboxes` CLI arg or `F3` / `DebugOverlay` CanvasLayer) drawing exact `CollisionShape2D`/`CollisionShape3D` bounds alongside rendered sprites/meshes.
* **`--mode smoke` vs. `--mode movie` (`game_capture.py capture-godot`):**
  * **`--mode smoke` (default):** Runs `godot4 --headless` (dummy renderer — zero visual frames rendered) for fast CI parse/script/orphan verification (`--allow-empty-smoke` or `--require-scenarios ""` when no custom game-emitted telemetry scenarios are written, or default 5-scenario gate when the game emits `telemetry.json`).
  * **`--mode movie` (visual capture):** Launches Godot **without** `--headless` using `--write-movie <out>/movie/frame.png --fixed-fps <fps> --quit-after <frames> --disable-vsync` (auto-wrapping with `xvfb-run -a` on displayless Linux or explicit `--use-xvfb`), samples up to `--max-movie-frames` evenly spaced PNGs into `contact_sheet.png`, fails loudly with `HIGH emptyMovieCapture` on 0 frames (add `--expect-motion` to fail `frozenFrame` on static sequences), and records companion `movie/frame.wav` (`audio_capture_wav`) so you can verify the recorded gameplay audio mix against Sony ASWG-R001 (`media_qc.py check .capture/movie/frame.wav --target-lufs -24.0 --lufs-tolerance 2.0`).
  ```bash
  python3 ~/.gemini/config/skills/game-engineering/scripts/game_capture.py capture-godot \
    --project . --out-dir .capture --mode movie --fps 60 --frames 180 --max-movie-frames 6 --json
  ```
* Custom multi-scenario projects may also export named PNGs (`title`, `play_start`, `mid_action`, `hitbox_overlay`, `gameover`, `post_restart`) via `get_viewport().get_texture().get_image().save_png(...)` alongside `telemetry.json`, then run `game_capture.py evaluate` and inspect `.capture/contact_sheet.png` via `game-visual-auditor`.
* **Optional Live Runtime Bridge (Non-Mandatory):** Plumbwork requires zero external Godot plugins, but for deep interactive play-observe-act inside a running Godot 4 instance, operators may optionally pair an external MIT-licensed Godot runtime bridge server (TCP/MCP input + live scene inspection) alongside `capture-godot --mode movie`.

---

## 4. Godot 4 Vertical Slice Starter Blueprint

```text
<project>/
├── GAME_SPEC.md
├── project.godot                # Fixed 60 Hz physics tick, typed GDScript warnings
├── assets/manifest.json
├── core/
│   ├── sim_state.gd             # Pure RefCounted simulation state, seeded RNG, closed enum states
│   ├── sim_rules.gd             # Pure step_tick(state, input) + economy curves (headless testable)
│   └── object_pool.gd           # Fixed-capacity node pool
├── scenes/
│   ├── main.tscn                # Session state manager (Title / Play / Pause / GameOver)
│   ├── world.tscn               # Playfield + Camera2D/3D trauma controller + DebugHitboxLayer
│   └── hud.tscn                 # Diegetic edge HUD (`>= 4.5:1` contrast, mute + reduced-motion)
└── tests/
    └── test_sim_invariants.gd   # Headless 1,000+ tick determinism, orphan=0, level solvability
```

## 5. Godot 4 Verification Gate Sequence

1. Headless parse + smoke check: `godot4 --headless --path . --quit-after 120` (`0` `SCRIPT ERROR` / `ERROR` lines, `0` orphan nodes).
2. Headless simulation tests (`gdUnit4` / `GUT` or `--script tests/test_sim_invariants.gd`).
3. `python3 ~/.gemini/config/skills/game-engineering/scripts/check_game_hygiene.py . --profile godot --manifest assets/manifest.json` (`0` `GAME-1`/`GAME-2`/`GAME-4`/`GAME-5`/`GAME-8` findings).
4. `game_capture.py capture-godot --mode smoke --allow-empty-smoke` (bare CI parse/orphan check) + `--mode movie` (using distinct `--out-dir` paths or running `smoke` before `movie`; or `evaluate`) -> inspect `contact_sheet.png` + `--json` evaluation output via `game-visual-auditor` and verify `movie/frame.wav` audio mix via `media_qc.py` when audio is present.
