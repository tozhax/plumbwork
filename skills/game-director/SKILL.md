---
name: game-director
description: >-
  Game pre-production director and GAME_SPEC.md author. Runs a game-native design interview (core loop, controls/feel,
  art direction, audio, engine choice, vertical slice V1, capture scenarios) before coding. Invoke with /game-director
  or on "oyun tasarla", "oyun konsepti", "GDD", "GAME_SPEC". Not for SaaS/backend specs (use 'deep-grill').
---

# Game Director — Pre-Production & `GAME_SPEC.md` Contract

Starting a game directly from a vague prompt ("build a roguelike") produces generic programmer-art rectangles, drifting mechanics, and unverified feel. This skill replaces SaaS-focused `deep-grill` lenses (auth, payments, database migrations) with a focused **game-native pre-production pass** whose single output is a testable project-root `GAME_SPEC.md` (derived from `~/.gemini/config/templates/GAME_SPEC.template.md`).

`GAME_SPEC.md` serves as the **Single Source of Truth** shared by `game-engineering` (simulation & engine code), `art-pipeline.md` (2D/3D/audio asset production), `game_capture.py` (visual scenario capture), and `game-visual-auditor` (rendered visual audit).

---

## 1. Interview Pacing & Scope Discipline

* **Existing Repo First:** Before asking questions, inspect any existing `GAME_SPEC.md`, `GAME.md`, `DESIGN.md`, `project.godot`, `ProjectSettings/`, `Cargo.toml`, or `package.json`. Answer already-settled branches from repo facts and cite their paths.
* **Frontier-Batch Round (Default):** Group `1–4` mutually independent unresolved design choices into one concise `ask_question` batch (`2–3` concrete options each, `(Recommended)` listed first). Keep plain product/game language — ask what the player sees, feels, and does, not internal class hierarchies.
* **Explicit Scope Parking:** Lock a narrow playable **Vertical Slice (V1)** (for example: 1 arena/level, 2 enemy archetypes, 1 complete `Title -> Play -> Win/GameOver -> Restart` loop) and explicitly park extra biomes, multiplayer, cosmetics, and meta-progression under **Parked for V2**. Never invent silent assumptions; tag undecided items `[NEEDS CLARIFICATION: ...]`.
* **Lightweight Fast-Path (Single-Screen Arcade & Small Prototypes):** Aligned with `GEMINI.md` §3 Greenfield Routing, reserve the full 7-lens interview for multi-screen, multi-system, or complex builds. For single-screen arcade games, game-jam prototypes, or tightly scoped `< 3` screen builds where heavy pre-production adds ceremony without clarity, either skip `/game-director` and build directly under `~/.gemini/config/skills/game-engineering/SKILL.md` or emit a **1-page mini-spec** (Core Loop, Controls/Feel Constants, Palette, Engine, and `3` `AC`s split `[AUTOMATED]` vs. `[HUMAN-EYES]`). When evaluating whether full pre-production improves a given genre, prefer an optional post-implementation blinded A/B human playtest comparison over guesswork.

---

## 2. The Seven Game Pre-Production Lenses (In Order)

Resolve these seven lenses before writing `GAME_SPEC.md`:

1. **Core 30-Second Loop & Player Fantasy:** What exact action does the player repeat every `10–30 s`, what risk/reward tension drives choices, and what concrete win/loss condition ends a run?
2. **Perspective, Controls & Feel Targets:** 2D (`top-down`, `side-view`, `isometric`) vs. 3D (`first-person`, `third-person`, `tactical`); snappy arcade vs. weighty tactical feel; control scheme (keyboard/mouse/gamepad/touch), fixed tick rate (`60 Hz` default), coyote time, input buffer, and hit-stop expectations.
3. **Visual Art Direction & Readability:** Visual archetype (`pixel art`, `crisp vector`, `low-poly 3D`, `stylized PBR`), cohesive `5–7` color semantic palette (background depth, player focal hue, hazard hue, collectible hue, diegetic HUD scrim — forbidding raw `#FF0000`/`#00FF00`/`#0000FF`), silhouette contrast for colorblind legibility, camera framing, and `>= 85%` viewport playfield ownership.
4. **Audio Identity:** Synthesized procedural SFX (WebAudio / DSP) vs. external mastered stems (`media-studio` `media_qc.py` `--game-sfx`, `--check-loop`, `--ogg-codec vorbis`), Sony ASWG-R001 recorded gameplay mix targets (`-24.0 LUFS` desktop/console, `-18.0 LUFS` mobile/portable, `±2.0 LU`, True Peak `<= -1.0 dBTP`), mix priority (combat feedback > UI cues > ambient music), and mute/reduced-motion controls.
5. **Hybrid Engine & Execution Profile:** Select one concrete target before coding:
   * **Profile A (Web):** HTML5 `<canvas>` 2D, PixiJS, Phaser 4 (or legacy Phaser 3), or Three.js / WebGPU (`~/.gemini/config/skills/game-engineering/references/web-2d-3d.md`).
   * **Profile B (Native / 3D):** Godot 4 (`~/.gemini/config/skills/game-engineering/references/godot4.md`), Unity (`~/.gemini/config/skills/game-engineering/references/unity.md`), or Bevy/Rust (`~/.gemini/config/skills/game-engineering/references/bevy-rust.md` + `~/.gemini/config/skills/rust-harden/SKILL.md`).
6. **Asset Strategy & Manifest Contract:** Procedural/vector vs. `image-generator` (2D anchor-first sprite sheets/tilesets) vs. `blender` MCP (3D GLB meshes) vs. imported packs. Map logical IDs (`player_idle`, `sfx_hit`, `level_01`) into `<project>/assets/manifest.json` so placeholder geometry swaps to final art with zero simulation edits.
7. **Verification, Visual Capture & Invariant Bounds (`AC-1..N`):** Split acceptance criteria explicitly into **`[AUTOMATED]`** vs. **`[HUMAN-EYES]`** checks (recording `"Not yet playtested by a human"` until human review) and define:
   * **Invariant Envelopes (Rule 9 Safe) & 5 Playability Probes:** Behavioral ranges that survive feel tuning (for example: `jumpHeight >= 2.0 * playerHeight`, every level goal reachable via BFS/A* from spawn, `p95 frame_time <= 16.67 ms`, deterministic replay hash parity, plus score reachability, idle-loss threat, zero-input win impossibility, fast-vs-delayed bot separation, and zero silent deadlock).
   * **Visual Capture Scenarios:** Exact scenarios for `game_capture.py` (`title`, `play_start`, multi-frame `mid_action` burst strips, `hitbox_overlay`, `impact_-1/0/+2`, `gameover` with `expect_terminal_mode: true`, `post_restart`, and Godot `--mode movie` keyframes) inspected by `game-visual-auditor`.

---

## 3. Deliverable & Handoff to `game-engineering`

1. Write project-root `GAME_SPEC.md` following `~/.gemini/config/templates/GAME_SPEC.template.md` with zero vague adjectives ("fun", "fast", "smooth" -> concrete tick counts, speeds, contrast ratios, and `ms` frame budgets).
2. Confirm V1 scope and `AC-1..N` with the operator (or proceed directly if all decisions were explicitly answered in the user prompt).
3. Hand off immediately to `~/.gemini/config/skills/game-engineering/SKILL.md` loading ONLY the selected engine reference (`web-2d-3d.md`, `godot4.md`, `unity.md`, or `bevy-rust.md`), `art-pipeline.md` (when external/Blender/2D assets are scoped), and `game-feel-and-level.md`.
