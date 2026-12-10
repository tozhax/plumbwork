# GAME_SPEC — <Game Title>

> Single Source of Truth for simulation rules, game feel numbers, visual/audio art direction, `<project>/assets/manifest.json`, visual capture scenarios (`game_capture.py`), and `game-visual-auditor` verification.

## 1. Execution Profile & Technical Budget
- **Engine / Target:** `<Web Canvas 2D | PixiJS | Phaser | Three.js/WebGPU | Godot 4 | Unity | Bevy/Rust>`
- **Execution Profile:** `<Profile A (Web) | Profile B (Native/3D)>`
- **Fixed Simulation Tick (`FIXED_DT`):** `1 / 60 s` (`16.6667 ms`), accumulator clamp `<= 0.25 s`
- **Frame Budget (`p95`):** `<= 16.67 ms` (`60 FPS`) | **Target Aspect / Viewport:** `16:9` (`>= 85%` interactive playfield)
- **Seeded PRNG:** `<mulberry32 | sfc32 | PCG>` (gameplay stream strictly isolated from cosmetic RNG)
- **Save / Replay Schema Version:** `schemaVersion: 1` (quarantine corrupt payloads non-destructively)

## 2. Core 30-Second Loop & Vertical Slice Scope
- **Player Fantasy:** `<1-2 sentences describing what the player does and why it feels rewarding>`
- **Core Loop:** `<Observe -> Act -> Immediate Feedback -> Escalation / Reward>`
- **Win / Loss Conditions:** `<Exact measurable condition for victory, defeat, and restart>`
- **V1 Vertical Slice (In-Scope):**
  - `<e.g., 1 complete arena/level, 2 enemy archetypes, full Title -> Play -> Pause -> GameOver -> Restart cycle>`
- **Parked for V2 (Out-of-Scope):**
  - `<Explicitly deferred biomes, multiplayer, meta-progression, extra weapons>`

## 3. Mechanics, Feel Constants & Economy Curves
| Constant / Function | Value / Formula | Unit | Purpose |
| :--- | :--- | :--- | :--- |
| `PLAYER_SPEED` | `<e.g., 260>` | `px/s` or `m/s` | Base horizontal movement speed |
| `COYOTE_TICKS` | `<e.g., 6>` | `ticks` | Post-ledge jump forgiveness |
| `INPUT_BUFFER_TICKS` | `<e.g., 5>` | `ticks` | Pre-land action latch window |
| `HITSTOP_TICKS` | `<e.g., 3>` | `ticks` | Heavy impact freeze frames |
| `ENTITY_POOL_CAP` | `<e.g., 256>` | `count` | Maximum active pooled transient entities |
| `enemyHpForWave(w)` | `<e.g., 20 + 8 * w>` | `hp` | Closed-form difficulty scaling |

## 4. Entity State Machines & Legal Transitions
| Entity | Closed States (`kind`) | Legal Transitions | Forbidden Transitions |
| :--- | :--- | :--- | :--- |
| `GameSession` | `title`, `playing`, `paused`, `gameover` | `title->playing`, `playing<->paused`, `playing->gameover`, `gameover->playing` | Mutating world ticks during `title`/`paused`/`gameover` |
| `Player` | `idle`, `move`, `dash`, `stunned`, `dead` | `idle<->move`, `move->dash`, `any(!dead)->stunned/dead` | Moving/attacking while `stunned` or `dead` |

## 5. Art Direction, Semantic Palette & Audio Identity
- **Visual Archetype:** `<Pixel Art 16x16 / Crisp Vector / Low-Poly 3D / Stylized PBR>`
- **Typography:** `<Bundled display font + tabular numeric HUD font; never system-ui on titles>`
- **Cohesive Palette Tokens (zero raw `#FF0000`/`#00FF00`/`#0000FF`):**
  - `--bg-deep`: `<#hex>` | `--bg-mid`: `<#hex>`
  - `--player-focal`: `<#hex>` (distinct silhouette + luminance)
  - `--hazard-primary`: `<#hex>` | `--collectible`: `<#hex>`
  - `--surface-hud-scrim`: `rgba(10, 14, 23, 0.78)` (`>= 4.5:1` text contrast)
- **Input Feedback Triad:**
  - Visual: `<squash-stretch / 3-frame hit-flash / pooled particle burst>`
  - Spatial: `<decaying trauma shake capped under prefers-reduced-motion / hit-stop>`
  - Audio: `<procedural WebAudio or mastered OGG Vorbis SFX + visible mute toggle>`

## 6. Asset Manifest Contract (`<project>/assets/manifest.json`)
| Logical ID | Type (`sprite\|atlas\|model\|sfx\|music`) | Path | Technical / QC Spec |
| :--- | :--- | :--- | :--- |
| `player_sheet` | `atlas` | `<project>/assets/sprites/player.png` | `tile=32x32`, integer pixel scale, `--pixel-art --sprite-atlas` |
| `sfx_hit` | `sfx` | `<project>/assets/audio/hit.ogg` | `<0.5s`, `--game-sfx --ogg-codec vorbis` |

## 7. Invariant Test Envelopes & Visual Capture Scenarios
### A. Rule 9-Safe Behavioral Invariants (Survive Balance Tuning)
- `INV-1`: `1,000+` seeded headless ticks produce `0` `NaN`/`Infinity`, `0` out-of-bounds entities, and bit-identical replay hashes across two runs.
- `INV-2`: Active entity count stays `<= ENTITY_POOL_CAP`; illegal state transitions are rejected.
- `INV-3`: Every level/stage passes reachability (`spawn -> goal` solvable within player movement/jump envelope).

### B. Deterministic Visual Capture Scenarios (`game_capture.py` -> `game-visual-auditor`)
1. `title`: Landing screen legibility, viewport budget, non-default controls.
2. `play_start`: Clean initial world state (`score=0`, initial entity baseline).
3. `mid_action` (`input_injected: true`): Active player motion/combat verifying non-frozen rendering and figure-ground readability.
4. `hitbox_overlay` (`debug_overlay: true`): Collider bounds aligned with rendered sprites/meshes (`0` floating/clipping offsets).
5. `impact_0`: Action/collision feedback visibility (hit-flash, particles, HUD counter update).
6. `gameover` & `post_restart`: Clean terminal state followed by zero-leak reset matching `play_start`.

## 8. Acceptance Criteria (`AC-1..N`)
- **`AC-1`:** Scenario / Action / Expected / Must not / Verification (`1,000+` headless ticks + `check_game_hygiene.py`).
- **`AC-2`:** Scenario / Action / Expected / Must not / Verification (`game_capture.py` Contact Sheet + `game-visual-auditor` `0 CRITICAL/HIGH`).
