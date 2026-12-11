# GAME_SPEC — <Game Title>

> Single Source of Truth for simulation rules, game feel numbers, visual/audio art direction, `<project>/assets/manifest.json`, visual capture scenarios (`game_capture.py`), and `game-visual-auditor` verification.

## 1. Execution Profile & Technical Budget
- **Engine / Target:** `<Web Canvas 2D | PixiJS | Phaser 4 (or legacy Phaser 3) | Three.js/WebGPU | Godot 4 | Unity | Bevy/Rust>`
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
  - Audio: `<procedural WebAudio or mastered OGG Vorbis SFX + visible mute toggle; Sony ASWG-R001 recorded gameplay mix: -24 LUFS desktop/console or -18 LUFS mobile (±2 LU, <= -1.0 dBTP)>`

## 6. Asset Manifest Contract (`<project>/assets/manifest.json`)
| Logical ID | Type (`sprite\|atlas\|model\|sfx\|music`) | Path | Technical / QC Spec |
| :--- | :--- | :--- | :--- |
| `player_sheet` | `atlas` | `<project>/assets/sprites/player.png` | `tile=32x32`, integer pixel scale, `--pixel-art --sprite-atlas` |
| `sfx_hit` | `sfx` | `<project>/assets/audio/hit.ogg` | `<0.5s`, `--game-sfx --ogg-codec vorbis` |

## 7. Invariant Test Envelopes, Playability Probes & Visual Capture Scenarios
### A. Rule 9-Safe Behavioral Invariants & 5 Universal Playability Probes
- `INV-1`: `1,000+` seeded headless ticks produce `0` `NaN`/`Infinity`, `0` out-of-bounds entities, and bit-identical replay hashes across two runs.
- `INV-2`: Active entity count stays `<= ENTITY_POOL_CAP`; illegal state transitions are rejected.
- `INV-3`: Every level/stage passes reachability (`spawn -> goal` solvable within player movement/jump envelope).
- `PROBE-1 (Score Reachability)`: Active bot/scripted input reaches non-zero score or stage progress within bounded ticks.
- `PROBE-2 (Idle-Loss Threat)`: Zero player input takes damage or triggers defeat within bounded ticks where hazards/timers exist.
- `PROBE-3 (Zero-Input Win Impossibility)`: Zero player input across a full run never reaches victory/stage-clear.
- `PROBE-4 (Fast-vs-Delayed Bot Separation)`: A low-latency policy (`0–2` tick reaction) reliably outlasts/outscores a delayed policy (`12–20` ticks) across seeded runs.
- `PROBE-5 (No Silent Deadlock)`: World state never stalls indefinitely with unchanged score/HP/position without entering a terminal state.

### B. Deterministic Visual Capture Scenarios (`game_capture.py` -> `game-visual-auditor`)
1. `title`: Landing screen legibility, viewport budget, non-default controls.
2. `play_start`: Clean initial world state (`score=0`, initial entity baseline).
3. `mid_action` (`input_injected: true`, `burst_frames: 3`, interactive `actions`/`wait_until`/`assert_state`): Multi-frame motion strip verifying non-frozen rendering, animation continuity, and figure-ground readability.
4. `hitbox_overlay` (`debug_overlay: true`): Collider bounds aligned with rendered sprites/meshes (`0` floating/clipping offsets).
5. `impact_0` (or `impact_-1`/`0`/`+2` burst): Action/collision feedback visibility (hit-flash, particles, HUD counter update).
6. `gameover` (`expect_terminal_mode: true`) & `post_restart`: Verified terminal mode followed by zero-leak reset matching `play_start`.

## 8. Acceptance Criteria (`AC-1..N`)
### `[AUTOMATED]` Criteria (Deterministic Scripts & Headless Suites)
- **`AC-1 [AUTOMATED]`:** Scenario / Action / Expected / Must not / Verification (`1,000+` headless ticks, `PROBE-1..5`, `check_game_hygiene.py` `GAME-1..GAME-8`).
- **`AC-2 [AUTOMATED]`:** Scenario / Action / Expected / Must not / Verification (`game_capture.py` interactive scenarios + burst Contact Sheet + `game-visual-auditor` `0 CRITICAL/HIGH`).

### `[HUMAN-EYES]` Criteria (Live Human Playtest Required)
- **`AC-3 [HUMAN-EYES]`:** Controls responsiveness, jump/combat weight, audio mix balance (`Sony ASWG-R001`), and visual clarity verified on target hardware/browser.

## 9. Human Playtest & Feedback Triage
- **Playtest Status:** `Not yet playtested by a human` *(update only after a human plays a real build; never substitute AI numerical "fun scores")*.
- **Evidence Tagging:** Report delivery results strictly as `[OBSERVED]` vs. `[UNVERIFIED: <reason>]`.
- **4-Bucket Feedback Triage:**
  | Bucket | Meaning | Next Action |
  | :--- | :--- | :--- |
  | **`Bug`** | Broken invariant, crash, softlock, stuck input, or visual desync | Fix source code + add regression invariant test |
  | **`Tuning`** | Numeric feel, speed, gravity, spawn rate, or audio gain tweak | Adjust named constant in §3 / `GAME_SPEC.md` and re-verify |
  | **`Design`** | Core loop, rule, or mechanic change | Confirm scope change with operator before editing |
  | **`Unactionable`** | Vague subjective remark without concrete moment/cause | Request exact observed moment or reproduction before acting |
