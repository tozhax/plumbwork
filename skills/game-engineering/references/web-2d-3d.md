# Profile A — Web 2D & 3D Game Playbook (Canvas, PixiJS, Phaser, Three.js / WebGPU)

For `~/.gemini/config/skills/game-engineering/SKILL.md`. Load this module when building browser games (single-file HTML, Vite/TypeScript Canvas 2D, PixiJS, Phaser, or Three.js / WebGPU).

---

## 1. Engine Selection Matrix

| Target | Best Fit | Key Architectural Guard |
| :--- | :--- | :--- |
| **Raw `<canvas>` 2D + TS/JS** | Arcade, roguelike, strategy, single-file prototypes | Zero framework overhead; batch state switches (`fillStyle`/`font`), cache static tile layers to `OffscreenCanvas`. |
| **PixiJS (`v8`)** | High-entity 2D (`> 500` sprites), shaders, particle-heavy games | Keep simulation decoupled from `PIXI.Application.ticker` using a fixed accumulator; call `.destroy({ children: true, texture: false })` on teardown. |
| **Phaser 4** *(Phaser 3 for legacy repos)* | Fast 2D platformers/top-down with built-in tilemap/input | Drive physics rules inside a fixed-step accumulator inside `update(time, delta)` (clamp `delta <= 250 ms`); never mutate state inside render hooks, and avoid deprecated Phaser 3 APIs on greenfield Phaser 4 builds. |
| **Three.js / WebGPU** | 3D web games, isometric 3D, stylized low-poly | Use `InstancedMesh` for repeated props/projectiles; explicitly `.dispose()` geometries, materials, textures, and `WebGLRenderTarget` on scene unload. |

---

## 2. Mandatory Test & Visual Capture Seams (`game_capture.py`)

Expose three lightweight read/step hooks on `globalThis` so both headless `1,000+`-tick invariant tests and `game_capture.py capture-web` run deterministically without brittle DOM selectors:

```ts
// 1. Synchronous single-tick step seam (pure state transition, no DOM dependency)
globalThis.__stepTick = globalThis.stepTick = (input?: FrameInput) => stepTick(state, input);

// 2. Read-only playable-sufficient JSON snapshot for interactive play-observe-act,
//    wait_until/assert_state predicates, and restartLeak/entityCap gates
globalThis.__gameDebugState = () => ({
  mode: state.session.kind,             // e.g. "title" | "playing" | "paused" | "gameover" | "victory"
  score: state.score,
  elapsed_ticks: state.tick,
  player: { x: state.player.x, y: state.player.y, hp: state.player.hp, grounded: state.player.grounded },
  active_entities: state.activeEntityCount,
  active_projectiles: state.projectilePool.activeCount,
  active_enemies: state.enemyPool.activeCount,
  hazards_count: state.hazardPool.activeCount,
});

// 3. Toggle collider/hitbox wireframe overlay for `hitbox_overlay` visual audit cell
globalThis.__setDebugOverlay = (enabled: boolean) => { renderConfig.showHitboxes = !!enabled; };
```

* **Playable-Sufficient Snapshot Contract:** `__gameDebugState()` MUST return enough plain JSON state (`mode`, `score`, `elapsed_ticks`, player coords/HP/action state, and key hazard/goal/entity counters) for an external agent seeing **only** `__gameDebugState()` + screenshots to choose the next action and author declarative `wait_until`/`assert_state` predicates without scraping DOM internals.

---

## 3. Hot-Loop, Input, Audio & Browser Hygiene

* **Zero Per-Frame Heap Churn:** Pre-allocate `Float32Array` / fixed-capacity object pools (`acquire()`/`release()`) and scratch vectors outside `stepTick` and `render`. Never run `.map()`, `.filter()`, `new Set()`, or `document.querySelector()` inside 60 Hz loops (`GAME-3`).
* **DOM/Canvas Separation:** Render gameplay at 60 Hz strictly inside `<canvas>`/`WebGL`; push discrete state changes (`score`, `hp`, `wave`, `gameover`) to diegetic DOM HUD overlays via dirty-flag checks only when values change.
* **High-Refresh Input Queue:** Buffer `keydown`/`keyup`/`pointerdown` events into an ordered queue drained exclusively inside `stepTick` so `120 Hz`/`144 Hz` frames executing `0` ticks never drop taps. Call `e.preventDefault()` only for gameplay keys (`Arrow*`, `Space`) when `!(e.ctrlKey || e.metaKey || e.altKey)`.
* **WebAudio Unlock & Pooling:** Lazily resume `AudioContext` on the first user gesture, expose a visible mute toggle, and cap simultaneous voices (for example `<= 8` pooled oscillators/buffer sources) so combat saturation never clips.
* **Browser Pre-Release Input, Focus & Build Traps:**
  * Clear all held keys, mouse buttons, and active touch pointers on `window` `blur`, `document` `visibilitychange` (`hidden`), and `pointercancel` so switching tabs or OS gestures never leave stuck movement inputs.
  * Apply `touch-action: none` on the playfield `<canvas>` so page scroll or pinch-zoom never steals input.
  * Run final verification against the **production build (`dist/`)** (bundled assets, relative paths, zero dev-server assumptions), not only `vite dev`.
* **Live Profiling:** When diagnosing GC pauses or draw spikes on a working Web game, co-load `sweetspot` and Chrome DevTools (`chrome-devtools` / `memory-leak-debugging`) to verify flat retained heap across repeated level restarts.

---

## 4. Web Vertical Slice Starter Blueprint

Use this minimal layout to reach a playable, auditable vertical slice rapidly:

```text
<project>/
├── GAME_SPEC.md                 # Locked contract from /game-director
├── assets/manifest.json         # Logical asset manifest (checked by check_game_hygiene.py)
├── src/
│   ├── rng.ts                   # mulberry32 gameplay RNG + isolated cosmetic RNG
│   ├── state.ts                 # Discriminated ActorState / SessionState + pool structs
│   ├── sim.ts                   # Pure stepTick(state, input): readInput, stepPhysics, resolveCollisions, stepCombat
│   ├── render.ts                # Pure render(ctx, state, alpha) + showHitboxes debug overlay
│   ├── audio.ts                 # Pooled WebAudio SFX + mute toggle
│   └── main.ts                  # Clamped rAF accumulator + globalThis capture hooks + DOM HUD bridge
└── tests/
    └── sim.invariants.test.ts   # 1,000+ tick seeded replay, bounds, state-machine, level-solvability tests
```

## 5. Web Verification Gate Sequence

1. `npx --no-install tsc --noEmit` (or syntax check for plain JS) + `1,000+`-tick headless invariant tests.
2. `python3 ~/.gemini/config/skills/game-engineering/scripts/check_game_hygiene.py src/ --profile web --manifest assets/manifest.json`.
3. Run the structural UI slop check on HTML/CSS overlays (`check_ui_slop.py --mode game`, or optional `plumb-guard ui-slop index.html src/ --mode game`) with zero `UI-1`–`UI-14` findings.
4. Run interactive Play-Observe-Act capture against the production build (`dist/index.html`) using declarative `--scenarios` JSON (`actions`: `key_down`/`key_up`/`key_press`/`click`/`move`/`drag`/`wheel`/`tap`/`wait_ticks`, Python-only `wait_until`/`assert_state`, `expect_terminal_mode: true` on `gameover`, and multi-frame `burst_frames: 3` motion strips):
   ```bash
   python3 ~/.gemini/config/skills/game-engineering/scripts/game_capture.py capture-web \
     --entry dist/index.html --out-dir .capture --scenarios .capture/scenarios.json --json
   ```
   `capture-web` probes WebGL renderer info (`renderer`, `software_renderer` in `telemetry.json`); when headless Chromium falls back to SwiftShader/llvmpipe (`frame_budget_status: "unmeasured_software_renderer"` in `--json` evaluation output), treat hardware FPS as unmeasured rather than a false `HIGH` `frameBudget` failure. Pass `contact_sheet.png`, `telemetry.json`, and the `--json` evaluation report to `game-visual-auditor` and iterate scenarios until playable end-to-end.
