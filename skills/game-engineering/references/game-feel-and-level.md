# Game Feel ("Juice"), Rule 9 Invariant Testing, Level Solvability & Economy Balancing

For `~/.gemini/config/skills/game-engineering/SKILL.md`. Load this module when tuning controls/combat feel, writing durable game tests that survive balance iteration under `GEMINI.md` Rule 9, validating level geometry, or balancing roguelike/RPG/strategy economies.

---

## 1. Quantitative Game Feel ("Juice") Recipes

Replace vague "make it feel better" tweaks with measurable, tick-based mechanics (all constants declared in `GAME_SPEC.md`):

* **Platformer / Action Movement Forgiveness:**
  * *Coyote Time:* `5–7` ticks (`83–117 ms` at `60 Hz`) after leaving a ledge where jump still fires.
  * *Pre-Land Input Buffer:* `4–6` ticks (`67–100 ms`) latching jump/dash/attack pressed just before landing or cooldown end.
  * *Variable Jump & Apex Hang:* Cut upward velocity (`vy *= 0.45`) on early jump release; reduce gravity by `35%–50%` when `|vy| < apexThreshold` for crisp aerial control.
* **Combat Impact Triad (Synchronized Across `<= 3` Ticks):**
  * *Hit-Stop (Freeze Frames):* Pause simulation physics (`2–4` ticks on heavy melee/crit, `1–2` ticks on standard hit) while keeping camera micro-jitter active so strikes carry physical weight.
  * *Anticipation, Hit-Flash & Knockback:* `2–3` frame wind-up or muzzle flash, `2–4` frame bright silhouette flash on damaged entity, directional knockback impulse, and `80–140 ms` volume-preserving squash-stretch (`scaleX * scaleY ≈ 1.0`).
  * *Trauma-Based Camera Shake:* Maintain scalar `trauma ∈ [0, 1]`, decay linearly per tick, compute `shake = trauma² * maxOffset * cosmeticNoise()`, and clamp amplitude to `0` (retaining brief visual flash/knockback) whenever `prefers-reduced-motion: reduce` or the in-game reduced-motion toggle is enabled.
* **Audio Micro-Variation:** Apply `±5%` pitch and `±1.5 dB` gain randomization using the **isolated cosmetic RNG stream** so rapid shots/footsteps stay organic without breaking gameplay replay determinism.

---

## 2. Invariant-Based Game Testing (Compatible with `GEMINI.md` Rule 9)

Literal pixel/stat assertions (`assert jumpPeakPx == 124.3`, `assert enemyHp == 35`) break every time a designer tunes game feel, triggering unnecessary Rule 9 test-modification friction. Write **behavioral envelope and invariant tests** instead:

1. **Physical Reach Envelopes:** Assert `jumpPeak >= 2.0 * playerHeight` and `jumpPeak <= ceilingClearance`, or `dashDistance >= tileWidth * 2.0`, rather than pinning an exact float.
2. **Conservation & Bounds:** Assert `0 <= hp <= maxHp`, finite coordinates (`!NaN && !Infinity`), arena boundary containment, and `activeEntities <= ENTITY_POOL_CAP` across `1,000+` ticks.
3. **Deterministic Replay & Restart Cleanliness:** Assert identical seed + input tape yields bit-identical end-state hash, and `resetWorld()` returns `score`, `activeEnemies`, `activeProjectiles`, and `tick` strictly equal to fresh `play_start`.
4. **State Machine Integrity:** Assert every legal transition succeeds and every illegal transition (moving/attacking in `dead`/`paused`/`gameover`) is rejected without mutating world state.

---

## 3. Level Solvability & Reachability Verification

Never ship hand-authored or procedurally generated levels verified only by eye. Add a deterministic graph probe to your headless test suite for every static level and `>= 50` seeded procedural maps:

* **Grid / Tile / Platformer Reachability:** Run BFS/A* from `spawn` to every required `goal`/`key`/`exit` using the player's actual movement/jump envelope from `GAME_SPEC.md` (`maxJumpHeight`, `maxHorizontalGap`, `playerWidth`, `playerHeight`). Fail the test if any goal is unreachable or any spawn overlaps solid geometry (`0` stuck spawns).
* **Arena / Navigation Softlock Guard:** Verify no combat arena traps entities in zero-exit pockets, all required pickups sit inside walkable bounds, and boss/wave doors unlock cleanly once clear conditions are met.

---

## 4. Monte Carlo Economy & Difficulty Balancing

For roguelikes, RPGs, strategy, and wave-survival games, validate closed-form curves (`xpForLevel`, `enemyHpForWave`, loot drop weights, DPS vs. EHP) via headless Monte Carlo simulation (`>= 500–1,000` seeded runs using `stepTick` with baseline/greedy/random bots):

* **Target Metrics to Assert:**
  * *No Degenerate Dominant Strategy:* No single starter item/build yields `> 90%` win rate while alternatives yield `< 10%` (unless explicitly designed as a cheat/assist mode).
  * *Bounded Run Duration & Scaling:* Wave/encounter TTK (time-to-kill) stays within declared `GAME_SPEC.md` bounds (`min_ttk <= median_ttk <= max_ttk`) with zero runaway exponential overflow or softlock stalemate loops (`ticks < MAX_RUN_TICKS`).
  * *Resource Sink/Faucet Stability:* Currency/ammo/mana curves neither starve baseline players at wave 1 (`< 5%` survival) nor inflate to trivialize all risk by mid-game.
