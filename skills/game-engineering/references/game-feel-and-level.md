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
* **Quantified Feel-Trace Measurement Checks:** Record a deterministic headless tick trace (`y(t)`, `vx(t)`, `grounded(t)`) from `stepTick` and assert numerical feel metrics directly against `GAME_SPEC.md` envelopes before human playtest:
  * *Jump Height in Tiles:* `jump_tiles = (y_ground - min(y)) / TILE_SIZE` stays within declared `[min_tiles, max_tiles]` (e.g., `2.5–3.5` tiles).
  * *Time-to-Apex in Seconds:* `time_to_apex_s = apex_tick * FIXED_DT` stays within declared feel bounds (e.g., `0.28–0.45 s` for crisp arcade platformers; longer values flag floaty moon-gravity).
  * *Descent-to-Ascent Ratio & Recovery:* Verify gravity asymmetry (`t_fall <= t_rise` on snappy platformers) and landing/dash recovery ticks stay strictly bounded.

---

## 2. Invariant-Based Game Testing (Compatible with `GEMINI.md` Rule 9)

Literal pixel/stat assertions (`assert jumpPeakPx == 124.3`, `assert enemyHp == 35`) break every time a designer tunes game feel, triggering unnecessary Rule 9 test-modification friction. Write **behavioral envelope and invariant tests** instead:

1. **Physical Reach Envelopes:** Assert `jumpPeak >= 2.0 * playerHeight` and `jumpPeak <= ceilingClearance`, or `dashDistance >= tileWidth * 2.0`, rather than pinning an exact float.
2. **Conservation & Bounds:** Assert `0 <= hp <= maxHp`, finite coordinates (`!NaN && !Infinity`), arena boundary containment, and `activeEntities <= ENTITY_POOL_CAP` across `1,000+` ticks.
3. **Deterministic Replay & Restart Cleanliness:** Assert identical seed + input tape yields bit-identical end-state hash, and `resetWorld()` returns `score`, `activeEnemies`, `activeProjectiles`, and `tick` strictly equal to fresh `play_start`.
4. **State Machine Integrity:** Assert every legal transition succeeds and every illegal transition (moving/attacking in `dead`/`paused`/`gameover`) is rejected without mutating world state.

---

## 3. Level Solvability, Reachability & 5 Universal Playability Probes

Never ship hand-authored or procedurally generated levels verified only by eye. Add deterministic graph and playability probes to your headless test suite for every static level and `>= 50` seeded procedural maps:

* **Grid / Tile / Platformer Reachability:** Run BFS/A* from `spawn` to every required `goal`/`key`/`exit` using the player's actual movement/jump envelope from `GAME_SPEC.md` (`maxJumpHeight`, `maxHorizontalGap`, `playerWidth`, `playerHeight`). Fail the test if any goal is unreachable or any spawn overlaps solid geometry (`0` stuck spawns).
* **Arena / Navigation Softlock Guard:** Verify no combat arena traps entities in zero-exit pockets, all required pickups sit inside walkable bounds, and boss/wave doors unlock cleanly once clear conditions are met.
* **5 Universal Playability Probes (Genre-Agnostic Headless Suite):**
  1. **Score / Progression Reachability:** An active bot or scripted input achieves non-zero score or stage progress within bounded ticks (catches unhooked objectives or unwinnable openings).
  2. **Idle-Loss Threat:** Providing zero player input loses health/lives or triggers defeat within bounded ticks whenever hazards or timers exist (catches cosmetic-only enemies or broken damage triggers).
  3. **Zero-Input Win Impossibility:** Providing zero inputs across a full run NEVER triggers victory or stage-clear (catches auto-win bugs).
  4. **Fast-vs-Delayed Bot Separation:** A low-latency bot (`0–2` tick reaction delay) reliably outlasts or outscores a delayed bot (`12–20` tick reaction delay) across seeded runs (proves player timing meaningfully affects outcomes).
  5. **No Silent Deadlock:** Gameplay never stalls past the stalemate window with unchanged score, HP, position, and active hazards without reaching a legal terminal state (`gameover`/`victory`).

---

## 4. Monte Carlo Economy & Difficulty Balancing

For roguelikes, RPGs, strategy, and wave-survival games, validate closed-form curves (`xpForLevel`, `enemyHpForWave`, loot drop weights, DPS vs. EHP) via headless Monte Carlo simulation (`>= 500–1,000` seeded runs using `stepTick` with baseline/greedy/random bots):

* **Target Metrics to Assert:**
  * *No Degenerate Dominant Strategy:* No single starter item/build yields `> 90%` win rate while alternatives yield `< 10%` (unless explicitly designed as a cheat/assist mode).
  * *Bounded Run Duration & Scaling:* Wave/encounter TTK (time-to-kill) stays within declared `GAME_SPEC.md` bounds (`min_ttk <= median_ttk <= max_ttk`) with zero runaway exponential overflow or softlock stalemate loops (`ticks < MAX_RUN_TICKS`).
  * *Resource Sink/Faucet Stability:* Currency/ammo/mana curves neither starve baseline players at wave 1 (`< 5%` survival) nor inflate to trivialize all risk by mid-game.
