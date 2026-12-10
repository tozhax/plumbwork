# Profile B — Unity Engine Playbook (2D & 3D C#)

For `~/.gemini/config/skills/game-engineering/SKILL.md`. Load this module when authoring or hardening Unity projects (`.cs`, `.unity`, `.prefab`, `.hlsl`, `.shader`).

---

## 1. Fixed Simulation vs. Render Decoupling

* **`FixedUpdate` vs. `Update` (`GAME-2`):** Execute all `Rigidbody`/`Rigidbody2D` forces (`AddForce`, `MovePosition`), deterministic timers, combat resolution, and AI state ticks inside `FixedUpdate()` (paired with `Time.fixedDeltaTime`, default `1/60 s`). Use `Update()` strictly for input queuing, visual interpolation, and camera presentation.
* **Pure C# Simulation Assembly:** Isolate core game rules, economy curves, state machines, and seeded PRNG inside a plain C# assembly (`Game.Core.asmdef` with zero `UnityEngine` dependency) so `1,000+`-tick invariant tests execute in milliseconds under Unity Test Framework EditMode or `dotnet test`.
* **Seeded RNG (`GAME-1`):** Never use static `UnityEngine.Random.Range` for gameplay logic. Pass an explicit seeded `System.Random` or deterministic `uint` PCG/xorshift struct stored in simulation state; isolate cosmetic VFX/audio jitter on a separate stream.

---

## 2. Zero-GC Hot-Path & Resource Disposal Discipline

* **Zero Allocation Inside `Update` / `FixedUpdate` (`GAME-3`):** Never use LINQ (`.Where`, `.Select`, `.ToList`), `foreach` on boxed enumerators, `string` concatenation, lambda closures, `GameObject.Find*`, or per-shot `Instantiate`/`Destroy` inside per-frame loops.
* **Object Pooling:** Use `UnityEngine.Pool.ObjectPool<T>` (or fixed-size pre-allocated arrays) for projectiles, damage popups, VFX, and `AudioSource` voices.
* **Data-Driven Tuning (`ScriptableObject`):** Store movement curves, enemy waves, and weapon stats in `ScriptableObject` assets (or JSON tuning files linked from `GAME_SPEC.md`) so balance adjustments remain content-only (`game_content_only`) without modifying simulation C# architecture.
* **Deterministic Teardown:** Unsubscribe C# events in `OnDisable()` / `OnDestroy()`, release `NativeArray` / `RenderTexture` / `ComputeBuffer` via `Dispose()`, and release Addressables handles on scene unload.

---

## 3. Debug Hitbox Overlay, Visual Capture & Optional Unity MCP

* Provide a deterministic gizmo/runtime collider overlay toggle (drawing `Collider`/`Collider2D` bounds on a debug camera/canvas pass) so PlayMode capture exports a `hitbox_overlay` frame alongside `title`, `play_start`, `mid_action`, `gameover`, and `post_restart` via `ScreenCapture.CaptureScreenshot` or `RenderTexture.ReadPixels`.
* Write matching `telemetry.json` (`console_errors` from `Application.logMessageReceived`, `frame_time_p95_ms`, `max_active_entities`, `entity_pool_cap`, `scenarios[].state`), then run:
  ```bash
  python3 ~/.gemini/config/skills/game-engineering/scripts/game_capture.py evaluate \
    --telemetry .capture/telemetry.json --frames-dir .capture/frames \
    --sheet-out .capture/contact_sheet.png --json
  ```
* Inspect `.capture/contact_sheet.png` via `game-visual-auditor`. If the official Unity Antigravity plugin/MCP is installed, route live Editor hierarchy inspection and PlayMode execution through it; otherwise use Unity CLI batchmode (`-batchmode -nographics -runTests`).

---

## 4. Unity Verification Gate Sequence

1. Compile + EditMode/PlayMode invariant suite (`Unity -batchmode -nographics -projectPath . -runTests -testPlatform EditMode`).
2. `python3 ~/.gemini/config/skills/game-engineering/scripts/check_game_hygiene.py Assets/Scripts --profile unity --manifest assets/manifest.json`.
3. `game_capture.py evaluate` + `game-visual-auditor` on `contact_sheet.png`.
