# Game Art, 3D & Audio Asset Production Pipeline

For `~/.gemini/config/skills/game-engineering/SKILL.md`. Load this module whenever a game moves beyond procedural primitives to external 2D sprites/tilesets, 3D meshes/scenes, or audio SFX/music stems. Orchestrates installed **`blender` MCP**, **`image-generator`**, and **`media-studio` (`media_qc.py`)** behind a single `<project>/assets/manifest.json` contract.

---

## 1. Manifest-First Asset Contract (`<project>/assets/manifest.json`)

Never hardcode raw file paths across scene scripts. Declare every external asset in `<project>/assets/manifest.json` with a stable logical ID (`player_idle`, `boss_mesh`, `sfx_jump`, `bgm_arena`) and relative path so vertical-slice placeholders swap to final assets with **zero simulation code changes**:

```json
{
  "schemaVersion": 1,
  "assets": [
    { "id": "player_atlas", "kind": "atlas", "path": "assets/sprites/player.png", "tileSize": "32x32" },
    { "id": "arena_prop", "kind": "model", "path": "assets/models/pillar.glb", "maxTris": 1200 },
    { "id": "sfx_dash", "kind": "sfx", "path": "assets/audio/dash.ogg", "codec": "vorbis" }
  ]
}
```

Validate manifest integrity automatically with `check_game_hygiene.py --manifest <project>/assets/manifest.json` (`GAME-4` blocks missing files, corrupt JSON, `..` traversal, and symlink escapes).

---

## 2. 2D Sprites, Pixel Art & Tilesets (`image-generator` + `media-studio`)

1. **Cohesive Palette & Silhouette Prompting:** Lock every `image-generator` brief to the exact palette hex tokens, perspective (`top-down 3/4`, `orthographic side-view`, `isometric`), consistent lighting direction (for example top-left key light), and clean solid matte background from `GAME_SPEC.md`.
2. **Anchor-First Single-Sheet Animation Workflow (Zero Frame Drift):** Never generate animation frames as disconnected single images (which drifts character height, proportions, and hue across frames):
   * Generate and inspect **one anchor idle frame** first via `read_file` to lock silhouette, proportions, line weight, and palette.
   * Generate the full animation strip/sheet (idle, walk, jump, hit) in **one unified single-sheet pass** conditioned directly on that approved anchor frame.
   * Normalize every cell to a shared bounding scale anchored at **bottom-center** (grounded characters/props) or **geometric center** (projectiles/pickups) before packing into the uniform `--tile-size WxH` grid.
   * Preview the aligned strip via `read_file` to confirm zero foot-sliding, height popping, or pivot jitter before wiring into code.
3. **Pixel-Art Scaling Discipline:** Never apply Lanczos, bicubic, or unsharp filters to pixel art. Quantize to the declared palette and scale strictly by integer multiples (`scale=<W>:<H>:flags=neighbor,setsar=1`).
4. **Atlas Packing & Alpha Bleed Hygiene:** Pack multi-frame animations onto uniform grids (`--tile-size WxH`), apply RGB edge dilation (alpha bleed) to eliminate dark halo fringes under GPU bilinear filtering, and enforce power-of-two textures (`--require-pot`) for 3D/WebGL atlases.
5. **Mandatory QC Gate:** Run `media_qc.py check` with `--pixel-art`, `--sprite-atlas`, `--tile-size WxH`, `--check-alpha-bleed` (and `--allow-edge-touch` for seamless tilesets) and inspect generated contact sheets via `read_file` before integration.

---

## 3. 3D Meshes & Scenes (`blender` MCP — `mcp-for-blender`)

When `blender` MCP is active (`get_addon_status` confirms Blender socket health; halt and ask the user to start Blender's addon listener if offline rather than fabricating meshes):

1. **Coordinate, Scale & Pivot Contract:**
   * Author in real metric scale (`1 Blender unit = 1 meter`), apply all transforms (`Object -> Apply -> Rotation & Scale`) before export so scale is `(1, 1, 1)`.
   * Place origin/pivot at the gameplay anchor: bottom-center `(0, 0, 0)` for grounded characters/props; geometric center for projectiles/pickups; hinge axis for doors/turrets.
   * Normalize forward direction consistently per engine (glTF 2.0 `+Y` up, `-Z` forward for Godot/Three.js/Bevy; document Unity `+Z` forward conversion once at import).
2. **Polycount & Draw-Call Budgets:**
   * Hero character: `<= 5,000`–`15,000` tris (stylized/indie) or `<= 2,500` tris (low-poly/WebGL).
   * Standard environment prop: `<= 1,500` tris; pack shared materials into one texture atlas per biome to keep WebGL/mobile draw calls `<= 100` per frame.
3. **Asset Acquisition vs. Procedural Generation:**
   * Use `search_assets` / `import_asset`, `generate_3d`, or scripted `execute_blender_code` (clean `bmesh` topology, beveled edges, proper smoothing/normals, clean UV unwrap) matching the project's `GAME_SPEC.md` art direction.
4. **Mandatory Multi-Angle Visual Verification (`look`):**
   * Before exporting, call `blender` `look` (or render front, 3/4, side, and silhouette/wireframe angles) and inspect the rendered preview via `read_file` to verify zero inverted normals, floating parts, clipped joints, or broken UVs.
5. **Deterministic Export:** Export game-ready binary glTF (`.glb`) with embedded/packed textures, applied modifiers, triangulated faces, and `+Y Up` enabled; register the `.glb` path in `<project>/assets/manifest.json`.

---

## 4. Game Audio Pipeline (`media-studio` + `media_qc.py`)

1. **Short Gameplay SFX (`< 0.5 s`):** Synthesize in `float64` (`48000 Hz`, zero DC offset, `>= 5 ms` Hann fade ramps) via Python/`NumPy`/`SciPy` or `ffmpeg lavfi`, then master via `~/.gemini/config/skills/media-studio/scripts/media_qc.py` (`master-audio <in.wav> <out.ogg> --game-sfx --ogg-codec vorbis`) and validate via `check <out.ogg> --game-sfx` (never `--allow-silent`).
2. **Sony ASWG-R001 Recorded Gameplay Mix & Looping Music Stems:** Do not master in-game audio to streaming music targets (`-14.0 LUFS` is for standalone soundtrack/streaming releases, not live gameplay mixes). Follow verified **Sony ASWG-R001** targets:
   * **Recorded Full Gameplay Mix (Measured In-Run):** Target **`-24.0 LUFS` (`±2.0 LU`)** for Desktop/Console builds and **`-18.0 LUFS` (`±2.0 LU`)** for Mobile/Portable builds, True Peak `<= -1.0 dBTP`. Measure loudness on an actual recorded gameplay run (such as Godot `--mode movie` `movie/frame.wav` or a recorded Web/engine session via `media_qc.py check <gameplay_mix.wav> --target-lufs -24.0 --lufs-tolerance 2.0`), not only isolated assets.
   * **Seamless Looping Music & Ambience Stems:** Snap loop boundaries to matched rising zero-crossings (`--trim-loop`) and verify zero splice clicks (`--check-loop`), mastering individual music beds conservatively **below** the active SFX/dialogue bus (typically `-26.0` to `-28.0 LUFS` for `-24 LUFS` desktop mixes, or `-20.0` to `-22.0 LUFS` for `-18 LUFS` mobile mixes; True Peak `<= -1.0 dBTP`) so combat transients stay punchy without clipping.
3. **Runtime Pitch/Volume Micro-Variance:** Route subtle playback pitch jitter (`0.94–1.06x`) through the isolated **cosmetic RNG stream** (never gameplay RNG) so repeated footsteps or shots never sound robotic while keeping deterministic replay parity intact.

---

## 5. Placeholder-to-Final Delivery Checklist

- [ ] Every external sprite, atlas, `.glb`, and `.ogg` asset is registered in `<project>/assets/manifest.json`.
- [ ] `check_game_hygiene.py --manifest <project>/assets/manifest.json` exits `0` (`0` `GAME-4` findings).
- [ ] Every external audio/image asset passes `media_qc.py` (`--game-sfx`/`--check-loop`/`--pixel-art`/`--sprite-atlas`).
- [ ] Every Blender 3D asset passed multi-angle `look` inspection with applied `(1, 1, 1)` scale and verified pivot origin.
- [ ] All assets preload in an explicit loading state (`<= 3` bounded retries) before entering the active simulation loop.
