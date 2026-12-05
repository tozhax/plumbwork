# Single-Move Visual Steering Playbook (Refinement Mode)

> Part of `ui-refinery`. Load on demand alongside `~/.gemini/config/skills/ui-refinery/SKILL.md` when the user asks to nudge an existing working interface along a visual direction (for example, "calmer", "bolder", "denser", "warmer", "more editorial") without discarding its working architecture. Never duplicates or renumbers core rules `R-01`–`R-40`.

## Core Rule: Refinement Preserves; Redesign Replaces

Before touching code, classify the request:
- **Refinement / Visual Steering (Default for directional nudges):** Preserve working layout topology, navigation routes, interactive state handlers, accessibility semantics, and passing `DESIGN.md` tokens. Change only the minimum tokens or visual levers needed to land the requested shift.
- **Redesign:** Rewrite section structure or navigation architecture **only** when the user explicitly requests a ground-up redesign or Mode 2 triage returns `Overhaul`.

## Single-Move Steering Matrix

Apply **one coherent lever move per pass** rather than stacking speculative changes across unrelated components:

| User Direction | Dial / Lever Shift | Surgical Move (Preserve Structure) | Guardrails (Never Regress) |
|---|---|---|---|
| **Calmer / Quieter / Less Noisy** | `ENERGY -1` or `-2` | Soften secondary chrome, remove decorative badges/shadows/borders (`UI-16`, `UI-17`), widen section breathing room, keep a single primary accent on the main CTA (`R-15`). | Preserve `>= 4.5:1` text contrast (`R-25`), visible `:focus-visible` rings (`R-32`), and clear disabled contrast. |
| **Bolder / Stronger Presence** | `ENERGY +1` or `+2` | Increase display-to-body type ratio (`>= 3.5:1`), sharpen typographic weight contrast, introduce one intentional focal surface or hairline framing. | Zero gradient text (`UI-11`), zero purple/pink AI gradients (`UI-3`), zero glowing borders (`R-13`). |
| **Denser / More Compact** | `RHYTHM` tighter | Step spacing down cleanly along the `4px`/`8px` grid (`16px -> 12px`, `24px -> 16px`), tighten row padding, enforce `tabular-nums` on metrics/tables (`DESIGN.md` §4). | Keep touch targets `>= 44x44px` on touch viewports (`R-03`) and minimum text `>= 12px` (`tinyText`). |
| **More Airy / Editorial** | `RHYTHM +1` or `+2` | Open section whitespace (`48px–64px`), replace secondary card borders with single-edge hairlines (`border-t`/`border-b`), break symmetry into `55%–65%` focal + `35%–45%` support, cap prose at `60–75ch` (`lineLength`). | Keep single primary CTA hierarchy (`R-15`) and clear heading proximity (`headingRhythm`). |
| **Warmer / Cooler Tone** | Surface temperature | Shift neutral canvas/surface tokens consistently in `DESIGN.md` and CSS variables (e.g., zinc -> stone/warm-gray or slate) across both light and dark modes (`R-34`). | Re-verify every affected contrast pair via `contrast-check.py` (`R-25`); avoid muddy `grayOnColor`. |
| **Snappier / Quieter Motion** | `MOTION` dial | Tighten transitions to `120ms–180ms` ease-out or collapse decorative transitions to `0ms` (`MOTION 1`). | Preserve `@media (prefers-reduced-motion: reduce)` guards (`R-19`, `R-39`) and visible hover/active feedback (`R-26`). |

## Stop Rule & Verification

1. **Anchor to `The brief wins`:** Execute the exact direction requested without inventing secondary rewrites outside the user's scope (`GEMINI.md` Rule 18).
2. **Update Tokens Before Hardcoding:** When steering alters palette, type scale, or radii, update project CSS variables (and project `DESIGN.md` when present) rather than scattering one-off hex literals (`UI-19`).
3. **Verify Zero Regressions:** Run static and contrast checks after the steering move and conclude with a concise **Verdict Pass** summarizing what shifted and what stayed intact:

```bash
python3 ~/.gemini/config/skills/ui-refinery/scripts/check_ui_slop.py <changed_files> --mode auto
python3 ~/.gemini/config/skills/ui-refinery/scripts/contrast-check.py "<fg_hex>" "<bg_hex>"
```
