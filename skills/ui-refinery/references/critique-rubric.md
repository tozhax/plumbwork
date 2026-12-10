# UX, Cognitive-Load & Heuristic Critique Rubric

> Part of `ui-refinery`. Load on demand alongside `~/.gemini/config/skills/ui-refinery/SKILL.md` during Mode 2 (After) deep design critiques to evaluate visual hierarchy, cognitive load, Nielsen usability heuristics, and craftsmanship using observable evidence. Never duplicates or renumbers core rules `R-01`–`R-40`.

## When to Load

- Load when asked to critique, review, or assess an existing interface's UX quality, information hierarchy, visual clarity, or polish beyond a quick static scan.
- Always apply `Null-Action UI Triage` first (`GEMINI.md` Rule 8): never fabricate defects on an already-healthy interface.

## 1. Critique Protocol (Evidence Before Opinion)

1. **Read Direction First (`The brief wins`):** Inspect project `DESIGN.md` and the user's brief before judging style choices. Separate genuine defects from deliberate brand direction; never flag intentional aesthetic choices that pass Group 1 Hard Gates (`R-25`, `R-32`, `R-39`).
2. **Run Deterministic Sensors First:** Collect objective findings via `~/.gemini/config/skills/ui-refinery/scripts/check_ui_slop.py`, `~/.gemini/config/skills/ui-refinery/scripts/contrast-check.py`, and (when optional Playwright is installed) `~/.gemini/config/skills/ui-refinery/scripts/check_ui_matrix.py`.
3. **Assign Triage Tier:** Classify as `Pass — Healthy (No-Op)`, `Targeted Fix` (`1–3` localized issues across `<= 2` screens), or `Overhaul` (`>= 4` Hard Gate failures or systemic clusters across `>= 3` domains).

## 2. Five-Axis Critique Rubric

Evaluate only what is observable in code or rendered views, citing `file:line` or DOM selector proof for every issue:

| Axis | Core Questions | Failure Signals |
|---|---|---|
| **1. Visual Hierarchy & Scan Path** | Does the eye land on one clear focal point first? Do headings belong visually to the content they introduce? | Flat `14px–20px` type band at `ENERGY >= 3`, competing primary CTAs (`R-15`), inverted `headingRhythm`, cloned 3+ sibling card grids (`UI-1`), redundant eyebrow pills (`UI-17`). |
| **2. Cognitive Load & Information Architecture** | Can a first-time user identify the primary action within 3 seconds without reading filler? Are controls grouped cleanly? | Overloaded navigation (`> 7` ungrouped top-level items), wall-of-boxes card nesting (`UI-2`), prose lines exceeding `85` chars/line (`lineLength`), boilerplate FAQ/hype copy (`R-02`, `R-28`). |
| **3. Usability Heuristics & State Honesty** | Does every control match user expectations, prevent destructive errors, and show real system status? | Dead links or no-op buttons (`UI-5`, `R-24`), missing loading/empty/error/success states (`R-27`), cryptic errors lacking recovery actions, fabricated metrics or social proof (`R-17`, `R-18`, `R-36`). |
| **4. Contrast, Semantics & Affordance** | Is every glyph legible over its actual painted background, and is every control keyboard-operable? | Rendered `pixelContrast` failures over gradients/images (`R-25`), muddy `grayOnColor` text, `textOcclusion`, stuck `contentHiddenAtRest` reveals, stripped focus rings (`UI-7`, `R-32`), non-native clickable `<div>` (`UI-8`, `R-39`). |
| **5. Identity, Token Fidelity & Anti-Sterility** | Does the screen pass the logo-swap test without falling into AI slop or a sterile monochrome template? | Unmotivated purple gradients or decorative grids (`UI-3`, `UI-11`, `UI-18`), hardcoded `DESIGN.md` token drift (`UI-19`), inconsistent border radii (`R-11`), broken dark/light theme parity (`R-34`). |

## 3. Verdict Pass & Prioritized Output Format

End every Mode 2 critique with an explicit **Verdict Pass** so the user sees what must change versus what already works:

1. **Triage Verdict:** `Pass — Healthy (No-Op)` | `Targeted Fix` | `Overhaul`.
2. **Blocking Defects (`Hard Gate` / `HIGH`):** Numbered list with `file:line` (or viewport + selector), rule (`R-XX` / `UI-1`–`UI-14`, `UI-20`–`UI-24` / `pixelContrast`), observed proof, and minimal surgical fix.
3. **Advisory Polish (`Purpose-Gate` = `MEDIUM`, `Quality Locks` = `LOW`):** Numbered items citing `UI-15`–`UI-19` or extended matrix checks; label optional stylistic trade-offs strictly as options, not flaws.
4. **Preserve Untouched:** Explicitly list the healthy layout structure, tokens, copy, or interaction patterns that already work well and must not be disturbed during remediation.
5. **Verification Gap:** Name any check that could not run (for example, live Playwright viewport rendering when Playwright is not installed).
