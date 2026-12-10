# Design System Documentation & `DESIGN.md` Authoring Playbook

> Part of `ui-refinery`. Load on demand alongside `~/.gemini/config/skills/ui-refinery/SKILL.md` when extracting an existing codebase's visual tokens into a project `DESIGN.md`, creating a new local `DESIGN.md`, or reconciling token drift. Never duplicates or renumbers core rules `R-01`–`R-40`.

## When to Load

- Load when a repository lacks a project-root `DESIGN.md`, when `UI-19` (`design-system-drift`) flags hardcoded values, or when an optional `plumb-guard doctor` check reports a stale workspace `DESIGN.md`.

## 1. Extract Ground-Truth Tokens Before Writing Prose

1. **Inventory Active Token Sources:** Inspect `:root` / `[data-theme]` CSS custom properties, `@theme` blocks, Tailwind config files (`tailwind.config.*`), and JSON token manifests (`tokens.json`, `design-tokens.json`).
2. **Reconcile Near-Duplicates:** Collapse accidental hex drift (e.g., `#2563EB` vs `#2462EA`) and inconsistent radii (`6px` vs `8px`) into one deliberate scale before recording tokens.
3. **Verify Every Text/Control Pair:** Run `~/.gemini/config/skills/ui-refinery/scripts/contrast-check.py` (or the `ui-refinery_contrast` MCP tool when available) on every foreground/background pair and record exact ratios in `Measured Contrast Pairs` (`R-25`, `R-34`).

## 2. Canonical Project `DESIGN.md` Structure

Use canonical 1-level YAML frontmatter with **double-quoted** hex colors (unquoted `#RRGGBB` parses as a YAML comment) so both static `UI-19` token-drift checks and cross-tool exports read the file deterministically:

```yaml
---
name: "<Project Name> Design Contract"
description: "Concise domain and visual direction summary"
colors:
  light-canvas: "#FFFFFF"
  light-surface: "#F8FAFC"
  light-text: "#0F172A"
  accent: "#2563EB"
  dark-canvas: "#09090B"
  dark-surface: "#18181B"
  dark-text: "#F4F4F5"
fonts:
  sans: "system-ui, -apple-system, sans-serif"
  mono: "ui-monospace, SFMono-Regular, monospace"
font-sizes:
  caption: "12px"
  body: "16px"
  display: "56px"
rounded:
  sm: "4px"
  md: "8px"
spacing:
  xs: "4px"
  sm: "8px"
  md: "16px"
  lg: "24px"
---
```

Follow the frontmatter with concise, decision-grounded Markdown sections:
1. `# <Project Name> Design Contract` with `Mode: UTILITY | EDITORIAL | GAME & INTERACTIVE` and `Dial: ENERGY [1-5] / RHYTHM [1-5] / MOTION [1-5]`.
2. **Context & Personality ("What We Are Not"):** Audience, product domain, explicit visual anti-goals, and aesthetic direction (`R-37`).
3. **Color Palette & `Measured Contrast Pairs`:** Light and dark token tables plus the five-column table (`Pair | Foreground | Background | Ratio | Minimum`) matching frontmatter `colors`.
4. **Typography, Spacing & Touch Targets:** Maximum 2 font families (`R-06`), relative `rem`/`clamp()` scale, `4px`/`8px` spacing scale, and `>= 44x44px` touch minimum (`R-03`).
5. **Component States & Browser Surfaces:** Five data states (`R-27`), interactive control states including neutral disabled surfaces (`R-26`), and `::selection` / `caret-color` / scrollbar / `text-underline-offset` rules (`DESIGN.md` §6.3).

## 3. Drift Enforcement & Reasoned Exceptions

- **Check Drift Against `DESIGN.md`:** Run the static scanner against project UI sources with an explicit `--design-md` path to surface advisory `UI-19` (`design-system-drift`) findings:

```bash
python3 ~/.gemini/config/skills/ui-refinery/scripts/check_ui_slop.py src/ --design-md DESIGN.md --strict
python3 ~/.gemini/config/skills/ui-refinery/scripts/check_ui_slop.py src/ --design-md DESIGN.md --check-unused-ignores
```

- **Granular Reasoned Ignores:** When a single value intentionally diverges from `DESIGN.md` (for example, a partner brand mark or syntax-highlighting token), document the exact rule and rationale via `plumbwork-ui-ignore-next-line UI-19: <reason>` or project `.plumbwork-ui-ignore.json` `ignoreValues`. Never silence blocking `UI-1`–`UI-14` or `UI-20`–`UI-24` defects globally, and prune stale ignores whenever `--check-unused-ignores` reports them.
- **Keep `DESIGN.md` Fresh:** Whenever you rotate a palette token, font family, or radius scale in CSS/Tailwind config, update both the YAML frontmatter and `Measured Contrast Pairs` in `DESIGN.md` in the same change so project diagnostics stay green.
