# UI Production Hardening Playbook

> Part of `ui-refinery`. Load on demand alongside `~/.gemini/config/skills/ui-refinery/SKILL.md` before shipping production web interfaces to harden overflow resilience, internationalization (i18n) and right-to-left (RTL) layouts, input edge cases, and browser-controlled surfaces. Never duplicates or renumbers core rules `R-01`–`R-40`.

## When to Load

- Load before final release or during a hardening pass on an existing feature screen, form flow, dashboard, or marketing page.
- Pair with [layoutmobile.md](./layoutmobile.md) for viewport breakpoints and [human-a11y.md](./human-a11y.md) for contrast and keyboard contracts.

## 1. Text Overflow, Long Strings & Numeric Extremes

- **Flex and Grid Shrinking (`min-w-0`):** Every flex or grid child holding dynamic text, breadcrumbs, titles, or badges needs `min-width: 0` (`min-w-0`) so long tokens wrap or truncate inside the column instead of forcing `overflowX` (`R-03`).
- **Unbroken Tokens (`40+` Characters):** Stress-test long emails, URLs, file paths, commit hashes, and single-word identifiers with `overflow-wrap: anywhere` (or `break-word`) on containers and explicit truncation (`text-overflow: ellipsis` + accessible full text on focus/detail view) only where truncation does not hide critical decision data.
- **Line Clamping Without Silent Data Loss:** Apply multi-line clamping (`line-clamp`) only on secondary previews, never on primary error messages, legal disclosures, or action labels.
- **Numeric Extremes:** Format currency, counts, percentages, and timestamps with `font-variant-numeric: tabular-nums` (`DESIGN.md` §4) and test `0`, negative values, `999,999,999.99`, and missing (`—`) placeholders so tables never wrap awkwardly or clip digits.

## 2. Internationalization (i18n) & Right-to-Left (RTL) Readiness

- **Text Expansion Budget (`+35%`):** Design buttons, tabs, nav links, and badges to tolerate `30%–40%` longer translations (German, Finnish, Turkish) without clipping, overlapping adjacent controls, or overflowing mobile viewports. Avoid fixed pixel widths on buttons and pills (`min-width` + padding instead).
- **CSS Logical Properties:** Prefer `margin-inline`, `padding-inline`, `inset-inline-start`, `border-inline-start`, `border-start-start-radius` (`rounded-s-*`), and `text-align: start` over hardcoded `left`/`right` offsets and physical corner radii so `dir="rtl"` flips layout geometry automatically.
- **Cursive RTL Script Integrity (`ar`, `fa`, `ur`):** Never apply positive `letter-spacing` to Arabic, Persian, or Urdu text (it disconnects joined cursive glyphs), and set `dir="rtl"` plus `lang` on the root rather than faking RTL via `text-align: right`.
- **Selective Icon Mirroring:** Mirror directional progression icons (back/forward arrows, chevrons, text-alignment icons) under `[dir="rtl"]`; never mirror brand marks, checkmarks, media playback controls, clocks, or numbers.
- **Locale-Safe Formatting:** Render dates, numbers, and currencies via `Intl.DateTimeFormat` and `Intl.NumberFormat` rather than hardcoded `MM/DD/YYYY` or `$` prefixes.

## 3. Interaction Resilience & State Extremes (`R-26`, `R-27`, `R-40`)

- **Idempotent Submission:** Disable submit actions immediately while an async mutation is in flight, show an explicit loading label (`Saving...`), and re-enable cleanly on error so double-clicks cannot duplicate writes.
- **Optimistic Rollback & Offline Honesty:** When applying optimistic UI updates, revert cleanly on failure and surface an actionable inline error naming what failed and how to retry (`R-27`).
- **Boundary Counts:** Verify views at `0` items (honest empty state with next action), `1` item (no broken pluralization or stretched single card), and `1,000+` items (pagination, virtualization, or bounded scroll container).
- **Layout Stability & Compositor-Only Motion:** Reserve explicit `width`/`height` or `aspect-ratio` on media and async embeds (`R-40`), animate `transform`/`opacity` rather than layout properties (`width`, `height`, `block-size`/`inline-size`, `top`/`left`/`inset`, `margin`, `padding`, `gap`), and keep content visible at rest (gate scroll reveals under a script-applied class like `.js .reveal`, `@media (scripting: enabled)`, or `@starting-style` so failed/late JS never ships a blank page).
- **Interactive Wiring Preservation (Refinement / Overhaul):** Before restructuring an existing screen, inventory its links, routes, form fields, event handlers, and `id`/`data-testid` hooks; verify after edits that zero existing interactive wiring was silently dropped.

## 4. Browser Surfaces & High-Contrast Modes (`DESIGN.md` §6.3)

- **Selection, Caret & Scrollbars:** Verify `::selection` (`>= 4.5:1`), `caret-color` (`>= 3:1`), theme-consistent `scrollbar-color`, and descender-clearing `text-underline-offset` across both light and dark themes (`R-34`).
- **Forced Colors & Contrast Preferences:** Check `@media (forced-colors: active)` and `@media (prefers-contrast: more)` so focus outlines, active tab indicators, and disabled states remain distinguishable when custom background fills are stripped by OS high-contrast mode.

## 5. Hardening Verification Commands

```bash
python3 ~/.gemini/config/skills/ui-refinery/scripts/check_ui_slop.py <target_dir> --mode auto --strict
python3 ~/.gemini/config/skills/ui-refinery/scripts/contrast-check.py "#FFFFFF" "#2563EB"
python3 ~/.gemini/config/skills/ui-refinery/scripts/check_ui_matrix.py <entry.html_or_loopback_url> --fail-on weak --json
```

*(When optional `plumb-guard` is installed on `PATH`, `plumb-guard ui-slop <target_dir> --mode auto` invokes the same static scanner.)*
