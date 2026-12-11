# UI Refinery: Extended Rules, Slop Clusters, Liveliness & Functional Patterns

> Deep-dive companion to [../SKILL.md](../SKILL.md) (which holds the Delivery Gate, Two Usage Modes, compact `R-01`–`R-40` mandatory rules, structural scanner commands, and `/code-comments` hygiene). Load on demand when auditing AI slop clusters, calibrating Three Dials by product archetype, or checking detailed fix guidance for `R-01`–`R-40`.

---

## 1. The Craftsmanship Standard (`C-1`–`C-5`)

"Not slop" is the floor, not the goal. A design passes when it meets five preference-agnostic criteria. Use these as questions, not recipes:

### C-1 — Intentionality
Every visual and copy decision has a reason you can articulate. If the only reason is "it's the AI default", that is a red flag: revisit the decision.

### C-2 — Functional Completeness
Every interactive element works, or it does not exist. A button that cannot do anything is a defect, not decoration.

### C-3 — Content-Driven Composition
Every section exists because the product's content needs it, not because every AI landing page has one. Remove sections that only fill a template.

### C-4 — Resilience
The UI holds up in every state (default, loading, empty, error, success), every theme you ship, every breakpoint, and keyboard-only use.

### C-5 — Evidence Over Claims
Anything presented as fact (testimonials, statistics, security claims) is real and verifiable, or it is not shown at all.

---

## 2. Part 1: AI Slop Patterns (Warning Signs)

These are the most common patterns found in AI-generated designs. Use this table to **audit** your output: scan for clusters, then ask each one "what does this serve?" A single pattern from this list is fine if it serves a purpose, unless a **Hard Gate** rule in [../SKILL.md](../SKILL.md) forbids it (`R-02`, `R-03`, `R-17`, `R-18`, `R-23` to `R-28`, `R-32` to `R-40`). What makes a design slop is many of these appearing together with no reason. This is a **diagnostic scan, not a ban list**: Part 1 itself bans nothing, while Hard Gate rules are absolute and every other pattern must pass the purpose test.

| Domain | Common AI Slop Clusters | Deep-Dive Reference |
|--------|-------------------------|---------------------|
| **Visual & Color** | Generic blue-purple/pink gradients, stacked glassmorphism, uniform pill radii, floating shadows/glow everywhere, decorative grid backgrounds, trend-stacking, unmotivated dark mode, 5–7 unfocused colors, sterile white-and-thin-grey default, skeleton preview as product shot | [ui.md](./ui.md) |
| **Layout & Components** | Monotonous landing stack, 3+ identical copy-paste feature cards, default bento grid, fake terminal hero, uniform section spacing/rhythm, broken mobile overflow, template scroll animations, 3-step "How It Works", logo bars, 3-tier pricing with "Most Popular" badge, 4-column template footer | [ui.md](./ui.md), [layoutmobile.md](./layoutmobile.md) |
| **Copywriting & Content** | Em-dash hype cadence, generic CTAs ("Get Started", "Learn More"), buzzwords ("AI Powered", "Seamless", "Revolutionary"), fake statistics ("10K+ Users", "99.9% Uptime"), fake testimonials, fabricated SOC 2/ISO/speed claims, demo without a real product | [copywriting.md](./copywriting.md), [copywriting-patterns.md](./copywriting-patterns.md) |
| **Decorative Elements** | Sparkle/robot/orb AI icons, monotonous thin-stroke icon spam, colored left stripes on every card, decorative button arrows (`→`/`↗`), "AI Powered"/"New" capsule badges, redundant eyebrow pills above H1, unmotivated monospace headings, stock Undraw/3D blob art | [ui.md](./ui.md) |
| **Functionality & States** | Dead buttons/links/search bars, missing loading/empty/error/success states, fake demos, "Coming soon" placeholders, naive dark-mode inversion, missing `prefers-reduced-motion` support | Core `R-24`–`R-27`, `R-34`, `R-39` |
| **Identity & Originality** | Uninspired Linear/Stripe/Vercel clone, missing brand personality, safe corporate template with no point of view, second-order monochrome card-stack default | §4 below, [native-mobile.md](./native-mobile.md) |
| **Accessibility** | Low-contrast text, stripped focus outlines (`outline: none`), zoom lock (`user-scalable=no`), `< 44×44px` tap targets, clickable non-interactive `<div>`/`<span>`, missing `<img>` `alt`, placeholder-only unlabeled inputs, broken Tab order | [human-a11y.md](./human-a11y.md), [native-mobile.md](./native-mobile.md) |

---

## 3. Extended Rule Guidance & Fixes (`R-01` to `R-40`)

### Group 1: Hard Gate — Detailed Checks & Fixes
- **`R-02` Copywriting:** Banned words include *"Streamline", "supercharge", "unlock", "seamless", "revolutionary", "game-changing", "cutting-edge", "next-gen", "tailored", "elevate", "fast-paced world"*. State what the product actually does in plain language; delete information-free sentences. **Voice & Direction Scope:** governs copy authored by the agent. If the user provides a writing sample or brand guide with deliberate stylistic patterns (e.g. em dashes), follow the `R-37` conflict protocol: name the element, name the rule, and ask rather than silently scrubbing or retaining. Reference: [copywriting.md](./copywriting.md).
- **`R-03` Mobile Responsiveness:** Must hold at mobile (`320px–480px`) and tablet (`768px`) with zero `overflow-x`, no clipped cards, no colliding text, and touch targets `>= 44x44px`. Reference: [layoutmobile.md](./layoutmobile.md).
- **`R-17` Data & Numbers:** Never hardcode *"10,000+ users"*, *"99.9% uptime"*, or *"500M requests"*. Omit the counter section or show the real schema with an empty state.
- **`R-18` Testimonials:** Never invent reviews, quotes, or AI avatar photos. Replace missing reviews with real product capability demos or omit the section.
- **`R-23` Clarification & Visual Assets:** Use clean typography, authentic screenshots, or code blocks; ask the user before generating custom illustrations, diagrams, or image assets.
- **`R-24` Navigation:** Omit nonexistent pages from navigation rather than leaving `href="#"` placeholders.
- **`R-25` Color Contrast:** Minimum `4.5:1` for normal text, `3:1` for large text (`24px+` / `18pt` regular or `18.67px+` / `14pt` bold). Never place light grey on white or dark grey on dark; verify with `contrast-check.py`. Reference: [human-a11y.md](./human-a11y.md).
- **`R-26` Interactive Elements:** Every button, tab, link, toggle, and dropdown needs visible `:hover`, `:focus-visible`, `:active`, and `disabled` states; delete non-functional controls.
- **`R-27` UI States:** Build explicit Default, Loading, Empty, Error, and Success UI for every dynamic or data-fetching view.
- **`R-28` FAQ:** Omit boilerplate filler questions (*"What is X?"*, *"How do I get started?"*, *"Is there a free trial?"*) unless real product answers exist.
- **`R-32` Keyboard Accessibility:** Logical `Tab` order, visible focus rings (never `outline: none` without a replacement), `Enter`/`Space` activation, `Escape` modal dismissal. Reference: [human-a11y.md](./human-a11y.md).
- **`R-33` No File/CSS Patching via Scripts:** Fix stylesheets, component tokens, or utility classes directly at the source instead of injecting runtime `<style>` overrides from JavaScript.
- **`R-34` Every Theme You Ship Must Work:** Verify every card, input border, placeholder, and badge across both light and dark themes; never leave dark text on dark surfaces after toggling.
- **`R-35` Verify Before You Deliver:** Inspect rendered output at `375px`, `768px`, and `1280px`, test interactive flows, and check the console for errors.
- **`R-36` No Fabricated Claims:** Never fabricate SOC 2, ISO 27001, HIPAA, enterprise readiness, or unmeasured speedups (*"300% faster"*).
- **`R-37` Design Direction Required:** Follow `DESIGN.md` or explicit user instructions; if absent, ask the user or label the output a *"draft without direction"* at Energy 1 / Rhythm 1 / Motion 1.
- **`R-38` Real Content or Honest Placeholder:** When real data is unavailable, use explicit, self-evident placeholders (`[Customer Company Name]`, `[Invoice Total]`) instead of deceptive fake text.
- **`R-39` Accessible Semantics & Interaction Affordances:** Enabled clickable controls (`<button>`, `<summary>`, checkbox `<label>`, `[role="button"]`, links) use `cursor: pointer`; disabled controls use `cursor: not-allowed`. Use `<button type="button">` for actions and `<a href>` for real links instead of clickable `<div>`/`<span>` (custom widgets require full ARIA state + `R-32` keyboard support). Give icon-only controls `aria-label` or visually hidden text (`aria-hidden="true"` on the icon), accurate `alt` on `<img>` (`alt=""` if decorative), and visible `<label>` bindings on form controls. Expose non-color-only hover/active/disabled states, honor `prefers-reduced-motion: reduce`, and provide pause controls for animations `> 5s` (or continuous game canvases). Full HTML pages include `<html lang>`, unique `<title>`, landmarks (`header`, `nav`, `main`, `footer`), single `<h1>` with unbroken heading hierarchy, and never lock zoom (`user-scalable=no` / `maximum-scale=1`).
- **`R-40` Performance Mechanisms:** Explicit `width`/`height` or `aspect-ratio` on `<img>`, `<video>`, `<iframe>` and reserved space for async embeds/banners; render above-the-fold hero `<img>` in HTML with `fetchpriority="high"` and never `loading="lazy"`; keep non-critical scripts `defer`/`async` or interaction-loaded with pinned sources (`GEMINI.md` Rule 12, preserving only the host-required isolated `generative_ui` Tailwind allowance); never fabricate Lighthouse/Core Web Vitals scores (`"not measured"` when unprofiled).

### Group 2: Purpose-Gate — Banned AI Defaults Without Written Justification
- **`R-01` Color & Gradients:** Banned: full-page colored glow backgrounds and unearned purple/cyan gradients.
- **`R-04` Icons:** Banned: putting an icon next to every bullet or heading just to fill space.
- **`R-06` Typography:** Banned: `> 2` font families or monospace headings on non-developer products.
- **`R-07` Background:** Banned: decorative blueprint grids, dot matrices, and floating blur orbs unrelated to the domain.
- **`R-08` Button Arrows:** Banned: directional arrows (`→`/`↗`) on ordinary action buttons (*"Save →"*, *"Submit →"*).
- **`R-09` Badges:** Banned: decorative capsule badges (*"✨ AI Powered"*, *"New Feature"*) above every H1.
- **`R-10` Glassmorphism:** Banned: `backdrop-filter: blur()` on every card, footer, and sidebar (overlay surfaces only).
- **`R-12` Shadow:** Banned: huge, blurry, diffuse colored shadows making flat elements float aimlessly.
- **`R-13` Glow:** Banned: glowing borders around standard web cards and buttons (status indicators or diegetic game canvas feedback only).
- **`R-14` Feature Cards:** Banned: 3-column identical feature cards with icon, title, and 2 lines of generic text.
- **`R-19` Animations:** `0ms` at `MOTION 1`, `150ms–200ms` at `MOTION 2`, up to `300ms` at `MOTION 3+`, always guarded with `@media (prefers-reduced-motion: reduce)` and `window.matchMedia`. Continuous canvas loops (`MOTION 4–5`) are allowed inside `MODE: GAME & INTERACTIVE` viewports with a shake/flash reduction guard. Banned: looping animations, pulsing buttons, and random scroll slide-ins in `UTILITY`/`EDITORIAL`.
- **`R-22` Illustrations:** Banned: generic 3D blob people, floating isometric shapes, and stock Undraw art.

### Group 3: Quality Locks — Consistency Checks
- **`R-05` Layout & Page Structure:** Vary section density, visual weight, and layout; ban repeating (centered title + subtitle + 3 cards) down the whole page.
- **`R-11` Border Radius:** Single consistent scale (e.g. `4px/8px` technical, `8px/12px` consumer); never mix sharp rectangles with pill buttons and circular inputs.
- **`R-15` CTA:** One clear primary CTA per screen; ban 3 identical-weight competing hero buttons.
- **`R-16` Copywriting & Buzzwords:** Consistent, grounded tone with zero hype drift.
- **`R-20` Visual Identity:** Express one archetype aligned with `DESIGN.md` §2.1 (`Technical/Developer`, `Editorial/Showcase`, `Minimalist Corporate`, `Playful Consumer`, or `Game & Interactive Canvas`); never mix archetypes accidentally.
- **`R-21` Dark Mode:** Deliberate dark surface layers (e.g. `DESIGN.md` `#09090B`/`#18181B` or `#121212`/`#1E1E1E`, deferring to `DESIGN.md`); never pure `#000000` with blinding `#FFFFFF`.
- **`R-29` Color Palette:** `UTILITY`/`EDITORIAL` cap at 1 primary + 1 accent + neutrals; `MODE: GAME & INTERACTIVE` permits declared semantic gameplay tokens (health, mana, stamina, rarity) with zero raw uncalibrated RGB/CMY primaries (`#FF0000`, `#00FF00`, `#0000FF`, `#FFFF00`, `#FF00FF`, `#00FFFF`).
- **`R-30` Do Not Clone Popular Products:** Never blindly copy Stripe, Linear, or Vercel signatures unless directed.
- **`R-31` Every Decision Must Have a Reason:** Articulate a one-line reason for every major visual choice; revert unmotivated choices.

---

## 4. Liveliness Toolkit Reference (Three Dials, Levers & Archetype Design Reads)

### Three Dials (Required)

| Dial | Range | What It Controls | Low (1) | High (5) |
|---|---|---|---|---|
| **ENERGY** | 1 – 5 | Visual intensity, contrast, color punch, boldness | Monochromatic, subtle, quiet | High-contrast, bold accents, striking typography |
| **RHYTHM** | 1 – 5 | Layout variation, asymmetry, pacing changes | Predictable grid, uniform spacing | Varied section scales, intentional asymmetry, editorial rhythm |
| **MOTION** | 1 – 5 | Transition dynamics, interactive micro-feedback | Static, instantaneous state changes | Fluid page transitions, responsive micro-interactions, canvas loops |

### Levers (How Dials Become Visual Decisions)
1. **Scale:** Contrast between small labels and large display headings.
2. **Density:** Information density (compact vs. airy).
3. **Contrast:** Difference between surface levels and text colors.
4. **Type:** Expressive typography pairing.
5. **Spacing:** Deliberate rhythm in padding and margins.

### Design Read (How Dials Are Set by Archetype — `DESIGN.md` §2.1)
- **Developer / Technical Tool (`MODE: UTILITY`):** Energy: 2, Rhythm: 2, Motion: 2 (High density, neutral palette, fast micro-interactions).
- **B2B Enterprise (`MODE: UTILITY`):** Energy: 2, Rhythm: 3, Motion: 2 (Clean hierarchy, dependable structure, subtle transitions).
- **Consumer Product (`MODE: EDITORIAL`):** Energy: 4, Rhythm: 4, Motion: 3 (Warm palette, distinct identity, lively interaction).
- **Creative / Editorial (`MODE: EDITORIAL`):** Energy: 4, Rhythm: 5, Motion: 3 (Bold typography, asymmetrical grid, expressive layouts).
- **Game & Interactive Canvas (`MODE: GAME & INTERACTIVE`):** Energy: 4–5, Rhythm: 4, Motion: 4–5 (Diegetic HUD, Input Feedback Triad, atmospheric typography, continuous frame-loop vitality; see `~/.gemini/config/skills/game-engineering/SKILL.md`).

---

## 5. Functional Patterns

1. **Form Layouts:** Labels above inputs, clear inline validation errors, explicit submit states.
2. **Tables & Data Grids:** Monospace alignment for numbers, clear column sorting indicators, honest pagination or infinite scroll.
3. **Modal Dialogs:** Explicit close button, backdrop click dismissal, focus trapped inside the dialog.
