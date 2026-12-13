# native-mobile — Native Mobile UI Quality & Accessibility Reference

> **Upstream Attribution (MIT):** Native mobile tell taxonomy and optional external scanner workflow adapted from [erkamyaman/unslop-anything](https://github.com/erkamyaman/unslop-anything) (`v4.0.0`, MIT License, Copyright (c) 2026 Erkam Yaman), integrated with Plumbwork's `ui-refinery` core contract and `GEMINI.md` Rules 8 and 12. Full license notices ship in `THIRD_PARTY_NOTICES.md`.

> Part of the `ui-refinery` system. Load on demand alongside the `ui-refinery` core skill (`~/.gemini/config/skills/ui-refinery/SKILL.md`) when building or auditing native iOS (`SwiftUI`, `UIKit`), Android (`Jetpack Compose`, XML Views), `React Native`, or `Flutter` interfaces. Because `check_ui_slop.py` inspects web markup and CSS only (`UI-1`–`UI-24`), this module extends `ui-refinery` across native mobile codebases (Swift, Kotlin/Android XML, React Native, and Dart/Flutter).

---

## 1. The "New Generic AI Default" Diagnostic (Second-Order Mobile Slop)

Avoiding neon purple gradients and obvious marketing hype is only half the filter. Modern AI-generated mobile screens frequently collapse into a **second-order monochrome template**:

- **Uniform hairline cards everywhere:** every settings row, KPI, and feed item wrapped in identical `1px`-bordered rounded boxes (`RoundedRectangle`, `Card`, `Surface`, bordered `View`) instead of native grouped lists, sections, or typographic whitespace (`R-05`, `R-14`).
- **Flat typographic register:** title, subtitle, and metadata clustered within a narrow `13–18 pt/sp` band with weak weight/scale separation and hardcoded sizes that ignore platform Dynamic Type / font-scale settings (`R-06`, `R-39`).
- **Generic floating chrome:** decorative frosted/blur tab bars, pill badges above every screen title, identical thin-stroke icon grids, and card-in-card nesting replacing genuine platform ergonomics (`R-04`, `R-09`, `R-10`).
- **Web navigation leaked into mobile apps:** breadcrumb trails (`Breadcrumbs`, `IonBreadcrumbs`) rendered inside phone screens instead of native navigation stacks and back gestures (`R-03`, `R-24`).
- **Null-Action Calibration (`GEMINI.md` Rule 8):** Before rewriting an existing native screen, verify whether it actually violates Hard Gate rules (`Group 1`, zero waivers) or clusters multiple unmotivated tells. If a screen is already idiomatic, accessible, and legible on both themes and text scales, classify it as **Pass — Healthy (No-Op)** rather than forcing cosmetic churn.

---

## 2. Platform-Specific Tells & Native Fixes

### SwiftUI & UIKit (iOS / iPadOS)
- **Hardcoded Font Sizes Breaking Dynamic Type (`R-03`, `R-39`):**
  - *Tell:* `.font(.system(size: 15))`, `.font(.custom(..., fixedSize: ...))`, or `UIFont.systemFont(ofSize:)` across body and controls, plus fixed `.frame(height: 44)` clipping enlarged text.
  - *Fix:* Use semantic text styles (`.body`, `.headline`, `.title2`) or `@ScaledMetric` / `UIFontMetrics.default.scaledFont(for:)`, and allow multi-line wrapping with flexible heights.
- **Unlabeled Icon Buttons, Disabled Back Gestures & Undersized Hit Targets (`R-03`, `R-39`):**
  - *Tell:* `Button { ... } label: { Image(systemName: "gear") }` with no `.accessibilityLabel(...)`, `navigationItem.hidesBackButton = true` / `setHidesBackButton(true, ...)` breaking edge-swipe back navigation, or clickable icons smaller than `44×44 pt`.
  - *Fix:* Attach `.accessibilityLabel("Settings")`, mark decorative SF Symbols `.accessibilityHidden(true)`, preserve native edge-swipe back navigation, and enforce `.frame(minWidth: 44, minHeight: 44)` with `.contentShape(Rectangle())`.
- **Nested Card Surfaces & Material Overuse (`R-10`, `R-14`):**
  - *Tell:* `.background(.ultraThinMaterial)` or repeated UIKit `UIBlurEffect` stacked across cards/headers/sheets, or bordered `RoundedRectangle` cards nested inside cards instead of native `List` / `Form` / `Section`.
  - *Fix:* Reserve materials for translucent navigation bars and overlays; use native grouped `List` / `Section` or whitespace separation for content hierarchy.
- **Raw Color Primaries & Broken Dark Mode (`R-21`, `R-25`, `R-34`):**
  - *Tell:* Literal `Color.red`/`Color.purple`/fixed hex values that lose WCAG AA contrast (`4.5:1` body, `3:1` large) in Dark Mode or High Contrast mode.
  - *Fix:* Define adaptive Asset Catalog / semantic tokens (`Color.primary`, `Color.secondary`, named brand assets with Light + Dark + High Contrast variants) and check `@Environment(\.accessibilityReduceMotion)` before non-essential animations (`R-19`).

### Jetpack Compose & Android XML
- **Non-Scaling Text & Missing Content Descriptions (`R-03`, `R-39`):**
  - *Tell:* Text sized in `.dp` (`android:textSize="14dp"`) instead of `.sp`, or `Icon`/`Image`/`ImageButton`/`ImageView` with `contentDescription = null` (or missing `android:contentDescription`) on meaningful actions (or noisy descriptions like `"icon"` on decorative graphics).
  - *Fix:* Always size typography in `.sp` via `MaterialTheme.typography` or `android:textSize="...sp"`; supply concise action descriptions (`contentDescription` / `android:contentDescription`) for interactive icons and `contentDescription = null` / `android:importantForAccessibility="no"` strictly for purely decorative graphics.
- **Raw `Modifier.clickable` & Undersized Touch Targets (`R-03`, `R-32`, `R-39`):**
  - *Tell:* `Box(Modifier.clickable { ... })` or clickable `LinearLayout`/`ImageView` with no semantic button role and `< 48.dp` (`< 48dp`) touch bounds.
  - *Fix:* Prefer native `Button`, `IconButton`, or `Surface(onClick = ...)` with `Modifier.sizeIn(minWidth = 48.dp, minHeight = 48.dp)` (or `minimumInteractiveComponentSize()`), and in XML Views set `android:minWidth="48dp"` and `android:minHeight="48dp"` (or `TouchDelegate`).
- **Hardcoded Hex Colors & Card-in-Card Nesting (`R-14`, `R-21`, `R-34`):**
  - *Tell:* `Color(0xFF000000)` / `Color(0xFFFFFFFF)` or XML `#000000`/`#FFFFFF` bypassing `MaterialTheme.colorScheme` / `?attr/colorSurface` (breaking dark theme and Dynamic Color), or nested `Card { Card { ... } }` / `MaterialCardView` blocks.
  - *Fix:* Bind surfaces and text to `MaterialTheme.colorScheme` tokens (`surface`, `surfaceVariant`, `onSurface`, `onSurfaceVariant`) or XML `?attr/` theme attributes, and replace nested cards with `HorizontalDivider` or spacing (`16.dp–24.dp`).
- **Unbounded Loop Animations & Unvirtualized Scrolling Columns (`R-19`, `R-40`):**
  - *Tell:* `infiniteRepeatable` or XML `android:repeatCount="infinite"` shimmer/pulse/bounce left running on static CTAs or badges regardless of Android animator duration scale, or `forEach`/`forEachIndexed` rendering large collections inside a scrolling `Column` instead of `LazyColumn`.
  - *Fix:* Restrict infinite motion to genuine loading states (`ProgressIndicator` / `ProgressBar`), guard decorative transitions when `Settings.Global.ANIMATOR_DURATION_SCALE == 0f`, and virtualize long lists with `LazyColumn` / `RecyclerView`.

### React Native
- **Unaccessible Pressables & Small Hit Boxes (`R-03`, `R-39`):**
  - *Tell:* `<TouchableOpacity>` / `<Pressable>` missing `accessibilityRole="button"` and `accessibilityLabel`, or `< 44×44 dp` icon targets without `hitSlop`.
  - *Fix:* Declare `accessibilityRole`, `accessibilityLabel`, and `accessibilityState={{ disabled, selected }}`; enforce minimum `44×44 dp` bounds or add `hitSlop` on compact controls.
- **Disabled Font Scaling & Hardcoded Safe Areas (`R-03`, `R-39`):**
  - *Tell:* `allowFontScaling={false}` on body text, or magic `paddingTop: 44` / `marginBottom: 34` instead of safe-area insets.
  - *Fix:* Keep `allowFontScaling` enabled (cap extreme overflow gracefully via `maxFontSizeMultiplier` only where layout geometry genuinely requires it) and wrap top-level screens with `SafeAreaView` / `useSafeAreaInsets()`.
- **Unvirtualized Lists & Shadow Stacking (`R-12`, `R-14`, `R-27`):**
  - *Tell:* `ScrollView` rendering large `.map()` card arrays with heavy `elevation` + `shadowOpacity` on every row and no empty/error/loading states.
  - *Fix:* Use `FlatList` / `SectionList` with explicit `ListEmptyComponent`, error retry state, and hairline separators rather than floating boxed cards; honor `AccessibilityInfo.isReduceMotionEnabled()`.

### Flutter
- **Raw `GestureDetector` Without Semantics (`R-03`, `R-32`, `R-39`):**
  - *Tell:* `GestureDetector(onTap: ...)` wrapping a `Container` without `Semantics(button: true, label: ...)`, keyboard focus (`Focus`/`Actions`), or `48×48` logical-pixel touch size.
  - *Fix:* Use Material/Cupertino interactive widgets (`FilledButton`, `IconButton`, `InkWell`, `ListTile`) that ship built-in semantics, focus traversal, and `48×48` touch targets (`kMinInteractiveDimension`).
- **Blocked Text Scaling, Unvirtualized Lists & Missing Semantic Labels (`R-03`, `R-39`):**
  - *Tell:* `MediaQuery.withNoTextScaling`, `MediaQuery.withClampedTextScaling(maxScaleFactor: 1)`, or `TextScaler.noScaling` blocking user text size, `List.generate` inside a `SingleChildScrollView` instead of `ListView.builder`, or `Image` / `Icon` omitting `semanticLabel` (or `excludeFromSemantics: true` on decorative art).
  - *Fix:* Preserve user `TextScaler` across flexible layouts (`Expanded`, `Flexible`, scrollable containers), use `ListView.builder` for long lists, and provide explicit `semanticLabel` on meaningful visuals.
- **Blur/Card Overload & Uncalibrated Colors (`R-10`, `R-14`, `R-21`, `R-34`):**
  - *Tell:* Repeated `BackdropFilter(filter: ImageFilter.blur(...))` or nested `Card` widgets with hardcoded `Colors.purple` / `Colors.grey[300]` ignoring `Theme.of(context).colorScheme`.
  - *Fix:* Derive colors from `Theme.of(context).colorScheme` across both light and dark `ThemeData`, cap blur overlays at `<= 2` per screen, and respect `MediaQuery.disableAnimationsOf(context)` (`R-19`).

---

## 3. Optional Version-Pinned Static Pre-Scan (`unslop-anything` `v4.0.0`, MIT)

When Node `18+` is available and the **user explicitly opts in** to cloning an external static scanner for Swift, Kotlin, XML, Dart, React Native, Flutter `.arb` / iOS `.strings` / `.xcstrings` copy files, and web files, you may optionally run `erkamyaman/unslop-anything` strictly at the **pinned tag `v4.0.0`** verified against its audited 40-character commit SHA (`8d23bbf9f3dbe877ebd1f934147da6d534c17b06`).

- **Supply-Chain Pinning (`GEMINI.md` Rule 12):** Never run unpinned `npx -y unslop-anything@latest`, unpinned `npm install`, `curl | bash`, or unverified moving tags. Obtain explicit user opt-in before network cloning, use a private `mktemp -d` directory with automatic cleanup (`set -euo pipefail`), verify `HEAD` against the audited 40-hex commit SHA for `v4.0.0` before executing `detect.js`, and never write to fixed shared temp directories:

```bash
# Optional pinned pre-scan (Node 18+; requires explicit user opt-in; never use unpinned npx/@latest)
set -euo pipefail
AUDITED_SHA="8d23bbf9f3dbe877ebd1f934147da6d534c17b06"
tmp_dir="$(mktemp -d)"
trap 'rm -rf "$tmp_dir"' EXIT
git clone --branch v4.0.0 --depth 1 https://github.com/erkamyaman/unslop-anything.git "$tmp_dir"
[ "$(git -C "$tmp_dir" rev-parse HEAD)" = "$AUDITED_SHA" ]
node "$tmp_dir/skills/unslop-anything/scripts/detect.js" <target_dir>
```

- **Hard Gate & Waiver Boundary:** Plumbwork does **not** adopt `.unslop-anything/chart.md` project waiver files. Core `Group 1: Hard Gate` rules (`R-02`, `R-03`, `R-17`, `R-18`, `R-23`–`R-28`, `R-32`–`R-40`) remain absolute with zero agent-editable waivers. Treat external scanner output as diagnostic input and verify every finding at `file:line`.
- **Manual Fallback (`GEMINI.md` Rule 8):** When Node `18+` or the pinned `v4.0.0` checkout is unavailable, skip the external CLI cleanly without installing packages, apply Section 2's platform checklist manually alongside core `ui-refinery` Delivery Gate Blocks 1–4, and record `unslop-anything v4.0.0 static scan` under `Not verified`.

---

## 4. Native Mobile Supplement Checklist

Run alongside the core `ui-refinery` Delivery Gate (`~/.gemini/config/skills/ui-refinery/SKILL.md`):

- [ ] Dynamic Type / `sp` / `allowFontScaling` / `TextScaler` verified without text clipping or horizontal overflow (`R-03`, `R-39`)
- [ ] All interactive controls meet minimum touch bounds (`44×44 pt/dp` iOS/RN, `48×48 dp/lp` Android/Flutter) with explicit accessibility role & label (`R-03`, `R-39`)
- [ ] Both Light and Dark themes use semantic palette tokens meeting WCAG AA contrast (`4.5:1` body, `3:1` large; `R-25`, `R-34`)
- [ ] Reduced-motion preference (`accessibilityReduceMotion` / `ANIMATOR_DURATION_SCALE` / `isReduceMotionEnabled` / `disableAnimationsOf`) suppresses non-essential motion (`R-19`)
- [ ] Zero card-in-card nesting (`R-14`), blur capped at `<= 2` overlays (`R-10`), and all 5 UI states (`default`, `loading`, `empty`, `error`, `success`) implemented (`R-27`)
- [ ] Right-to-left (RTL) locales use platform logical layout edges (`leading`/`trailing`, Compose `start`/`end` & `LocalLayoutDirection`, Flutter `Directionality`/`EdgeInsetsDirectional`, RN `I18nManager`) with zero cursive `letter-spacing` breakage (`R-03`, `R-39`)
- [ ] Simulator/emulator or device visual verification explicitly reported as verified or declared under `Not verified` (`R-35`, `GEMINI.md` Rule 8)
