#!/usr/bin/env python3
"""
skills/ui-refinery/scripts/check_ui_slop.py — Deterministic scanner for structural UI/CSS/JSX/HTML slop
Part of Plumbwork (https://github.com/tozhax/plumbwork)
Python standard library only; runs on Python 3.10 and later.

Rule families:
  UI-1  Cloned sibling card grid      (3+ consecutive sibling containers with identical card/box class signature)
  UI-2  Nested card-in-card           (bordered/shadowed card container nested inside another card container)
  UI-3  Unearned AI visual tells      (purple/pink HSL/OKLCH/OKLAB gradients, decorative blurred blobs, >2 backdrop-blur layers, continuous bounce/ping)
  UI-4  Programmer-art game primaries (raw #FF0000/#00FF00/#0000FF/#FFFF00/#FF00FF/#00FFFF in game/canvas files)
  UI-5  Dead interactive stubs        (href="#", href="javascript:void(0)", empty onClick={() => {}} handlers)
  UI-6  Viewport zoom disabled        (<meta name="viewport"> with user-scalable=no or maximum-scale < 2, or root touch-action blocking pinch-zoom)
  UI-7  Focus outline removed         (outline: none/0, outline-none, or outline-hidden without visible focus replacement)
  UI-8  Clickable non-interactive     (<div|span|article|section> click handler missing both role and tabIndex)
  UI-9  Image missing alt             (<img> without alt, decorative aria-hidden/presentation/none, or spread props)
  UI-10 Unlabeled placeholder input   (<input>/<textarea> placeholder-only without bound <label> or accessible name)
  UI-11 Gradient text                 (background-clip: text / bg-clip-text paired with CSS/Tailwind gradient) [blocking]
  UI-12 Side-stripe accent tab        (thick colored single-side border >=3px on rounded container; exempts blockquote/td/th/alert/status/menuitem/callout/notice/toast/timeline) [blocking]
  UI-13 Skipped heading hierarchy     (sequential heading jump e.g. <h1> -> <h3> in the same file) [blocking]
  UI-14 Typography legibility         (extreme negative tracking <=-0.05em on non-headings or all-caps body <p> >=60 chars) [blocking]
  UI-15 Hard offset drop shadow       (zero-blur hard offset shadow e.g. 4px 4px 0 outside game mode) [advisory]
  UI-16 Thin border + wide shadow     (1px border paired with wide soft shadow >=16px blur / shadow-lg..2xl) [advisory]
  UI-17 Repetitive kicker / eyebrow   (eyebrow/kicker/uppercase pill immediately preceding <h1>-<h3>) [advisory]
  UI-18 Decorative pattern background (repeating-linear-gradient stripes or 2-axis CSS grid outside game mode) [advisory]
  UI-19 DESIGN.md token drift         (hardcoded CSS color/font/radius/font-size outside project DESIGN.md tokens) [advisory]
  UI-20 Hidden at rest                (.reveal*/.fade-*/.aos-init/[data-reveal|gsap] opacity: 0 without .js guard, @starting-style, @media (scripting: enabled), or scripting: none fallback; exempts overlays) [blocking]
  UI-21 Hover without focus           (interactive :hover / hover: declared with zero :focus / :focus-visible / focus: rules in file) [blocking]
  UI-22 Layout-property animation     (CSS transition or @keyframes animating width/height/block-size/inline-size/top/left/right/bottom/inset/gap/margin/padding outside game mode) [blocking]
  UI-23 Placeholder content           (stock placeholder avatar/image domains, v0 /placeholder*.{svg,jpg,png,webp}, or Lorem ipsum/John Doe/Jane Doe/Acme Corp text, exempting input/textarea placeholder attrs) [blocking]
  UI-24 RTL physical sides & tracking (physical left/right CSS/Tailwind sides, offsets, corner radii, or positive Arabic/Persian/Urdu letter-spacing in RTL files) [blocking]

Usage:
  python3 skills/ui-refinery/scripts/check_ui_slop.py PATH [PATH ...]
  cat index.html | python3 skills/ui-refinery/scripts/check_ui_slop.py - --mode game
  python3 skills/ui-refinery/scripts/check_ui_slop.py src/ --mode utility --summary
  python3 skills/ui-refinery/scripts/check_ui_slop.py src/ --json
  python3 skills/ui-refinery/scripts/check_ui_slop.py src/ --sarif --strict

Exit codes: 0 clean (or advisory-only without --strict), 1 blocking findings (or advisory with --strict / unused ignores with --check-unused-ignores), 2 read or argument error.
"""

from __future__ import annotations

import argparse
import bisect
import colorsys
import fnmatch
import json
import math
import os
import re
import stat
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

SCAN_EXTENSIONS = {".html", ".htm", ".jsx", ".tsx", ".vue", ".svelte", ".css"}
SKIP_DIRS = frozenset({
    "node_modules", ".git", "dist", "build", ".next", "coverage",
    "__pycache__", ".venv", "venv", "target", "vendor",
})
MAX_SCAN_FILE_BYTES = 2 * 1024 * 1024
MAX_DESIGN_MD_BYTES = 256 * 1024
MAX_IGNORE_CONFIG_BYTES = 64 * 1024
_PROJECT_ROOT_MARKERS = (".git", "package.json", "pyproject.toml", "Cargo.toml", ".harness")
MODES = ("auto", "utility", "editorial", "game")


@dataclass(frozen=True)
class RuleSpec:
    rule_id: str
    category: str
    severity: str
    description: str
    fix_hint: str
    blocking: bool = True


RULES: Dict[str, RuleSpec] = {
    "UI-1": RuleSpec(
        "UI-1",
        "layout-symmetry",
        "high",
        "Cloned sibling card grid (3+ consecutive sibling containers with identical card/box class signature)",
        "Sibling Symmetry Cap (R-05 / R-14): break 3+ identical card clones into an asymmetric split, open table, or hairlined list.",
    ),
    "UI-2": RuleSpec(
        "UI-2",
        "boxification",
        "high",
        "Nested card-in-card boxification (bordered/shadowed card container inside another card container)",
        "Anti-Boxification (R-05 / R-14): remove the inner or outer card border/shadow and separate sub-groups with spacing or a 1px hairline.",
    ),
    "UI-3": RuleSpec(
        "UI-3",
        "visual-tells",
        "medium",
        "Unearned AI visual tell (purple/pink HSL/OKLCH/OKLAB gradient, decorative blurred hero blob, >2 backdrop-blur layers, or continuous bounce/ping animation)",
        "R-01 / R-10 / R-13 / R-19: remove decorative purple/pink gradients and blurred hero blobs, cap backdrop-blur at 2 per view, and restrict bounce/ping to live status.",
    ),
    "UI-4": RuleSpec(
        "UI-4",
        "game-vitality",
        "high",
        "Uncalibrated programmer-art RGB/CMY primary hex literal in game or canvas code",
        "R-29 / Game & Interactive Canvas Vitality: replace raw #FF0000/#00FF00/#0000FF/#FFFF00/#FF00FF/#00FFFF with cohesive palette tokens.",
    ),
    "UI-5": RuleSpec(
        "UI-5",
        "dead-interaction",
        "high",
        "Dead interactive stub (href=\"#\", javascript:void(0), or no-op click handler)",
        "R-24 / R-26 / R-35: wire the control to real state/navigation or remove the unimplemented interactive element.",
    ),
    "UI-6": RuleSpec(
        "UI-6",
        "zoom-disabled",
        "high",
        "Viewport meta or page-root touch-action disables pinch-to-zoom (user-scalable=no, maximum-scale < 2, or html/body/:root/* touch-action: none/pan-*)",
        "R-39 / WCAG 1.4.4: remove user-scalable=no, set maximum-scale >= 2 (or omit it), and avoid zoom-blocking touch-action on html/body/:root/* (use manipulation or include pinch-zoom).",
    ),
    "UI-7": RuleSpec(
        "UI-7",
        "focus-removed",
        "high",
        "Focus outline removed (outline: none/0, outline-none, or outline-hidden) without a visible focus replacement",
        "R-32 / WCAG 2.4.7: pair outline removal with a visible focus replacement (:focus-visible outline, box-shadow, outline-offset, or focus-visible:ring).",
    ),
    "UI-8": RuleSpec(
        "UI-8",
        "clickable-non-interactive",
        "high",
        "Clickable non-interactive container (<div|span|article|section>) missing both role and tabIndex",
        "R-39 / R-32: use native <button type=\"button\"> or <a href>, or add explicit role and keyboard tabIndex support.",
    ),
    "UI-9": RuleSpec(
        "UI-9",
        "img-missing-alt",
        "high",
        "<img> element missing alt attribute without decorative ARIA/role or spread exemption",
        "R-39 / WCAG 1.1.1: add descriptive alt text to <img>, or alt=\"\" / aria-hidden=\"true\" / role=\"presentation\" for decorative images.",
    ),
    "UI-10": RuleSpec(
        "UI-10",
        "unlabeled-placeholder-input",
        "high",
        "<input>/<textarea> uses placeholder without a bound <label> or accessible name",
        "R-39 / WCAG 3.3.2: wrap the control in <label>, bind <label for/htmlFor> to its id, or set aria-label/aria-labelledby/title.",
    ),
    "UI-11": RuleSpec(
        "UI-11",
        "gradient-text",
        "high",
        "Gradient text fill (background-clip: text / bg-clip-text paired with a gradient)",
        "R-01 / R-06: replace decorative gradient text with solid high-contrast foreground color and typographic weight/scale.",
        blocking=True,
    ),
    "UI-12": RuleSpec(
        "UI-12",
        "side-tab",
        "medium",
        "Colored single-side accent stripe (>=3px border-left/right) on a rounded container",
        "R-05 / R-11: remove the side-stripe accent bar on rounded boxes; use a full subtle border, surface tint, or leading icon/label.",
        blocking=True,
    ),
    "UI-13": RuleSpec(
        "UI-13",
        "skipped-heading",
        "high",
        "Heading hierarchy skips a level (e.g. <h1> directly followed by <h3>)",
        "R-06 / R-39 / WCAG 1.3.1: keep heading levels sequential (h1 -> h2 -> h3) and style visual size via CSS classes instead of skipping levels.",
        blocking=True,
    ),
    "UI-14": RuleSpec(
        "UI-14",
        "typo-legibility",
        "medium",
        "Legibility hazard: extreme negative letter-spacing (<=-0.05em on non-headings) or all-caps body paragraph (>=60 chars)",
        "R-06 / DESIGN.md §4: keep non-heading tracking above -0.04em and render body paragraphs in normal sentence case.",
        blocking=True,
    ),
    "UI-15": RuleSpec(
        "UI-15",
        "hard-offset-shadow",
        "advisory",
        "Hard zero-blur offset drop shadow (e.g. 4px 4px 0) outside game mode",
        "R-12: replace zero-blur hard offset shadows with soft elevation shadows or a subtle 1px border unless neobrutalism is pinned in DESIGN.md.",
        blocking=False,
    ),
    "UI-16": RuleSpec(
        "UI-16",
        "thin-border-wide-shadow",
        "advisory",
        "Double elevation combining a 1px border with a wide soft shadow (>=16px blur / shadow-lg..2xl)",
        "R-12 / DESIGN.md §3: declare elevation once — use either a subtle border for flat surfaces or a shadow for overlays, not both.",
        blocking=False,
    ),
    "UI-17": RuleSpec(
        "UI-17",
        "kicker-eyebrow",
        "advisory",
        "Repetitive kicker/eyebrow label or uppercase pill badge immediately preceding a heading",
        "R-09 / R-05: remove boilerplate eyebrow pills above headings and let the heading establish section hierarchy directly.",
        blocking=False,
    ),
    "UI-18": RuleSpec(
        "UI-18",
        "decorative-pattern-bg",
        "advisory",
        "Decorative repeating-linear-gradient stripes or 2-axis CSS grid background outside game mode",
        "R-07: remove decorative striped or blueprint-grid CSS backgrounds unless backed by an actual canvas, map, or measuring tool.",
        blocking=False,
    ),
    "UI-19": RuleSpec(
        "UI-19",
        "design-system-drift",
        "advisory",
        "Hardcoded CSS color, font-family, border-radius, or font-size deviates from project DESIGN.md tokens",
        "DESIGN.md §3–4: reference declared DESIGN.md CSS variables/tokens or update DESIGN.md intentionally.",
        blocking=False,
    ),
    "UI-20": RuleSpec(
        "UI-20",
        "hidden-at-rest",
        "high",
        "Scroll-reveal element (.reveal*/.fade-*/.aos-init/[data-reveal|gsap]) hidden at rest (opacity: 0 without .js guard, @starting-style, @media (scripting: enabled), or scripting: none fallback)",
        "R-40 / harden.md §3: gate scroll-reveal opacity: 0 under a script-applied root class (.js .reveal), @media (scripting: enabled), @starting-style, or a paired @media (scripting: none) fallback so failed/late JS never ships a blank page.",
        blocking=True,
    ),
    "UI-21": RuleSpec(
        "UI-21",
        "hover-no-focus",
        "high",
        "Interactive :hover or Tailwind hover: declared with zero :focus/:focus-visible/focus:/focus-visible: rules in file",
        "R-26 / R-32: pair interactive hover states with visible keyboard :focus-visible / focus-visible: styles.",
        blocking=True,
    ),
    "UI-22": RuleSpec(
        "UI-22",
        "animate-layout",
        "medium",
        "CSS transition or @keyframes animates layout-reflow property (width/height/block-size/inline-size/top/left/right/bottom/inset/gap/margin/padding) outside game mode",
        "R-19 / R-40 / harden.md §3: animate compositor-only transform/opacity instead of layout-reflow properties.",
        blocking=True,
    ),
    "UI-23": RuleSpec(
        "UI-23",
        "placeholder-content",
        "high",
        "Stock placeholder avatar/image URL, v0 /placeholder asset, or dummy text (Lorem ipsum, John/Jane Doe, Acme Corp) in rendered content",
        "R-17 / R-18: replace placeholder URLs and dummy copy with authentic domain data or explicit empty states.",
        blocking=True,
    ),
    "UI-24": RuleSpec(
        "UI-24",
        "rtl-physical",
        "high",
        "Physical horizontal CSS/Tailwind side, offset, corner radius, or positive cursive letter-spacing in an RTL file",
        "R-03 / harden.md §2: use CSS/Tailwind logical properties (margin-inline/padding-inline/inset-inline/border-start-*-radius/ms-/me-/ps-/pe-/start-/end-/rounded-s/rounded-e/text-start) and zero positive letter-spacing on Arabic/Persian/Urdu text.",
        blocking=True,
    ),
}

RULE_ORDER = {rid: idx for idx, rid in enumerate(RULES)}


@dataclass(frozen=True)
class UnusedIgnore:
    source: str       # "inline" | "config"
    rule_id: str
    location: str
    detail: str
    reason: str

    def to_dict(self) -> Dict[str, object]:
        return {
            "source": self.source,
            "rule_id": self.rule_id,
            "location": self.location,
            "detail": self.detail,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class Finding:
    rule_id: str
    category: str
    severity: str
    line_number: int
    excerpt: str
    matched_span: str
    fix_hint: str

    def to_dict(self) -> Dict[str, object]:
        return {
            "rule_id": self.rule_id,
            "category": self.category,
            "severity": self.severity,
            "line_number": self.line_number,
            "excerpt": self.excerpt,
            "matched_span": self.matched_span,
            "fix_hint": self.fix_hint,
        }


@dataclass(frozen=True)
class FileReport:
    path: str
    mode: str
    lines: int
    findings: List[Finding]
    unused_ignores: List[UnusedIgnore] = field(default_factory=list)

    @property
    def blocking_findings(self) -> List[Finding]:
        return [f for f in self.findings if RULES[f.rule_id].blocking]

    @property
    def advisory_findings(self) -> List[Finding]:
        return [f for f in self.findings if not RULES[f.rule_id].blocking]

    def to_dict(self) -> Dict[str, object]:
        out: Dict[str, object] = {
            "path": self.path,
            "mode": self.mode,
            "lines": self.lines,
            "findings": [f.to_dict() for f in self.findings],
        }
        if self.unused_ignores:
            out["unused_ignores"] = [u.to_dict() for u in self.unused_ignores]
        return out


# ---------------------------------------------------------------------------
# Tag & token helpers
# ---------------------------------------------------------------------------

CONTAINER_TAGS = {"div", "article", "section", "li", "aside"}
EXEMPT_BOUNDARY_TAGS = {"table", "thead", "tbody", "tr", "td", "th", "dialog", "form"}
SELF_CLOSING_TAGS = {
    "area", "base", "br", "col", "embed", "hr", "img", "input",
    "link", "meta", "param", "source", "track", "wbr",
}

TAG_TOKEN_RE = re.compile(
    r"<(?P<close>/)?(?P<tag>[a-zA-Z][a-zA-Z0-9_-]*)"
    r"(?P<attrs>(?:[^<>\"'{}]|\"[^\"]*\"|'[^']*'|\{[^{}]*(?:\{[^{}]*\}[^{}]*)*\})*?)"
    r"(?P<self>/)?>",
    re.DOTALL,
)

CLASS_ATTR_RE = re.compile(
    r"\b(?:class|className)\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|\{\s*[\"']([^\"']*)[\"']\s*\})",
    re.DOTALL,
)
ROLE_ATTR_RE = re.compile(r"\brole\s*=\s*[\"']([^\"']+)[\"']", re.IGNORECASE)
STYLE_ATTR_RE = re.compile(r"(?<![a-zA-Z0-9_-])style\s*=\s*(?:\"([^\"]*)\"|'([^']*)')", re.IGNORECASE | re.DOTALL)
DRAGGABLE_ATTR_RE = re.compile(
    r"\bdraggable(?:\s*=\s*(?:[\"']true[\"']|\{\s*true\s*\}))?(?=\s|/|>|$)",
    re.IGNORECASE,
)

CARD_CLASS_TOKEN_RE = re.compile(
    r"^(?:"
    r"card|panel|tile|box|bento(?:-card|-item)?|metric-card|stat-card|feature-card|"
    r"rounded(?:-[a-z0-9]+)?|border(?:-[a-z0-9/]+)?|shadow(?:-[a-z0-9]+)?|"
    r"ring(?:-[0-9]+)?|bg-[a-z0-9/_-]+|p-[0-9]+|px-[0-9]+|py-[0-9]+"
    r")$",
    re.IGNORECASE,
)

BOX_BORDER_SHADE_RE = re.compile(
    r"^(?:"
    r"card|panel|tile|bento(?:-card|-item)?|metric-card|stat-card|feature-card|"
    r"border|border-[248]|border-[a-z]+-[0-9]{2,3}(?:/[0-9]+)?|"
    r"shadow|shadow-(?:sm|md|lg|xl|2xl|inner)|ring-1|ring-2"
    r")$",
    re.IGNORECASE,
)

BOX_SURFACE_RE = re.compile(
    r"^(?:"
    r"card|panel|tile|bento(?:-card|-item)?|metric-card|stat-card|feature-card|"
    r"rounded(?:-(?:md|lg|xl|2xl|3xl))?|bg-[a-z0-9/_-]+"
    r")$",
    re.IGNORECASE,
)

INLINE_BOX_STYLE_RE = re.compile(
    r"(?:border\s*:\s*(?!none\b|0\b)[^;]+|box-shadow\s*:\s*(?!none\b)[^;]+)",
    re.IGNORECASE,
)

# UI-3 patterns (Tailwind gradient classes + HSL/OKLCH/OKLAB CSS gradient stop & decorative-blob detection)
TAILWIND_AI_GRADIENT_RE = re.compile(
    r"\b(?:from|via|to)-(?:purple|violet|indigo|pink|fuchsia)-[0-9]{2,3}(?:/[0-9]{1,3})?\b",
    re.IGNORECASE,
)
TAILWIND_ARB_GRADIENT_RE = re.compile(
    r"\b(?:from|via|to)-\[([^\]\s]{3,80})\]",
    re.IGNORECASE,
)
_TW_BLOB_POS_TOKENS = frozenset({"absolute", "fixed"})
_TW_BLOB_BLUR_RE = re.compile(r"^blur(?:-(?:sm|md|lg|xl|2xl|3xl|\[[^\]\s]+\]))?$", re.IGNORECASE)
_TW_BLOB_CHROMATIC_BG_RE = re.compile(
    r"^(?:bg-(?:purple|violet|indigo|pink|fuchsia|blue|cyan|sky|teal|emerald|green|amber|orange|rose|red|lime|yellow)(?:-[0-9]{2,3})?(?:/[0-9]{1,3})?"
    r"|bg-(?:gradient|linear)-to-[a-z]+|bg-radial(?:-.*)?|from-(?:purple|violet|indigo|pink|fuchsia|blue|cyan|sky|teal|emerald|green|amber|orange|rose|red|lime|yellow)(?:-[0-9]{2,3})?(?:/[0-9]{1,3})?)$",
    re.IGNORECASE,
)
# Exported backward-compatible union matching both Tailwind classes and CSS linear-gradient stops
AI_GRADIENT_RE = re.compile(
    r"\b(?:from|via|to)-(?:purple|violet|indigo|pink|fuchsia)-[0-9]{2,3}\b"
    r"|linear-gradient\([^)]*(?:purple|violet|indigo|pink|fuchsia|#667eea|#764ba2|#a855f7|#8b5cf6|#ec4899|#6366f1|#4f46e5)[^)]*\)",
    re.IGNORECASE,
)

CSS_GRADIENT_START_RE = re.compile(
    r"\b(?:repeating-)?(?:linear|radial|conic)-gradient\s*\(",
    re.IGNORECASE,
)
_CSS_AI_GRADIENT_NAMED_RE = re.compile(
    r"\b(?:purple|violet|blueviolet|darkviolet|darkorchid|mediumorchid|orchid|"
    r"mediumpurple|rebeccapurple|indigo|slateblue|mediumslateblue|magenta|fuchsia|deeppink|hotpink)\b",
    re.IGNORECASE,
)
_CSS_HEX_COLOR_RE = re.compile(r"(?<![0-9a-fA-F])#([0-9a-fA-F]{3,4}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})\b")
_CSS_RGB_FUNC_RE = re.compile(r"\brgba?\s*\(((?:[^()]|\([^()]*\)){1,160})\)", re.IGNORECASE)
_CSS_HSL_FUNC_RE = re.compile(r"\bhsla?\s*\(((?:[^()]|\([^()]*\)){1,160})\)", re.IGNORECASE)
_CSS_OKLCH_FUNC_RE = re.compile(r"\boklch\s*\(((?:[^()]|\([^()]*\)){1,160})\)", re.IGNORECASE)
_CSS_OKLAB_FUNC_RE = re.compile(r"\boklab\s*\(((?:[^()]|\([^()]*\)){1,160})\)", re.IGNORECASE)
_MAX_GRADIENT_SPAN_CHARS = 1024


def _iter_css_gradients(text: str) -> Iterable[Tuple[int, str, str]]:
    """Yields `(start_offset, full_gradient_span, inner_body)` using balanced-paren scanning (scanning up to cap)."""
    n = len(text)
    for m in CSS_GRADIENT_START_RE.finditer(text):
        start = m.start()
        body_start = m.end()
        depth = 1
        idx = body_start
        limit = min(n, body_start + _MAX_GRADIENT_SPAN_CHARS)
        while idx < limit and depth > 0:
            ch = text[idx]
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
            idx += 1
        if depth == 0:
            yield start, text[start:idx], text[body_start : idx - 1]
        elif idx > body_start:
            yield start, text[start:idx], text[body_start:idx]


def _parse_alpha_token(raw: str) -> float:
    tok = raw.strip()
    if tok.endswith("%"):
        val = float(tok[:-1]) / 100.0
    else:
        val = float(tok)
    if not math.isfinite(val):
        raise ValueError("non-finite alpha")
    return max(0.0, min(1.0, val))


def _rgb_to_hsl_deg(r: float, g: float, b: float) -> Tuple[float, float, float]:
    h, l, s = colorsys.rgb_to_hls(max(0.0, min(1.0, r)), max(0.0, min(1.0, g)), max(0.0, min(1.0, b)))
    return (h * 360.0) % 360.0, s, l


def _parse_hex_to_hsl(hex_digits: str) -> Optional[Tuple[float, float, float]]:
    ln = len(hex_digits)
    if ln in (3, 4):
        r = int(hex_digits[0] * 2, 16) / 255.0
        g = int(hex_digits[1] * 2, 16) / 255.0
        b = int(hex_digits[2] * 2, 16) / 255.0
        if ln == 4 and (int(hex_digits[3] * 2, 16) / 255.0) <= 0.05:
            return None
        return _rgb_to_hsl_deg(r, g, b)
    if ln in (6, 8):
        r = int(hex_digits[0:2], 16) / 255.0
        g = int(hex_digits[2:4], 16) / 255.0
        b = int(hex_digits[4:6], 16) / 255.0
        if ln == 8 and (int(hex_digits[6:8], 16) / 255.0) <= 0.05:
            return None
        return _rgb_to_hsl_deg(r, g, b)
    return None


def _split_css_color_channels(inner: str) -> Optional[List[str]]:
    """Splits RGB/HSL color function channels and suppresses stops with numeric alpha <= 0.05."""
    if "/" in inner:
        chan_part, alpha_part = inner.split("/", 1)
        try:
            if _parse_alpha_token(alpha_part) <= 0.05:
                return None
        except ValueError:
            pass  # symbolic alpha (e.g. `none`, `var(--alpha)`) defaults to opaque (1.0)
        parts = [p for p in re.split(r"[\s,_]+", chan_part.strip()) if p]
    else:
        parts = [p for p in re.split(r"[\s,_]+", inner.strip()) if p]
        if len(parts) >= 4:
            try:
                if _parse_alpha_token(parts[3]) <= 0.05:
                    return None
            except ValueError:
                pass
    return parts[:3] if len(parts) >= 3 else None


def _parse_rgb_func_to_hsl(inner: str) -> Optional[Tuple[float, float, float]]:
    parts = _split_css_color_channels(inner)
    if parts is None:
        return None
    rgb: List[float] = []
    for tok in parts:
        try:
            val = float(tok[:-1]) / 100.0 if tok.endswith("%") else float(tok) / 255.0
        except ValueError:
            return None
        if not math.isfinite(val):
            return None
        rgb.append(val)
    return _rgb_to_hsl_deg(rgb[0], rgb[1], rgb[2])


def _parse_hsl_func_to_hsl(inner: str) -> Optional[Tuple[float, float, float]]:
    parts = _split_css_color_channels(inner)
    if parts is None:
        return None
    h_deg = _parse_hue_deg(parts[0])
    if h_deg is None:
        return None
    s_tok, l_tok = parts[1], parts[2]
    try:
        s = float(s_tok.rstrip("%")) / 100.0
        l = float(l_tok.rstrip("%")) / 100.0
    except ValueError:
        return None
    if not (math.isfinite(s) and math.isfinite(l)):
        return None
    return h_deg, max(0.0, min(1.0, s)), max(0.0, min(1.0, l))


def _extract_gradient_stop_hsls(grad_body: str) -> List[Tuple[float, float, float]]:
    stops: List[Tuple[float, float, float]] = []
    for m in _CSS_HEX_COLOR_RE.finditer(grad_body):
        parsed = _parse_hex_to_hsl(m.group(1))
        if parsed is not None:
            stops.append(parsed)
    for m in _CSS_RGB_FUNC_RE.finditer(grad_body):
        parsed = _parse_rgb_func_to_hsl(m.group(1))
        if parsed is not None:
            stops.append(parsed)
    for m in _CSS_HSL_FUNC_RE.finditer(grad_body):
        parsed = _parse_hsl_func_to_hsl(m.group(1))
        if parsed is not None:
            stops.append(parsed)
    return stops


def _parse_hue_deg(h_tok: str) -> Optional[float]:
    tok = h_tok.strip().lower()
    if tok == "none":
        return None
    try:
        if tok.endswith("turn"):
            val = float(tok[:-4]) * 360.0
        elif tok.endswith("grad"):
            val = float(tok[:-4]) * 0.9
        elif tok.endswith("rad"):
            val = math.degrees(float(tok[:-3]))
        elif tok.endswith("deg"):
            val = float(tok[:-3])
        else:
            val = float(tok)
    except ValueError:
        return None
    if not math.isfinite(val):
        return None
    return val % 360.0


def _is_ai_oklch_stop(l_val: float, chroma: float, h_deg: float) -> bool:
    """True for purple/indigo/violet/magenta/pink OKLCH stops while keeping blue, teal, green, red, and neutrals quiet."""
    if not (math.isfinite(l_val) and math.isfinite(chroma) and math.isfinite(h_deg)):
        return False
    return 268.0 <= h_deg <= 355.0 and chroma >= 0.08 and 0.20 <= l_val <= 0.90


def _parse_css_channel_float(raw: str, *, pct_scale: float) -> Optional[float]:
    tok = raw.strip().lower()
    if tok == "none":
        return 0.0
    try:
        val = float(tok[:-1]) * pct_scale if tok.endswith("%") else float(tok)
    except ValueError:
        return None
    return val if math.isfinite(val) else None


def _parse_oklch_func_is_ai(inner: str) -> bool:
    parts = _split_css_color_channels(inner)
    if parts is None:
        return False
    l_val = _parse_css_channel_float(parts[0], pct_scale=0.01)
    chroma = _parse_css_channel_float(parts[1], pct_scale=0.004)
    h_deg = _parse_hue_deg(parts[2])
    if l_val is None or chroma is None or h_deg is None:
        return False
    return _is_ai_oklch_stop(l_val, chroma, h_deg)


def _parse_oklab_func_is_ai(inner: str) -> bool:
    parts = _split_css_color_channels(inner)
    if parts is None:
        return False
    l_val = _parse_css_channel_float(parts[0], pct_scale=0.01)
    a_val = _parse_css_channel_float(parts[1], pct_scale=0.004)
    b_val = _parse_css_channel_float(parts[2], pct_scale=0.004)
    if l_val is None or a_val is None or b_val is None:
        return False
    chroma = math.hypot(a_val, b_val)
    h_deg = math.degrees(math.atan2(b_val, a_val)) % 360.0
    return _is_ai_oklch_stop(l_val, chroma, h_deg)


def _is_ai_purple_indigo_gradient(grad_body: str) -> bool:
    """Detects unearned AI purple/indigo/violet/magenta/pink CSS gradients via HSL/OKLCH/OKLAB hue-range math."""
    if _CSS_AI_GRADIENT_NAMED_RE.search(grad_body):
        return True
    for m in _CSS_OKLCH_FUNC_RE.finditer(grad_body):
        if _parse_oklch_func_is_ai(m.group(1)):
            return True
    for m in _CSS_OKLAB_FUNC_RE.finditer(grad_body):
        if _parse_oklab_func_is_ai(m.group(1)):
            return True
    stops = _extract_gradient_stop_hsls(grad_body)
    bridge_hits = 0
    max_bridge_hue = 0.0
    for h_deg, sat, light in stops:
        if 235.0 <= h_deg <= 335.0 and sat >= 0.30 and 0.15 <= light <= 0.88:
            return True
        if 225.0 <= h_deg <= 335.0 and sat >= 0.35 and 0.20 <= light <= 0.85:
            bridge_hits += 1
            if h_deg > max_bridge_hue:
                max_bridge_hue = h_deg
    return bridge_hits >= 2 and max_bridge_hue >= 232.0

BACKDROP_BLUR_RE = re.compile(
    r"\bbackdrop-blur(?:-[a-z0-9]+)?\b|backdrop-filter\s*:\s*blur\(",
    re.IGNORECASE,
)

CONTINUOUS_BOUNCE_RE = re.compile(
    r"\banimate-(?:bounce|ping|spin-slow)\b",
    re.IGNORECASE,
)

STATUS_EXEMPT_RE = re.compile(
    r"\b(?:aria-busy|role\s*=\s*[\"']status[\"']|loading|spinner|skeleton)\b",
    re.IGNORECASE,
)

# UI-4 patterns (raw programmer-art RGB/CMY primaries)
RAW_PRIMARY_HEX_RE = re.compile(
    r"(?<![0-9a-fA-F])#(?:ff0000|00ff00|0000ff|ffff00|ff00ff|00ffff)\b",
    re.IGNORECASE,
)

CANVAS_SIGNAL_RE = re.compile(
    r"<canvas\b|\.getContext\s*\(\s*[\"'](?:2d|webgl|webgl2)[\"']|\brequestAnimationFrame\s*\(",
    re.IGNORECASE,
)

# UI-5 patterns (dead interactive stubs)
DEAD_HREF_RE = re.compile(
    r"\bhref\s*=\s*(?:[\"'](?:#|javascript:\s*void\(0\)?;?|javascript:\s*;?)[\"']|[\"']\s*[\"'])",
    re.IGNORECASE,
)

EMPTY_ONCLICK_RE = re.compile(
    r"\bon[Cc]lick\s*=\s*(?:"
    r"\{\s*\([^)]*\)\s*=>\s*\{\s*(?:/\*.*?\*/\s*)?\}\s*\}|"
    r"\{\s*\(\)\s*=>\s*(?:null|undefined|false)\s*\}|"
    r"[\"']\s*(?:return\s+false\s*;?|void\(0\)\s*;?)?\s*[\"']"
    r")",
    re.DOTALL,
)

# UI-6..UI-10 patterns (ultra-low-FP deterministic web/a11y checks; O(N) lexers)
_VIEWPORT_NO_ZOOM_RE = re.compile(r"(?<![a-zA-Z0-9_-])user-scalable\s*=\s*(?:no|0|false)\b", re.IGNORECASE)
_VIEWPORT_MAX_SCALE_RE = re.compile(
    r"(?<![a-zA-Z0-9_-])maximum-scale\s*=\s*([0-9]+(?:\.[0-9]+)?|\.[0-9]+)",
    re.IGNORECASE,
)

_CSS_STR_OR_COMMENT_RE = re.compile(
    r"\"[^\"\\]*(?:\\.[^\"\\]*)*\"|'[^'\\]*(?:\\.[^'\\]*)*'|/\*[\s\S]*?(?:\*/|$)"
)
_CSS_IMPORTANT_TAIL_RE = re.compile(r"\s*!important\s*$", re.IGNORECASE)
_CSS_ZERO_WIDTH_PREFIX_RE = re.compile(r"^0(?:px|rem|em)?(?:\s|$)")
_CSS_KEYFRAME_SEL_RE = re.compile(r"^(?:from|to|[0-9]+(?:\.[0-9]+)?%)$", re.IGNORECASE)
_CSS_PSEUDO_STRIP_RE = re.compile(r":(?:focus-visible|focus-within|focus|active|hover|visited|link)\b", re.IGNORECASE)

_CLASS_EXPR_RE = re.compile(
    r"(?<![a-zA-Z0-9_-])(?:class|className)\s*=\s*\{([^{}]*(?:\{[^{}]*\}[^{}]*)*)\}",
    re.DOTALL,
)
_QUOTED_STR_IN_EXPR_RE = re.compile(r"\"([^\"\\]*(?:\\.[^\"\\]*)*)\"|'([^'\\]*(?:\\.[^'\\]*)*)'|`([^`\\]*(?:\\.[^`\\]*)*)`")
_TW_OUTLINE_NONE_RE = re.compile(
    r"^(?:(?:focus|focus-visible|focus-within):)?outline-(?:none|0|hidden)$",
    re.IGNORECASE,
)
_TW_FOCUS_REPLACEMENT_RE = re.compile(
    r"^(?:"
    r"(?:focus-visible|focus|focus-within):ring(?!-(?:0|none|\[0(?:px|rem|em)?\])$)(?:-(?:[a-z0-9/_-]+|\[[^\]\s]+\]))?|"
    r"(?:focus-visible|focus):outline(?:-(?!none$|0$|hidden$|\[0(?:px|rem|em)?\]$)(?:[a-z0-9/_-]+|\[[^\]\s]+\]))?|"
    r"(?:focus-visible:|focus:)?outline-offset-(?:[a-z0-9/_-]+|\[[^\]\s]+\])|"
    r"(?:focus-visible|focus):shadow-(?!none$)(?:[a-z0-9/_-]+|\[[^\]\s]+\])"
    r")$",
    re.IGNORECASE,
)
_JSX_STYLE_ATTR_RE = re.compile(
    r"(?<![a-zA-Z0-9_-])style\s*=\s*\{\s*\{([^{}]*)\}\s*\}",
    re.DOTALL,
)
_JSX_OUTLINE_NONE_RE = re.compile(
    r"(?<![a-zA-Z0-9_-])outline\s*:\s*(?:[\"'](?:none|0(?:px|rem|em)?)[\"']|0\b)",
    re.IGNORECASE,
)
_JSX_BOX_SHADOW_RE = re.compile(
    r"(?<![a-zA-Z0-9_-])boxShadow\s*:\s*(?:\"([^\"]*)\"|'([^']*)'|([^,}\s]+))",
    re.IGNORECASE,
)
_JSX_OUTLINE_OFFSET_RE = re.compile(r"(?<![a-zA-Z0-9_-])outlineOffset\s*:", re.IGNORECASE)

_CLICK_HANDLER_ATTR_RE = re.compile(
    r"(?:^|\s)(?:onclick\$?|@click(?:\.[a-zA-Z0-9_-]+)*|(?:v-on|x-on):click(?:\.[a-zA-Z0-9_-]+)*|"
    r"on:click(?:\|[a-zA-Z0-9_-]+)*|\(click\))\s*=",
    re.IGNORECASE,
)
_SPREAD_ATTR_RE = re.compile(r"\{\s*\.\.\.|(?<![a-zA-Z0-9_-])v-bind\s*=", re.IGNORECASE)
_STOP_PROPAGATION_RE = re.compile(
    r"\bstopPropagation\b|"
    r"(?:^|\s)(?:@|(?:v-on|x-on):)click(?:\.[a-zA-Z0-9_-]+)*\.stop\b|"
    r"(?:^|\s)on:click(?:\|[a-zA-Z0-9_-]+)*\|stopPropagation\b",
    re.IGNORECASE,
)
_ARIA_HIDDEN_TRUE_RE = re.compile(
    r"(?<![a-zA-Z0-9_-])aria-hidden\s*=\s*(?:[\"']true[\"']|\{\s*true\s*\})",
    re.IGNORECASE,
)
_ARIA_HIDDEN_BARE_RE = re.compile(r"(?<![a-zA-Z0-9_-])aria-hidden(?![a-zA-Z0-9_-])(?!\s*=)", re.IGNORECASE)
_HIDDEN_TRUE_RE = re.compile(
    r"(?<![a-zA-Z0-9_-])hidden\s*=\s*(?:[\"'](?:hidden|true|)[\"']|\{\s*true\s*\})",
    re.IGNORECASE,
)
_HIDDEN_BARE_RE = re.compile(r"(?<![a-zA-Z0-9_-])hidden(?![a-zA-Z0-9_-])(?!\s*=)", re.IGNORECASE)
_IMG_ELEMENT_TAGS = frozenset({
    "img", "IMG", "Image", "NuxtImg", "nuxt-img", "NUXT-IMG", "v-img", "V-IMG", "ion-img", "ION-IMG",
})


def _mask_attr_values(attrs: str) -> str:
    """Linear O(N) masker replacing quoted strings and `{...}` expressions in tag attrs with spaces."""
    n = len(attrs)
    out: List[str] = []
    i = 0
    quote: Optional[str] = None
    brace_depth = 0
    while i < n:
        ch = attrs[i]
        if quote is not None:
            if ch == "\\" and brace_depth > 0 and i + 1 < n:
                out.append("  ")
                i += 2
                continue
            if ch == quote:
                quote = None
            out.append("\n" if ch == "\n" else " ")
            i += 1
            continue
        if ch in ("\"", "'") or (ch == "`" and brace_depth > 0):
            quote = ch
            out.append(" ")
            i += 1
            continue
        if ch == "{":
            brace_depth += 1
            out.append(" ")
            i += 1
            continue
        if ch == "}" and brace_depth > 0:
            brace_depth -= 1
            out.append(" ")
            i += 1
            continue
        out.append(" " if brace_depth > 0 and ch != "\n" else ch)
        i += 1
    return "".join(out)


def _has_hidden_or_aria_hidden(attrs: str) -> bool:
    if _ARIA_HIDDEN_TRUE_RE.search(attrs) or _HIDDEN_TRUE_RE.search(attrs):
        return True
    bare_attrs = _mask_attr_values(attrs)
    return bool(_ARIA_HIDDEN_BARE_RE.search(bare_attrs) or _HIDDEN_BARE_RE.search(bare_attrs))


def _has_nonempty_aria_label(attrs: str) -> bool:
    if not _HAS_ARIA_LABEL_ATTR_RE.search(attrs):
        return False
    for attr_name in ("aria-label", "aria-labelledby"):
        static_val = _extract_attr_value(attrs, attr_name)
        if static_val is not None:
            if static_val.strip():
                return True
            continue
        if _bound_attr_re((attr_name,)).search(attrs):
            return True
    return False


def _bound_attr_re(names: Sequence[str], *, svelte_shorthand: Optional[str] = None) -> re.Pattern[str]:
    alt = "|".join(re.escape(n) for n in names)
    pat = rf"(?:^|\s)(?::|v-bind:)?(?:{alt})\s*=|(?:^|\s)\[(?:attr\.)?(?:{alt})\]\s*="
    if svelte_shorthand:
        pat += rf"|\{{\s*{re.escape(svelte_shorthand)}\s*\}}"
    return re.compile(pat, re.IGNORECASE)


def _bound_id_or_for_re(names: Sequence[str]) -> re.Pattern[str]:
    alt = "|".join(re.escape(n) for n in names)
    return re.compile(
        rf"(?:^|\s)(?:(?::|v-bind:)?(?:{alt})|\[(?:attr\.)?(?:{alt})\])\s*=\s*"
        r"(?:\"([^\"]+)\"|'([^']+)'|\{\s*[\"']([^\"']+)[\"']\s*\}|\{\s*([a-zA-Z_$][a-zA-Z0-9_$.]*)\s*\})",
        re.IGNORECASE | re.DOTALL,
    )


_HAS_ROLE_OR_TABINDEX_RE = _bound_attr_re(("role", "tabindex"))
_HAS_ALT_ATTR_RE = _bound_attr_re(("alt",), svelte_shorthand="alt")
_HAS_PLACEHOLDER_ATTR_RE = _bound_attr_re(("placeholder",), svelte_shorthand="placeholder")
_HAS_ACCESSIBLE_NAME_ATTR_RE = _bound_attr_re(("aria-label", "aria-labelledby", "title"))
_HAS_ARIA_LABEL_ATTR_RE = _bound_attr_re(("aria-label", "aria-labelledby"))
_LABEL_FOR_ATTR_RE = _bound_id_or_for_re(("for", "htmlFor"))
_ELEM_ID_ATTR_RE = _bound_id_or_for_re(("id",))
_NON_TEXT_INPUT_TYPES = frozenset({"hidden", "submit", "button", "reset", "image"})


def _space_mask(span: str) -> str:
    return re.sub(r"[^\n]", " ", span)


def _mask_css_comments(css_text: str) -> str:
    """Linear O(N) newline-preserving CSS /* ... */ stripper skipping quoted strings."""
    return _CSS_STR_OR_COMMENT_RE.sub(
        lambda m: _space_mask(m.group(0)) if m.group(0).startswith("/*") else m.group(0),
        css_text,
    )


def _scan_markup_regions(text: str, *, is_jsx: bool) -> Tuple[str, List[Tuple[int, str]]]:
    """
    Single-pass O(N) lexer processing HTML comments, JSX/JS comments, <script>, and <style>
    in strict document order (handling self-closing <script ... /> / <style ... /> and unclosed EOF).
    Returns `(masked_markup, [(style_body_offset, style_body_text), ...])`.
    """
    n = len(text)
    low = text.lower()
    out: List[str] = []
    style_blocks: List[Tuple[int, str]] = []
    i = 0

    def _find_tag_end(start: int) -> Tuple[int, bool]:
        j = start
        quote: Optional[str] = None
        while j < n:
            ch = text[j]
            if quote is not None:
                if ch == "\\" and quote != "" and j + 1 < n:
                    j += 2
                    continue
                if ch == quote:
                    quote = None
                j += 1
                continue
            if ch in ("\"", "'"):
                quote = ch
                j += 1
                continue
            if ch == ">":
                k = j - 1
                while k >= start and text[k] in " \t\r\n":
                    k -= 1
                return j, (k >= start and text[k] == "/")
            j += 1
        return n, False

    def _at_jsx_comment_boundary(idx: int) -> bool:
        k = idx - 1
        while k >= 0 and text[k] in " \t":
            k -= 1
        if k < 0 or text[k] == "\n":
            return True
        return text[k] in (">", "}", ";") and k < idx - 1

    while i < n:
        ch = text[i]
        # 1. HTML comment <!-- ... --> (unclosed runs to EOF)
        if ch == "<" and text.startswith("<!--", i):
            end = text.find("-->", i + 4)
            stop = n if end == -1 else end + 3
            out.append(_space_mask(text[i:stop]))
            i = stop
            continue

        # 2. <script ...> or <style ...>
        if ch == "<" and (low.startswith("<script", i) or low.startswith("<style", i)):
            is_script = low.startswith("<script", i)
            name_len = 7 if is_script else 6
            after = i + name_len
            if after < n and text[after] in " \t\r\n/>":
                gt_idx, is_self = _find_tag_end(after)
                if gt_idx >= n:
                    out.append(_space_mask(text[i:n]))
                    i = n
                    continue
                if is_self:
                    out.append(_space_mask(text[i : gt_idx + 1]))
                    i = gt_idx + 1
                    continue
                body_start = gt_idx + 1
                close_tag = "</script" if is_script else "</style"
                search_pos = body_start
                close_start = -1
                close_end = n
                while True:
                    cand = low.find(close_tag, search_pos)
                    if cand == -1:
                        break
                    after_c = cand + len(close_tag)
                    while after_c < n and text[after_c] in " \t\r\n":
                        after_c += 1
                    if after_c < n and text[after_c] == ">":
                        close_start = cand
                        close_end = after_c + 1
                        break
                    search_pos = cand + len(close_tag)
                body_end = close_start if close_start != -1 else n
                if not is_script and body_end > body_start:
                    style_blocks.append((body_start, text[body_start:body_end]))
                out.append(_space_mask(text[i:close_end]))
                i = close_end
                continue

        # 3. JSX block comment {/* ... */}
        if ch == "{":
            j = i + 1
            while j < n and text[j] in " \t\r\n":
                j += 1
            if j + 1 < n and text[j] == "/" and text[j + 1] == "*":
                end = text.find("*/", j + 2)
                if end == -1:
                    out.append(_space_mask(text[i:n]))
                    i = n
                    continue
                k = end + 2
                while k < n and text[k] in " \t\r\n":
                    k += 1
                stop = k + 1 if (k < n and text[k] == "}") else end + 2
                out.append(_space_mask(text[i:stop]))
                i = stop
                continue

        # 4. JSX/JS comments (line-leading or post->/}/; trailing)
        if is_jsx and ch == "/" and i + 1 < n and _at_jsx_comment_boundary(i):
            nxt = text[i + 1]
            if nxt == "/":
                nl = text.find("\n", i + 2)
                stop = n if nl == -1 else nl
                out.append(_space_mask(text[i:stop]))
                i = stop
                continue
            if nxt == "*":
                end = text.find("*/", i + 2)
                stop = n if end == -1 else end + 2
                out.append(_space_mask(text[i:stop]))
                i = stop
                continue

        out.append(ch)
        i += 1

    return "".join(out), style_blocks


def _iter_balanced_tags(masked: str) -> Iterable[Tuple[int, str, bool, str, str, bool]]:
    """
    Linear O(N) quote- and brace-depth-aware HTML/JSX tag scanner (depth <= 32).
    Yields `(start_offset, whole_tag, is_close, raw_tag, attrs, is_self)`.
    """
    n = len(masked)
    pos = 0
    while pos < n:
        lt = masked.find("<", pos)
        if lt == -1 or lt + 1 >= n:
            break
        j = lt + 1
        is_close = False
        if masked[j] == "/":
            is_close = True
            j += 1
        if j >= n or not ("a" <= masked[j].lower() <= "z"):
            pos = lt + 1
            continue
        tag_start = j
        j += 1
        while j < n and (masked[j].isalnum() or masked[j] in ("_", "-")):
            j += 1
        raw_tag = masked[tag_start:j]
        if j >= n or masked[j] not in " \t\r\n/>":
            pos = lt + 1
            continue

        attr_start = j
        brace_depth = 0
        quote: Optional[str] = None
        found_end = -1
        while j < n:
            ch = masked[j]
            if quote is not None:
                if ch == "\\" and brace_depth > 0 and j + 1 < n:
                    j += 2
                    continue
                if ch == quote:
                    quote = None
                j += 1
                continue
            if ch == "\"" or ch == "'" or (ch == "`" and brace_depth > 0):
                quote = ch
                j += 1
                continue
            if ch == "{":
                brace_depth += 1
                if brace_depth > 32:
                    break
                j += 1
                continue
            if ch == "}" and brace_depth > 0:
                brace_depth -= 1
                j += 1
                continue
            if ch == ">" and brace_depth == 0:
                found_end = j
                break
            j += 1

        if found_end == -1:
            pos = lt + 1
            continue
        k = found_end - 1
        while k >= attr_start and masked[k] in " \t\r\n":
            k -= 1
        is_self = (not is_close) and (k >= attr_start and masked[k] == "/")
        attrs_end = k if is_self else found_end
        attrs = masked[attr_start:attrs_end]
        yield lt, masked[lt : found_end + 1], is_close, raw_tag, attrs, is_self
        pos = found_end + 1


def _extract_attr_value(attrs: str, attr_name: str) -> Optional[str]:
    pat = re.compile(
        r"(?<![a-zA-Z0-9_:-])" + re.escape(attr_name) + r"\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|\{\s*[\"']([^\"']*)[\"']\s*\})",
        re.IGNORECASE | re.DOTALL,
    )
    m = pat.search(attrs)
    if not m:
        return None
    for grp in (m.group(1), m.group(2), m.group(3)):
        if grp is not None:
            return grp
    return None


def _extract_id_or_for_token(attrs: str, pattern: re.Pattern[str], *, allow_svelte_id: bool = False) -> Optional[str]:
    m = pattern.search(attrs)
    if m:
        for idx in (1, 2, 3):
            if m.group(idx) is not None:
                val = m.group(idx).strip()
                return f"str:{val}" if val else None
        if m.group(4) is not None:
            val = m.group(4).strip()
            return f"expr:{val}" if val else None
    if allow_svelte_id and re.search(r"\{\s*id\s*\}", attrs):
        return "expr:id"
    return None


def _normalize_css_selector_base(sel: str) -> str:
    return " ".join(_CSS_PSEUDO_STRIP_RE.sub("", sel).lower().split())


_MAX_CSS_NEST_DEPTH = 64
_MAX_CSS_AT_CONTEXT = 16
_MAX_CSS_SEL_PART_LEN = 256
_MAX_CSS_SEL_TOTAL_LEN = 512
_CSS_NOT_FOCUS_RE = re.compile(r":not\(\s*:focus(?:-visible|-within)?\s*\)", re.IGNORECASE)
_TW_BARE_FOCUS_REPLACEMENT_RE = re.compile(
    r"^(?:"
    r"ring(?!-(?:0|none|\[0(?:px|rem|em)?\])$)(?:-(?:[a-z0-9/_-]+|\[[^\]\s]+\]))?|"
    r"outline(?:-(?!none$|0$|hidden$|\[0(?:px|rem|em)?\]$)(?:[a-z0-9/_-]+|\[[^\]\s]+\]))?|"
    r"outline-offset-(?:[a-z0-9/_-]+|\[[^\]\s]+\])|"
    r"shadow-(?!none$)(?:[a-z0-9/_-]+|\[[^\]\s]+\])"
    r")$",
    re.IGNORECASE,
)


def _split_css_selector_list(sel: str) -> List[str]:
    """Paren/bracket/quote-aware CSS selector comma splitter (preserves `:is(.a, .b)` intact)."""
    parts: List[str] = []
    start = 0
    paren = 0
    bracket = 0
    quote: Optional[str] = None
    n = len(sel)
    i = 0
    while i < n:
        ch = sel[i]
        if quote is not None:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in ("\"", "'"):
            quote = ch
        elif ch == "(":
            paren += 1
        elif ch == ")" and paren > 0:
            paren -= 1
        elif ch == "[":
            bracket += 1
        elif ch == "]" and bracket > 0:
            bracket -= 1
        elif ch == "," and paren == 0 and bracket == 0:
            part = sel[start:i].strip()
            if part:
                parts.append(part)
            start = i + 1
        i += 1
    tail = sel[start:].strip()
    if tail:
        parts.append(tail)
    return parts


def _resolve_nested_selector(parent_sel: str, child_sel: str) -> str:
    if not parent_sel:
        return child_sel[:_MAX_CSS_SEL_TOTAL_LEN]
    p_parts = _split_css_selector_list(parent_sel)[:16]
    c_parts = _split_css_selector_list(child_sel)[:16]
    if not p_parts or not c_parts:
        return child_sel[:_MAX_CSS_SEL_TOTAL_LEN]
    out: List[str] = []
    total_len = 0
    for p in p_parts:
        p_cap = p[:_MAX_CSS_SEL_PART_LEN]
        for c in c_parts:
            c_cap = c[:_MAX_CSS_SEL_PART_LEN]
            combined = c_cap.replace("&", p_cap, 2) if "&" in c_cap else f"{p_cap} {c_cap}"
            combined = combined[:_MAX_CSS_SEL_PART_LEN]
            if out and total_len + 2 + len(combined) > _MAX_CSS_SEL_TOTAL_LEN:
                return ", ".join(out)
            out.append(combined)
            total_len += len(combined) + (2 if len(out) > 1 else 0)
            if len(out) >= 32:
                return ", ".join(out)
    return ", ".join(out)


def _iter_css_blocks_ctx(
    clean_css: str,
) -> Iterable[Tuple[str, str, int, List[Tuple[int, str]], List[Tuple[int, str]], Tuple[str, ...], bool]]:
    """
    Linear O(N) quote-aware brace-depth CSS scanner yielding
    `(raw_selector, resolved_selector, selector_offset, decls, apply_directives, at_context, in_keyframes)`
    with bounded nesting depth (<=64), O(1) per-frame context propagation, CSS Nesting Level 1
    nested `@media`/`@supports`/`@container`/`@starting-style` direct-declaration support, and `@apply` capture.
    """
    n = len(clean_css)
    # Stack item: (raw_hdr, resolved_hdr, hdr_offset, is_at_rule, can_hold_decls, decls, apply_directives, at_context, in_keyframes, nearest_style_sel)
    stack: List[Tuple[str, str, int, bool, bool, List[Tuple[int, str]], List[Tuple[int, str]], Tuple[str, ...], bool, str]] = []
    stmt_start = 0
    quote: Optional[str] = None
    overflow_depth = 0
    i = 0

    def _record_stmt(chunk_start: int, raw: str) -> None:
        if overflow_depth > 0 or not stack or not stack[-1][4]:
            return
        stripped = raw.lstrip()
        if not stripped:
            return
        low = stripped.lower()
        if low.startswith("@apply") and (len(low) == 6 or low[6] in " \t\r\n"):
            lead_ws = len(raw) - len(stripped)
            stack[-1][6].append((chunk_start + lead_ws, stripped.strip()))
        elif ":" in raw:
            stack[-1][5].append((chunk_start, raw))

    while i < n:
        ch = clean_css[i]
        if quote is not None:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in ("\"", "'"):
            quote = ch
            i += 1
            continue
        if ch == ";":
            _record_stmt(stmt_start, clean_css[stmt_start:i])
            stmt_start = i + 1
        elif ch == "{":
            if overflow_depth > 0 or len(stack) >= _MAX_CSS_NEST_DEPTH:
                overflow_depth += 1
                stmt_start = i + 1
                i += 1
                continue
            raw_hdr_slice = clean_css[stmt_start:i]
            lead_ws = len(raw_hdr_slice) - len(raw_hdr_slice.lstrip())
            hdr_offset = stmt_start + lead_ws
            hdr = raw_hdr_slice.strip()
            is_at = (not hdr) or hdr.startswith("@")
            if stack:
                prev_at_ctx = stack[-1][7]
                prev_in_kf = stack[-1][8]
                parent_sel = stack[-1][9]
            else:
                prev_at_ctx = ()
                prev_in_kf = False
                parent_sel = ""
            if is_at and hdr:
                hdr_l = hdr.lower()
                frame_at_ctx = prev_at_ctx + ((hdr_l,) if len(prev_at_ctx) < _MAX_CSS_AT_CONTEXT else ())
                frame_in_kf = prev_in_kf or hdr_l.startswith(("@keyframes", "@-webkit-keyframes"))
                can_hold_decls = bool(parent_sel) and not frame_in_kf
                resolved_hdr = parent_sel if can_hold_decls else hdr
                nearest_style_sel = parent_sel
            elif is_at:
                frame_at_ctx = prev_at_ctx
                frame_in_kf = prev_in_kf
                can_hold_decls = False
                resolved_hdr = ""
                nearest_style_sel = parent_sel
            else:
                frame_at_ctx = prev_at_ctx
                frame_in_kf = prev_in_kf
                can_hold_decls = True
                resolved_hdr = hdr if frame_in_kf else _resolve_nested_selector(parent_sel, hdr)
                nearest_style_sel = parent_sel if frame_in_kf else resolved_hdr
            stack.append((hdr, resolved_hdr, hdr_offset, is_at, can_hold_decls, [], [], frame_at_ctx, frame_in_kf, nearest_style_sel))
            stmt_start = i + 1
        elif ch == "}":
            if overflow_depth > 0:
                overflow_depth -= 1
                stmt_start = i + 1
                i += 1
                continue
            if stack:
                _record_stmt(stmt_start, clean_css[stmt_start:i])
                hdr, resolved_hdr, hdr_offset, is_at, can_hold_decls, decls, apply_dirs, frame_at_ctx, frame_in_kf, _ = stack.pop()
                if not is_at and hdr:
                    yield hdr, resolved_hdr, hdr_offset, decls, apply_dirs, frame_at_ctx, frame_in_kf
                elif is_at and can_hold_decls and resolved_hdr and (decls or apply_dirs):
                    yield resolved_hdr, resolved_hdr, hdr_offset, decls, apply_dirs, frame_at_ctx, frame_in_kf
            stmt_start = i + 1
        i += 1


def _parse_css_decls(decl_chunks: Sequence[Tuple[int, str]]) -> Iterable[Tuple[int, str, str, str]]:
    for chunk_off, raw_decl in decl_chunks:
        colon_idx = raw_decl.find(":")
        if colon_idx == -1:
            continue
        prop_l = raw_decl[:colon_idx].strip().lower()
        raw_val = raw_decl[colon_idx + 1 :].strip()
        if raw_val[-9:].lower() == "important":
            before_imp = raw_val[:-9].rstrip()
            if before_imp.endswith("!"):
                raw_val = before_imp[:-1].rstrip()
        val_l = raw_val.lower()
        lead_ws = len(raw_decl) - len(raw_decl.lstrip())
        yield chunk_off + lead_ws, prop_l, val_l, raw_decl.strip()


def _inline_style_chunks(style_str: str) -> List[Tuple[int, str]]:
    chunks: List[Tuple[int, str]] = []
    n = len(style_str)
    start = 0
    quote: Optional[str] = None
    i = 0
    while i <= n:
        ch = style_str[i] if i < n else ";"
        if quote is not None:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in ("\"", "'"):
            quote = ch
            i += 1
            continue
        if ch == ";":
            raw = style_str[start:i]
            if ":" in raw:
                chunks.append((start, raw))
            start = i + 1
        i += 1
    return chunks


def _outline_shorthand_strips(val_l: str) -> Tuple[bool, bool]:
    """Returns `(strips_outline, sets_visible_outline)` for a CSS `outline` shorthand value."""
    tokens = val_l.split()
    if not tokens or val_l in {"inherit", "initial", "unset"}:
        return False, False
    has_none = any(t in {"none", "hidden"} for t in tokens)
    has_zero_w = any(_CSS_ZERO_WIDTH_PREFIX_RE.match(t) for t in tokens)
    if has_none or has_zero_w:
        return True, False
    return False, True


def _find_css_outline_none(decl_chunks: Sequence[Tuple[int, str]]) -> Optional[Tuple[int, str]]:
    """Returns the effective outline-stripping declaration if the block ends with outline removed."""
    style_strip: Optional[Tuple[int, str]] = None
    width_strip: Optional[Tuple[int, str]] = None
    for decl_offset, prop_l, val_l, raw_decl in _parse_css_decls(decl_chunks):
        if prop_l == "outline":
            strips, visible = _outline_shorthand_strips(val_l)
            if strips:
                tokens = val_l.split()
                if any(t in {"none", "hidden"} for t in tokens):
                    style_strip = (decl_offset, raw_decl)
                if any(_CSS_ZERO_WIDTH_PREFIX_RE.match(t) for t in tokens):
                    width_strip = (decl_offset, raw_decl)
            elif visible:
                style_strip = None
                width_strip = None
        elif prop_l == "outline-style":
            if val_l in {"none", "hidden"}:
                style_strip = (decl_offset, raw_decl)
            elif val_l not in {"inherit", "initial", "unset"}:
                style_strip = None
        elif prop_l == "outline-width":
            if _CSS_ZERO_WIDTH_PREFIX_RE.match(val_l):
                width_strip = (decl_offset, raw_decl)
            elif val_l not in {"inherit", "initial", "unset"}:
                width_strip = None
    if style_strip is not None and width_strip is not None:
        return style_strip if style_strip[0] >= width_strip[0] else width_strip
    return style_strip or width_strip


def _css_block_has_focus_replacement(
    decl_chunks: Sequence[Tuple[int, str]],
    *,
    allow_border: bool = False,
    ignore_outline_prop: bool = False,
) -> bool:
    outline_style_vis = False
    outline_style_none = False
    outline_width_zero = False
    for _, prop_l, val_l, _ in _parse_css_decls(decl_chunks):
        if not val_l:
            continue
        if prop_l == "box-shadow" and val_l not in {"none", "0", "inherit", "initial", "unset"}:
            return True
        if prop_l == "outline-offset":
            return True
        if not ignore_outline_prop:
            if prop_l == "outline":
                strips, visible = _outline_shorthand_strips(val_l)
                if strips:
                    tokens = val_l.split()
                    if any(t in {"none", "hidden"} for t in tokens):
                        outline_style_none = True
                        outline_style_vis = False
                    if any(_CSS_ZERO_WIDTH_PREFIX_RE.match(t) for t in tokens):
                        outline_width_zero = True
                elif visible:
                    outline_style_vis = True
                    outline_style_none = False
                    outline_width_zero = False
            elif prop_l == "outline-style":
                if val_l in {"none", "hidden"}:
                    outline_style_none = True
                    outline_style_vis = False
                elif val_l not in {"inherit", "initial", "unset"}:
                    outline_style_vis = True
                    outline_style_none = False
            elif prop_l == "outline-width":
                if _CSS_ZERO_WIDTH_PREFIX_RE.match(val_l):
                    outline_width_zero = True
                elif val_l not in {"inherit", "initial", "unset"}:
                    outline_width_zero = False
        if (
            allow_border
            and prop_l in {"border", "border-color"}
            and val_l not in {"none", "transparent", "inherit", "initial", "unset"}
            and not _CSS_ZERO_WIDTH_PREFIX_RE.match(val_l)
        ):
            return True
    return outline_style_vis and not outline_style_none and not outline_width_zero


def _apply_tokens_have_focus_replacement(tokens: Sequence[str], *, in_focus_selector: bool) -> bool:
    for tok in tokens:
        if _TW_FOCUS_REPLACEMENT_RE.match(tok):
            return True
        if in_focus_selector and _TW_BARE_FOCUS_REPLACEMENT_RE.match(tok):
            return True
    return False


def _scan_css_ui7(css_text: str, base_offset: int, raw_hits: List[Tuple[str, int, str]]) -> bool:
    """Scans a CSS stylesheet or <style> block for UI-7 with per-selector-block nesting scoping; returns whether a global *:focus-visible exists."""
    clean_css = _mask_css_comments(css_text)
    blocks = [
        (resolved_hdr, decls, apply_dirs)
        for hdr, resolved_hdr, _off, decls, apply_dirs, _at_ctx, in_kf in _iter_css_blocks_ctx(clean_css)
        if not in_kf and not _CSS_KEYFRAME_SEL_RE.match(hdr)
    ]

    has_global_focus_visible = False
    focus_visible_bases: set[str] = set()
    for selector, decls, apply_dirs in blocks:
        sel_no_not = _CSS_NOT_FOCUS_RE.sub("", selector.lower())
        if ":focus-visible" not in sel_no_not:
            continue
        apply_tokens = [tok for _, raw_ap in apply_dirs for tok in raw_ap.split()[1:]]
        has_apply_repl = _apply_tokens_have_focus_replacement(apply_tokens, in_focus_selector=True)
        if not (has_apply_repl or _css_block_has_focus_replacement(decls, allow_border=True)):
            continue
        for part in _split_css_selector_list(selector):
            part_l = _CSS_NOT_FOCUS_RE.sub("", part.lower())
            if ":focus-visible" not in part_l:
                continue
            base = _normalize_css_selector_base(part)
            if base in ("", "*"):
                has_global_focus_visible = True
            else:
                focus_visible_bases.add(base)

    for selector, decls, apply_dirs in blocks:
        parts = _split_css_selector_list(selector)
        if not parts:
            continue
        strips_focus_visible = any(":focus-visible" in _CSS_NOT_FOCUS_RE.sub("", p.lower()) for p in parts)
        in_focus_sel = any(":focus" in _CSS_NOT_FOCUS_RE.sub("", p.lower()) for p in parts)
        apply_tokens = [tok for _, raw_ap in apply_dirs for tok in raw_ap.split()[1:]]
        has_apply_repl = _apply_tokens_have_focus_replacement(apply_tokens, in_focus_selector=in_focus_sel)
        all_protected = has_global_focus_visible or all(
            ":not(:focus-visible)" in p.lower() or _normalize_css_selector_base(p) in focus_visible_bases
            for p in parts
        )
        has_non_outline_repl = _css_block_has_focus_replacement(
            decls, allow_border=strips_focus_visible, ignore_outline_prop=True
        )
        outline_hit = _find_css_outline_none(decls)
        if outline_hit is not None:
            out_off, out_span = outline_hit
            if not (has_apply_repl or has_non_outline_repl):
                if strips_focus_visible or not all_protected:
                    raw_hits.append(("UI-7", base_offset + out_off, out_span))
        if apply_dirs:
            for ap_off, raw_ap in apply_dirs:
                ap_toks = raw_ap.split()[1:]
                tw_stripped = [tok for tok in ap_toks if _TW_OUTLINE_NONE_RE.match(tok)]
                if not tw_stripped:
                    continue
                if has_apply_repl or has_non_outline_repl:
                    continue
                strips_fv = strips_focus_visible or any(t.lower().startswith("focus-visible:") for t in tw_stripped)
                if strips_fv or not all_protected:
                    raw_hits.append(("UI-7", base_offset + ap_off, raw_ap))

    return has_global_focus_visible


def _scan_a11y_rules(text: str, path: str, raw_hits: List[Tuple[str, int, str]]) -> None:
    """Runs ultra-low-FP deterministic UI-6..UI-10 web/a11y checks skipping comments and <script> blocks."""
    ext = Path(path).suffix.lower() if path and path != "<stdin>" else ""
    if ext == ".css":
        _scan_css_ui7(text, 0, raw_hits)
        return

    is_jsx = ext in {".jsx", ".tsx"} or ext == ""
    masked, style_blocks = _scan_markup_regions(text, is_jsx=is_jsx)
    has_global_focus_visible = False
    for body_offset, body_text in style_blocks:
        if _scan_css_ui7(body_text, body_offset, raw_hits):
            has_global_focus_visible = True
    if ext == "" and not style_blocks and "{" in text and next(iter(_iter_balanced_tags(_mask_css_comments(text))), None) is None:
        _scan_css_ui7(text, 0, raw_hits)
        return

    open_tags: List[str] = []
    label_for_tokens: set[str] = set()
    pending_ui10: List[Tuple[int, str, Optional[str]]] = []

    for offset, whole, is_close, raw_tag, attrs, is_self in _iter_balanced_tags(masked):
        tag = raw_tag.lower()
        is_void = is_self or tag in SELF_CLOSING_TAGS

        if is_close:
            for idx in range(len(open_tags) - 1, -1, -1):
                if open_tags[idx] == tag:
                    del open_tags[idx:]
                    break
            continue

        if tag == "label":
            for_tok = _extract_id_or_for_token(attrs, _LABEL_FOR_ATTR_RE)
            if for_tok:
                label_for_tokens.add(for_tok)

        # UI-6: Viewport meta disabling zoom
        if tag == "meta":
            meta_name = _extract_attr_value(attrs, "name")
            if meta_name and meta_name.strip().lower() == "viewport":
                content_val = _extract_attr_value(attrs, "content") or ""
                zoom_blocked = bool(_VIEWPORT_NO_ZOOM_RE.search(content_val))
                if not zoom_blocked:
                    for ms in _VIEWPORT_MAX_SCALE_RE.finditer(content_val):
                        try:
                            if float(ms.group(1)) < 2.0:
                                zoom_blocked = True
                                break
                        except ValueError:
                            continue
                if zoom_blocked:
                    raw_hits.append(("UI-6", offset, whole))

        # UI-7 (markup): Tailwind outline-none/0 or inline style outline: none/0 without visible focus replacement
        cls_tokens = _extract_classes(attrs, include_expr=True)
        tw_stripped = [tok for tok in cls_tokens if _TW_OUTLINE_NONE_RE.match(tok)]
        inline_style = _extract_inline_style(attrs)
        inline_chunks = _inline_style_chunks(inline_style) if inline_style else []
        jsx_style_m = _JSX_STYLE_ATTR_RE.search(attrs)
        jsx_style = jsx_style_m.group(1) if jsx_style_m else ""
        style_stripped = bool(
            (inline_chunks and _find_css_outline_none(inline_chunks) is not None)
            or (jsx_style and _JSX_OUTLINE_NONE_RE.search(jsx_style))
        )
        if tw_stripped or style_stripped:
            has_tw_replacement = any(_TW_FOCUS_REPLACEMENT_RE.match(tok) for tok in cls_tokens)
            has_jsx_replacement = bool(
                jsx_style
                and (
                    _JSX_OUTLINE_OFFSET_RE.search(jsx_style)
                    or any(
                        (m_bs.group(1) or m_bs.group(2) or m_bs.group(3) or "").strip().lower()
                        not in {"", "none", "0", "null", "undefined"}
                        for m_bs in _JSX_BOX_SHADOW_RE.finditer(jsx_style)
                    )
                )
            )
            has_style_replacement = bool(
                (inline_chunks and _css_block_has_focus_replacement(inline_chunks, allow_border=False))
                or has_jsx_replacement
            )
            strips_fv_explicitly = any(tok.lower().startswith("focus-visible:") for tok in tw_stripped)
            protected_by_global_fv = has_global_focus_visible and not strips_fv_explicitly and not style_stripped
            if not (has_tw_replacement or has_style_replacement or protected_by_global_fv):
                raw_hits.append(("UI-7", offset, whole))

        # UI-8: Clickable non-interactive container missing both role and tabIndex
        if raw_tag in ("div", "DIV", "span", "SPAN", "article", "ARTICLE", "section", "SECTION"):
            if _CLICK_HANDLER_ATTR_RE.search(attrs):
                if (
                    not _SPREAD_ATTR_RE.search(attrs)
                    and not _STOP_PROPAGATION_RE.search(attrs)
                    and not _ARIA_HIDDEN_TRUE_RE.search(attrs)
                    and not _HAS_ROLE_OR_TABINDEX_RE.search(attrs)
                ):
                    raw_hits.append(("UI-8", offset, whole))

        # UI-9: <img> / framework image component missing alt (allowing alt="", non-empty ARIA label, hidden/aria-hidden, role="presentation"/"none", spread)
        if raw_tag in _IMG_ELEMENT_TAGS:
            role_val = (_extract_attr_value(attrs, "role") or "").strip().lower()
            if (
                not _SPREAD_ATTR_RE.search(attrs)
                and not _HAS_ALT_ATTR_RE.search(attrs)
                and not _has_hidden_or_aria_hidden(attrs)
                and not _has_nonempty_aria_label(attrs)
                and role_val not in {"presentation", "none"}
            ):
                raw_hits.append(("UI-9", offset, whole))

        # UI-10: Placeholder-only <input>/<textarea> without bound <label> or accessible name
        if raw_tag in ("input", "INPUT", "textarea", "TEXTAREA"):
            if _HAS_PLACEHOLDER_ATTR_RE.search(attrs):
                is_non_text = False
                if tag == "input":
                    inp_type = (_extract_attr_value(attrs, "type") or "").strip().lower()
                    is_non_text = inp_type in _NON_TEXT_INPUT_TYPES
                if (
                    not is_non_text
                    and "label" not in open_tags
                    and not _SPREAD_ATTR_RE.search(attrs)
                    and not _HAS_ACCESSIBLE_NAME_ATTR_RE.search(attrs)
                ):
                    elem_id_tok = _extract_id_or_for_token(attrs, _ELEM_ID_ATTR_RE, allow_svelte_id=True)
                    pending_ui10.append((offset, whole, elem_id_tok))

        if not is_void:
            open_tags.append(tag)

    for offset, whole, elem_id_tok in pending_ui10:
        if elem_id_tok and elem_id_tok in label_for_tokens:
            continue
        raw_hits.append(("UI-10", offset, whole))


# ---------------------------------------------------------------------------
# ADR-0024 W1: Extended rules (UI-11..UI-19), DESIGN.md token parser, ignores & SARIF
# ---------------------------------------------------------------------------

_TW_GRADIENT_BG_RE = re.compile(
    r"^(?:[a-z0-9_-]+:)*(?:bg-(?:gradient|linear|radial|conic)-to-[a-z]+|bg-\[(?:linear|radial|conic)-gradient\()",
    re.IGNORECASE,
)
_TW_BG_CLIP_TEXT_RE = re.compile(r"^(?:[a-z0-9_-]+:)*bg-clip-text$", re.IGNORECASE)
_TW_ROUNDED_NON_NONE_RE = re.compile(r"^rounded(?:-(?!none$)[a-z0-9\[\]-]+)?$", re.IGNORECASE)
_TW_SIDE_TAB_WIDTH_RE = re.compile(
    r"^border-[lr]-(?:[48]|\[(?:[3-9]|[1-9]\d)px\])$",
    re.IGNORECASE,
)
_TW_BORDER_THIN_RE = re.compile(r"^border(?:-[1])?$", re.IGNORECASE)
_TW_WIDE_SHADOW_RE = re.compile(r"^shadow-(?:lg|xl|2xl)$", re.IGNORECASE)
_TW_HARD_OFFSET_SHADOW_RE = re.compile(
    r"^shadow-\[\s*-?(?:[2-9]|[1-9]\d)px_+-?(?:[2-9]|[1-9]\d)px_+0(?:px)?(?:_|\])",
    re.IGNORECASE,
)
_TW_NEG_TRACKING_RE = re.compile(r"^tracking-\[\s*(-?\d+(?:\.\d+)?)em\s*\]$", re.IGNORECASE)
_TW_EYEBROW_CLASS_RE = re.compile(
    r"^(?:eyebrow|kicker|hero-eyebrow|section-eyebrow|hero-badge|section-badge|section-kicker)$",
    re.IGNORECASE,
)
_CSS_HEADING_SEL_RE = re.compile(
    r"(?:^|[\s,>+~])(?:h[1-6]|\.(?:display|hero|title|headline|heading)[a-z0-9_-]*)(?=[\s,.:#\[\{>+~]|$)",
    re.IGNORECASE,
)
_CSS_LETTER_SPACING_EM_RE = re.compile(r"^(-?\d+(?:\.\d+)?)em$", re.IGNORECASE)
_CSS_BORDER_SIDE_THICK_RE = re.compile(
    r"^(?:([3-9]|[1-9]\d)(?:\.\d+)?px)\s+solid\b",
    re.IGNORECASE,
)
_CSS_BORDER_1PX_RE = re.compile(r"^1px\s+solid\b", re.IGNORECASE)
_CSS_HARD_OFFSET_SHADOW_SEG_RE = re.compile(
    r"^\s*(?:inset\s+)?-?(?:[2-9]|[1-9]\d)(?:\.\d+)?px\s+-?(?:[2-9]|[1-9]\d)(?:\.\d+)?px\s+0(?:px)?(?:\s+0(?:px)?)?(?:\s+[^\s,;][^,;]*)?$",
    re.IGNORECASE,
)


def _has_hard_offset_shadow(box_shadow_val: str) -> bool:
    """Linear-time check for zero-blur hard offset shadow across comma-separated shadow layers."""
    return any(_CSS_HARD_OFFSET_SHADOW_SEG_RE.match(seg) for seg in box_shadow_val.split(","))


def _extract_inline_style(attrs: str) -> str:
    m = STYLE_ATTR_RE.search(attrs)
    if not m:
        return ""
    return m.group(1) if m.group(1) is not None else (m.group(2) or "")
_CSS_WIDE_SHADOW_BLUR_RE = re.compile(
    r"(?:^|,)\s*(?:inset\s+)?-?\d+(?:\.\d+)?(?:px)?\s+-?\d+(?:\.\d+)?(?:px)?\s+(\d+(?:\.\d+)?)px\b",
    re.IGNORECASE,
)
_CSS_BLUR_FUNC_RE = re.compile(r"\bblur\s*\(\s*([0-9]+(?:\.[0-9]+)?|\.[0-9]+)(?:px|rem|em|vw|vh|%)?\s*\)", re.IGNORECASE)
_CSS_CHROMATIC_NAMED_RE = re.compile(
    r"\b(?:purple|violet|blueviolet|darkviolet|darkorchid|mediumorchid|orchid|mediumpurple|rebeccapurple|"
    r"indigo|slateblue|mediumslateblue|magenta|fuchsia|deeppink|hotpink|pink|crimson|red|coral|tomato|"
    r"salmon|orange|darkorange|amber|gold|yellow|lime|green|emerald|teal|turquoise|cyan|aqua|sky|"
    r"dodgerblue|royalblue|cornflowerblue|blue|darkblue|navy)\b",
    re.IGNORECASE,
)
_JSX_BG_CLIP_TEXT_RE = re.compile(
    r"(?<![a-zA-Z0-9_-])(?:WebkitBackgroundClip|webkitBackgroundClip|backgroundClip)\s*:\s*[\"']text[\"']",
    re.IGNORECASE,
)
_JSX_GRADIENT_BG_RE = re.compile(
    r"(?<![a-zA-Z0-9_-])(?:background|backgroundImage)\s*:\s*(?:\"[^\"]*gradient\(|'[^']*gradient\(|`[^`]*gradient\()",
    re.IGNORECASE,
)
_JSX_OPACITY_RE = re.compile(
    r"(?<![a-zA-Z0-9_-])opacity\s*:\s*(?:\"([^\"]*)\"|'([^']*)'|([0-9]+(?:\.[0-9]+)?|\.[0-9]+))",
    re.IGNORECASE,
)
_TW_UNSHADED_AI_GRADIENT_STOP_RE = re.compile(
    r"^(?:[a-z0-9_-]+:)*(?:from|via|to)-(?:purple|violet|indigo|pink|fuchsia)$",
    re.IGNORECASE,
)
# UI-20..UI-24 & v4.0.0 precision patterns (unslop-anything v4.0.0 parity)
_CSS_REVEAL_SEL_RE = re.compile(
    r"(?:^|[\s>+~,(])(?:\.(?:reveal[a-z0-9_-]*|fade-[a-z0-9_-]*|aos-init)|\[data-(?:reveal|gsap)(?:=[^\]]*)?\])(?=$|[\s.:#\[>+~,)])",
    re.IGNORECASE,
)
_CSS_JS_GUARD_RE = re.compile(
    r"(?:^|[\s,(])(?:html|:root|body)?(?:\.(?:js|has-js|js-enabled|js-ready|hydrated)|\[data-js(?:=[^\]]*)?\])\)?(?=[\s>+~])",
    re.IGNORECASE,
)
_CSS_REVEAL_TOK_RE = re.compile(
    r"\.(?:reveal[a-z0-9_-]*|fade-[a-z0-9_-]*|aos-init)|\[data-(?:reveal|gsap)(?:=[^\]]*)?\]",
    re.IGNORECASE,
)
_CSS_MEDIA_NEG_OR_RE = re.compile(r"\b(?:not|or)\b", re.IGNORECASE)
_CSS_IS_WHERE_WRAP_RE = re.compile(r"^:(?:is|where)\((.*)\)$", re.IGNORECASE)
_TW_REVEAL_CLASS_RE = re.compile(r"^(?:reveal[a-z0-9_-]*|fade-[a-z0-9_-]*|aos-init)$", re.IGNORECASE)
_DATA_REVEAL_ATTR_RE = re.compile(r"(?:^|\s)data-(?:reveal|gsap)(?:\s*=|\s|/|>|$)", re.IGNORECASE)
_TW_UTILITY_PREFIXES = (
    "bg-", "text-", "border-", "ring-", "outline-", "fill-", "stroke-", "from-", "via-", "to-",
    "z-", "w-", "h-", "max-w-", "min-w-", "max-h-", "min-h-", "size-",
    "p-", "px-", "py-", "pt-", "pr-", "pb-", "pl-", "ps-", "pe-",
    "m-", "mx-", "my-", "mt-", "mr-", "mb-", "ml-", "ms-", "me-",
    "gap-", "space-", "shadow-", "rounded-", "duration-", "delay-", "ease-", "animate-",
    "font-", "tracking-", "leading-", "opacity-", "inset-", "top-", "right-", "bottom-", "left-",
)
_UI12_EXEMPT_CLASS_SEGMENTS = frozenset({"alert", "callout", "notice", "toast", "timeline"})
_CSS_UI12_EXEMPT_SEL_RE = re.compile(
    r"(?:(?<![.#a-zA-Z0-9_-])(?:blockquote|td|th)(?=$|[\s.:#\[>+~,)])"
    r"|\[\s*role\s*=\s*[\"']?(?:alert|status|menuitem)[\"']?\s*\])",
    re.IGNORECASE,
)
_UI20_OVERLAY_SEGMENTS = frozenset({
    "modal", "dialog", "toast", "tooltip", "popover", "dropdown", "drawer", "offcanvas",
})
_CSS_UI20_OVERLAY_SEL_RE = re.compile(
    r"(?:(?<![.#a-zA-Z0-9_-])dialog(?=$|[\s.:#\[>+~,)])"
    r"|\[\s*role\s*=\s*[\"']?(?:dialog|alertdialog|tooltip)[\"']?\s*\])",
    re.IGNORECASE,
)
_CSS_ROOT_ELEM_SEG_RE = re.compile(r"^(?:html|body|:root)(?=$|[.#:\[])", re.IGNORECASE)
_CSS_ROOT_ANCESTOR_SEG_RE = re.compile(r"^(?:html|:root)(?=$|[.#:\[])", re.IGNORECASE)
_TOUCH_ACTION_PAN_TOKENS = frozenset({"pan-x", "pan-y", "pan-left", "pan-right", "pan-up", "pan-down"})
_TOUCH_ACTION_CSS_WIDE = frozenset({"inherit", "initial", "unset", "revert", "revert-layer"})
_TOUCH_ACTION_ALLOW_TOKENS = frozenset({"auto", "manipulation", "pinch-zoom"}) | _TOUCH_ACTION_CSS_WIDE
_TOUCH_ACTION_VALID_TOKENS = _TOUCH_ACTION_PAN_TOKENS | _TOUCH_ACTION_ALLOW_TOKENS | frozenset({"none"})
_JSX_TOUCH_ACTION_RE = re.compile(
    r"(?<![a-zA-Z0-9_-])touchAction\s*:\s*(?:\"([^\"]*)\"|'([^']*)'|`([^`]*)`)",
)
_TW_ANY_FOCUS_RE = re.compile(r"^(?:[a-z0-9_-]+:)*(?:focus|focus-visible|focus-within):", re.IGNORECASE)
_TW_HOVER_RE = re.compile(r"^(?:[a-z0-9_-]+:)*hover:", re.IGNORECASE)
_INTERACTIVE_TAGS = frozenset({"a", "button", "input", "select", "textarea", "summary"})
_INTERACTIVE_ROLES = frozenset({"button", "link", "tab", "menuitem", "option", "switch", "checkbox", "radio"})
_HAS_TABINDEX_ATTR_RE = _bound_attr_re(("tabindex",))
_CSS_INTERACTIVE_TAG_RE = re.compile(
    r"(?<![.#a-zA-Z0-9_-])(?:a|button|input|select|textarea|summary|label)(?=$|[\s.:#\[>+~,)])",
    re.IGNORECASE,
)
_CSS_INTERACTIVE_ATTR_RE = re.compile(
    r"\[\s*(?:tabindex|role\s*=\s*[\"']?(?:button|link|tab|menuitem|option|switch|checkbox|radio)[\"']?)",
    re.IGNORECASE,
)
_CSS_INTERACTIVE_CLASS_RE = re.compile(
    r"\.(?:(?:btn|button|cta|link|nav-|action|toggle|menu-|menuitem|chip|close|submit|icon-btn|pill-btn|dropdown-item)[a-z0-9_-]*|tab(?:[-_][a-z0-9_-]*)?)(?=$|[\s.:#\[>+~,)])",
    re.IGNORECASE,
)
_CSS_CLASS_TOKEN_IN_SEL_RE = re.compile(r"\.([a-zA-Z_-][a-zA-Z0-9_-]*)")
_CSS_LAYOUT_PROP_RE = re.compile(
    r"^(?:(?:min-|max-)?(?:width|height|block-size|inline-size)|top|left|right|bottom|"
    r"inset(?:-[a-z-]+)?|(?:row-|column-)?gap|margin(?:-[a-z-]+)?|padding(?:-[a-z-]+)?)$",
    re.IGNORECASE,
)
_TW_ARB_TRANSITION_RE = re.compile(r"^(?:[a-z0-9_-]+:)*transition-\[([^\]\s]{1,120})\]$", re.IGNORECASE)
_JSX_TRANSITION_RE = re.compile(
    r"(?<![a-zA-Z0-9_-])(?:transition|transitionProperty)\s*:\s*(?:\"([^\"]*)\"|'([^']*)'|`([^`]*)`)",
    re.IGNORECASE,
)
_PLACEHOLDER_IMG_URL_RE = re.compile(
    r"(?:https?:)?//(?:[a-z0-9-]+\.){0,3}(?:"
    r"pravatar\.cc|randomuser\.me|via\.placeholder\.com|picsum\.photos|"
    r"ui-avatars\.com|api\.dicebear\.com|source\.unsplash\.com|lorem\.space|"
    r"placedog\.net|placehold\.co|dummyimage\.com"
    r")(?=[/?#\"'`\s>)]|$)"
    r"|(?<=[\"'(\s`/=])placeholder(?:[-_][a-z0-9_-]{1,32})?\.(?:svg|jpe?g|png|webp)(?=[?#\"'`\s>)]|$)",
    re.IGNORECASE,
)
_PLACEHOLDER_COPY_RE = re.compile(
    r"\b(?:lorem\s+ipsum|john\s+doe|jane\s+doe|acme\s+corp(?:oration)?)\b",
    re.IGNORECASE,
)
_INPUT_PLACEHOLDER_ATTR_SPAN_RE = re.compile(
    r"(?:^|\s)(?:(?::|v-bind:)?placeholder|\[(?:attr\.)?placeholder\])\s*=\s*"
    r"(?:\"[^\"]*\"|'[^']*'|\{[^{}]*\})",
    re.IGNORECASE | re.DOTALL,
)
_RTL_DIR_RE = re.compile(
    r"(?:(?<![a-zA-Z0-9_-])dir\s*=\s*(?:[\"']rtl[\"']|\{\s*[\"']rtl[\"']\s*\})"
    r"|\[\s*dir\s*=\s*[\"']?rtl[\"']?\s*\]"
    r"|:dir\(\s*rtl\s*\)"
    r"|(?<![a-zA-Z0-9_-])direction\s*:\s*[\"']?rtl[\"']?(?![a-zA-Z0-9_-]))",
    re.IGNORECASE,
)
_RTL_CHAR_RE = re.compile(r"[\u0590-\u06FF]")
_CURSIVE_RTL_CHAR_RE = re.compile(r"[\u0600-\u06FF]")
_CURSIVE_RTL_LANG_RE = re.compile(
    r"(?:(?<![a-zA-Z0-9_-])lang\s*=\s*(?:[\"'](?:ar|fa|ur)(?:-[a-z0-9]+)?[\"']|\{\s*[\"'](?:ar|fa|ur)(?:-[a-z0-9]+)?[\"']\s*\})"
    r"|:lang\(\s*(?:ar|fa|ur)\b"
    r"|\[\s*lang(?:\^|\|)?=\s*[\"']?(?:ar|fa|ur)\b)",
    re.IGNORECASE,
)
_RTL_PHYSICAL_SIDE_PROPS = frozenset({
    "margin-left", "margin-right", "padding-left", "padding-right", "border-left", "border-right",
    "left", "right",
    "border-top-left-radius", "border-top-right-radius", "border-bottom-left-radius", "border-bottom-right-radius",
})
_RTL_ZERO_OR_NONE = frozenset({"0", "0px", "0rem", "0em", "none", "initial", "unset", "inherit"})
_CSS_POS_LEN_RE = re.compile(r"^\+?([0-9]+(?:\.[0-9]+)?|\.[0-9]+)(?:em|rem|px|ch|ex|%)$", re.IGNORECASE)
_TW_RTL_PHYSICAL_RE = re.compile(
    r"^(?:[a-z0-9_-]+:)*!?(?:-?(?:ml|mr|pl|pr)-(?!0(?:\.0)?!?$|\[0(?:px|rem|em)?\]!?$)(?:[a-z0-9/._-]+|\[[^\]\s]+\])"
    r"|-?(?:left|right)-(?!0(?:\.0)?!?$|auto!?$|\[0(?:px|rem|em)?\]!?$)(?:[a-z0-9/._-]+|\[[^\]\s]+\])"
    r"|border-[lr](?:-(?!0!?$|\[0(?:px|rem|em)?\]!?$)(?:[a-z0-9/._-]+|\[[^\]\s]+\]))?"
    r"|rounded-(?:l|r|tl|tr|bl|br)(?:-(?!none!?$|0!?$|\[0(?:px|rem|em)?\]!?$)(?:[a-z0-9/._-]+|\[[^\]\s]+\]))?"
    r"|text-(?:left|right))!?$",
    re.IGNORECASE,
)
_TW_POS_TRACKING_RE = re.compile(
    r"^(?:[a-z0-9_-]+:)*tracking-(?:wide|wider|widest|\[\s*\+?([0-9]+(?:\.[0-9]+)?|\.[0-9]+)(?:em|rem|px)\s*\])$",
    re.IGNORECASE,
)
_JSX_RTL_SIDE_RE = re.compile(
    r"(?<![a-zA-Z0-9_-])(marginLeft|marginRight|paddingLeft|paddingRight|borderLeft|borderRight|"
    r"left|right|borderTopLeftRadius|borderTopRightRadius|borderBottomLeftRadius|borderBottomRightRadius)"
    r"\s*:\s*(?:\"([^\"]*)\"|'([^']*)'|`([^`]*)`|([0-9.+-]+))",
)
_JSX_TEXT_ALIGN_RE = re.compile(
    r"(?<![a-zA-Z0-9_-])textAlign\s*:\s*[\"'](left|right)[\"']",
    re.IGNORECASE,
)
_JSX_LETTER_SPACING_RE = re.compile(
    r"(?<![a-zA-Z0-9_-])letterSpacing\s*:\s*(?:\"([^\"]*)\"|'([^']*)'|(\+?(?:[0-9]+(?:\.[0-9]+)?|\.[0-9]+)))",
)


def _css_val_is_chromatic_bg(val_l: str) -> bool:
    if _CSS_CHROMATIC_NAMED_RE.search(val_l):
        return True
    for _h, sat, light in _extract_gradient_stop_hsls(val_l):
        if sat >= 0.18 and 0.10 <= light <= 0.92:
            return True
    for m in _CSS_OKLCH_FUNC_RE.finditer(val_l):
        parts = _split_css_color_channels(m.group(1))
        if parts is not None:
            chroma = _parse_css_channel_float(parts[1], pct_scale=0.004)
            if chroma is not None and chroma >= 0.04:
                return True
    for m in _CSS_OKLAB_FUNC_RE.finditer(val_l):
        parts = _split_css_color_channels(m.group(1))
        if parts is not None:
            a_v = _parse_css_channel_float(parts[1], pct_scale=0.004)
            b_v = _parse_css_channel_float(parts[2], pct_scale=0.004)
            if a_v is not None and b_v is not None and math.hypot(a_v, b_v) >= 0.04:
                return True
    return False


def _is_plain_css_blob(parsed_decls: Sequence[Tuple[int, str, str, str]]) -> Optional[Tuple[int, str]]:
    pos_abs = False
    circle = False
    blur_hit: Optional[Tuple[int, str]] = None
    chromatic = False
    for d_off, prop_l, val_l, raw_decl in parsed_decls:
        if prop_l == "position" and val_l in ("absolute", "fixed"):
            pos_abs = True
        elif prop_l == "border-radius" and ("50%" in val_l or "9999px" in val_l or "100%" in val_l):
            circle = True
        elif prop_l == "filter" and any(float(m.group(1)) > 0.0 for m in _CSS_BLUR_FUNC_RE.finditer(val_l)):
            blur_hit = (d_off, raw_decl)
        elif prop_l in ("background", "background-color", "background-image") and _css_val_is_chromatic_bg(val_l):
            chromatic = True
    if pos_abs and circle and blur_hit is not None and chromatic:
        return blur_hit
    return None


def _is_tw_decorative_blob(tokens_lower: Sequence[str]) -> bool:
    return (
        any(c in _TW_BLOB_POS_TOKENS for c in tokens_lower)
        and "rounded-full" in tokens_lower
        and any(_TW_BLOB_BLUR_RE.match(c) for c in tokens_lower)
        and any(_TW_BLOB_CHROMATIC_BG_RE.match(c) for c in tokens_lower)
    )


def _transition_animates_layout(val_l: str) -> bool:
    out: List[str] = []
    depth = 0
    for ch in val_l:
        if ch == "(":
            depth += 1
            out.append(" ")
        elif ch == ")":
            if depth > 0:
                depth -= 1
            out.append(" ")
        elif depth == 0:
            out.append(ch)
    for tok in re.split(r"[\s,]+", "".join(out)):
        if tok and _CSS_LAYOUT_PROP_RE.match(tok):
            return True
    return False


def _is_positive_css_length(val_l: str) -> bool:
    m = _CSS_POS_LEN_RE.match(val_l.strip())
    if not m:
        return False
    try:
        return float(m.group(1)) > 0.0
    except ValueError:
        return False


def _is_tw_pos_tracking(tok: str) -> bool:
    m = _TW_POS_TRACKING_RE.match(tok)
    if not m:
        return False
    if m.group(1) is None:
        return True
    try:
        return float(m.group(1)) > 0.0
    except ValueError:
        return False


def _selector_part_is_interactive(part: str, interactive_classes: Set[str]) -> bool:
    stripped = _CSS_PSEUDO_STRIP_RE.sub("", part)
    if _CSS_INTERACTIVE_TAG_RE.search(stripped):
        return True
    if _CSS_INTERACTIVE_ATTR_RE.search(stripped):
        return True
    if _CSS_INTERACTIVE_CLASS_RE.search(stripped):
        return True
    if interactive_classes:
        for cm in _CSS_CLASS_TOKEN_IN_SEL_RE.finditer(stripped):
            if cm.group(1).lower() in interactive_classes:
                return True
    return False


def _class_tokens_hit_segments(tokens_lower: Iterable[str], segments: frozenset[str]) -> bool:
    for tok in tokens_lower:
        if ":" in tok:
            continue
        bare = tok.strip("!")
        if not bare or bare.startswith(_TW_UTILITY_PREFIXES):
            continue
        for seg in re.split(r"[-_]+", bare):
            if seg in segments:
                return True
    return False


def _strip_css_not_clauses(sel: str) -> str:
    """Removes balanced `:not(...)` clauses (quote-aware) so negated selectors never trigger exemptions."""
    out: List[str] = []
    n = len(sel)
    i = 0
    low = sel.lower()
    while i < n:
        if low.startswith(":not(", i):
            depth = 1
            j = i + 5
            q: Optional[str] = None
            while j < n and depth > 0:
                ch = sel[j]
                if q is not None:
                    if ch == "\\" and j + 1 < n:
                        j += 2
                        continue
                    if ch == q:
                        q = None
                elif ch in ("\"", "'"):
                    q = ch
                elif ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                j += 1
            i = j
            continue
        out.append(sel[i])
        i += 1
    return "".join(out)


def _split_css_combinators(sel: str) -> List[str]:
    """Splits a single CSS selector part on top-level combinators (` `, `>`, `+`, `~`) outside quotes/[]/()."""
    parts: List[str] = []
    buf: List[str] = []
    paren = 0
    bracket = 0
    q: Optional[str] = None
    i = 0
    n = len(sel)
    while i < n:
        ch = sel[i]
        if q is not None:
            buf.append(ch)
            if ch == "\\" and i + 1 < n:
                buf.append(sel[i + 1])
                i += 2
                continue
            if ch == q:
                q = None
            i += 1
            continue
        if ch in ("\"", "'"):
            q = ch
            buf.append(ch)
        elif ch == "(":
            paren += 1
            buf.append(ch)
        elif ch == ")":
            if paren > 0:
                paren -= 1
            buf.append(ch)
        elif ch == "[":
            bracket += 1
            buf.append(ch)
        elif ch == "]":
            if bracket > 0:
                bracket -= 1
            buf.append(ch)
        elif paren == 0 and bracket == 0 and ch in (" ", "\t", "\r", "\n", ">", "+", "~"):
            seg = "".join(buf).strip()
            if seg:
                parts.append(seg)
            buf = []
        else:
            buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _media_requires_scripting(at_rule: str, expected: str) -> bool:
    if not at_rule.startswith("@media"):
        return False
    body = at_rule[6:].strip()
    if not body:
        return False
    branches = [b.strip() for b in body.split(",") if b.strip()]
    if not branches:
        return False
    pat = re.compile(rf"\(\s*scripting\s*:\s*{expected}\s*\)", re.IGNORECASE)
    return all(bool(pat.search(b)) and not bool(_CSS_MEDIA_NEG_OR_RE.search(b)) for b in branches)


def _touch_action_status(val_l: str) -> Optional[bool]:
    """Returns True if valid zoom-blocking touch-action, False if valid zoom-allowing, or None if invalid/empty."""
    toks = set(val_l.replace("!important", "").split())
    if not toks or not toks.issubset(_TOUCH_ACTION_VALID_TOKENS):
        return None
    if "none" in toks:
        return True if len(toks) == 1 else None
    if "pinch-zoom" in toks or "manipulation" in toks or "auto" in toks or bool(toks & _TOUCH_ACTION_CSS_WIDE):
        return False
    return True if (toks & _TOUCH_ACTION_PAN_TOKENS) else None


def _tw_touch_action_blocks_zoom(tokens_lower: Sequence[str]) -> bool:
    buckets: Dict[str, List[str]] = {}
    for tok in tokens_lower:
        prefix, raw_base = tok.rsplit(":", 1) if ":" in tok else ("", tok)
        base = raw_base.strip("!")
        if base.startswith("touch-"):
            buckets.setdefault(prefix, []).append(base.removeprefix("touch-"))
    for vals in buckets.values():
        has_none = False
        has_pan = False
        has_pinch = False
        for v in vals:
            if v in ("auto", "manipulation"):
                has_none = False
                has_pan = False
            elif v == "none":
                has_none = True
                has_pan = False
                has_pinch = False
            elif v == "pinch-zoom":
                has_pinch = True
            elif v in _TOUCH_ACTION_PAN_TOKENS:
                has_pan = True
                has_none = False
        if has_none or (has_pan and not has_pinch):
            return True
    return False
_CSS_REPEATING_STRIPE_RE = re.compile(r"\brepeating-(?:linear|conic)-gradient\s*\(", re.IGNORECASE)
_CSS_GRID_GRADIENT_PAIR_RE = re.compile(
    r"linear-gradient\s*\([^)]{0,160}?\b(?:to\s+right|90deg)\b[^)]{0,160}\)[^;]{0,80}linear-gradient\s*\([^)]{0,160}?\b(?:to\s+bottom|180deg)\b|"
    r"linear-gradient\s*\([^)]{0,160}?\b(?:to\s+bottom|180deg)\b[^)]{0,160}\)[^;]{0,80}linear-gradient\s*\([^)]{0,160}?\b(?:to\s+right|90deg)\b",
    re.IGNORECASE,
)
_CSS_NEUTRAL_SIDE_COLOR_RE = re.compile(
    r"\b(?:transparent|inherit|initial|unset|currentcolor)\b",
    re.IGNORECASE,
)
_CSS_PX_VAL_RE = re.compile(r"\b(\d+(?:\.\d+)?)px\b", re.IGNORECASE)
_CSS_REM_VAL_RE = re.compile(r"\b(\d+(?:\.\d+)?)rem\b", re.IGNORECASE)

_DESIGN_EXEMPT_HEXES = frozenset({"#000000", "#ffffff"})
_DESIGN_GENERIC_FONTS = frozenset({
    "sans-serif", "serif", "monospace", "cursive", "fantasy", "system-ui",
    "ui-sans-serif", "ui-serif", "ui-monospace", "ui-rounded",
    "-apple-system", "blinkmacsystemfont", "segoe ui", "inherit", "initial", "unset",
})
_DESIGN_CLAUSE_SPLIT_RE = re.compile(
    r"(?i)[.!?;:\n]|\u2014|\u2013|\binstead of\b|\brather than\b|\bas opposed to\b|\boutside\b|\bexcept\b|\bunless\b"
)
_DESIGN_NEG_BOUNDARY_RE = re.compile(r"(?i)^(?:instead of|rather than|as opposed to)$")
_DESIGN_DIR_NEG_RE = re.compile(
    r"(?i)\b(?:no|not|never|nor|avoid\w*|don'?t|do not|forbid\w*|banned|ban|prohibit\w*|deprecat\w*|never use|wrong|anti-?pattern\w*)\b"
)
_DESIGN_NEG_HEADING_RE = re.compile(
    r"(?i)\b(?:don'?ts?|do not|avoid|never|anti-?patterns?|forbidden|banned|deprecated|wrong)\b"
)
_DESIGN_BOTH_HEADING_RE = re.compile(
    r"(?i)\bdo'?s?\b[\s,&/|+-]+(?:(?:and|or|vs\.?)[\s,&/|+-]+)?\b(?:don'?ts?|do not)\b"
)
_DESIGN_HEX_RE = re.compile(r"(?<![0-9a-fA-F])#([0-9a-fA-F]{3}|[0-9a-fA-F]{6})\b")
_DESIGN_BACKTICK_FONT_RE = re.compile(r"`([A-Z][A-Za-z0-9 -]{2,36})`")
_INLINE_IGNORE_DIRECTIVE_RE = re.compile(
    r"\bplumbwork-ui-ignore-(next-line|file)\s+(UI-(?:[1-9]|1[0-9]|2[0-4]))\s*:\s*([^\n*<>]{3,160})",
    re.IGNORECASE,
)


def _normalize_hex6(raw_hex: str) -> Optional[Tuple[str, Tuple[int, int, int]]]:
    h = raw_hex.strip().lstrip("#").lower()
    if len(h) == 3:
        h = "".join(c * 2 for c in h)
    if len(h) != 6 or any(c not in "0123456789abcdef" for c in h):
        return None
    rgb = (int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16))
    return f"#{h}", rgb


def _parse_simple_design_frontmatter(text: str) -> Tuple[Optional[Dict[str, Any]], str]:
    """
    Strict pure-stdlib YAML frontmatter parser supporting 1-level Plumbwork and 2-level Google Labs
    DESIGN.md schemas. Returns `(parsed_dict_or_None, markdown_body)`. Raises ValueError on malformed
    frontmatter (unclosed `---`, tabs, unterminated quotes, unquoted `#RRGGBB`, or non-mapping sections).
    """
    src = text[1:] if text.startswith("\ufeff") else text
    if not re.match(r"^---[ \t]*(?:\r?\n|\Z)", src):
        return None, src
    m = re.match(r"^---[ \t]*\r?\n(.*?)\r?\n---[ \t]*(?:\r?\n|\Z)", src, re.DOTALL)
    if not m:
        raise ValueError("Malformed DESIGN.md frontmatter: opening '---' without closing '---'.")
    block = m.group(1)
    body = src[m.end():]

    def _unquote_strict(val: str, line_no: int) -> str:
        quote: Optional[str] = None
        stripped = val.strip()
        for idx, ch in enumerate(stripped):
            if quote is not None:
                if ch == quote and (idx == 0 or stripped[idx - 1] != "\\"):
                    quote = None
            elif ch in ("\"", "'"):
                quote = ch
            elif ch == "#" and (idx == 0 or stripped[idx - 1].isspace()):
                stripped = stripped[:idx].strip()
                break
        if quote is not None:
            raise ValueError(f"Malformed DESIGN.md frontmatter line {line_no}: unterminated quote.")
        if len(stripped) >= 2 and stripped[0] == stripped[-1] and stripped[0] in ("\"", "'"):
            return stripped[1:-1]
        return stripped

    root: Dict[str, Any] = {}
    stack: List[Tuple[int, Dict[str, Any]]] = [(-1, root)]
    for line_no, raw_line in enumerate(block.splitlines(), start=2):
        if not raw_line.strip() or raw_line.lstrip().startswith("#"):
            continue
        if "\t" in raw_line[: len(raw_line) - len(raw_line.lstrip())]:
            raise ValueError(f"Malformed DESIGN.md frontmatter line {line_no}: tab indentation is not allowed.")
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        stripped = raw_line.strip()
        if stripped.startswith("- "):
            continue
        if ":" not in stripped:
            raise ValueError(f"Malformed DESIGN.md frontmatter line {line_no}: expected 'key: value' mapping entry.")
        key, rest = stripped.split(":", 1)
        key = key.strip().strip("\"'")
        if not key:
            raise ValueError(f"Malformed DESIGN.md frontmatter line {line_no}: empty mapping key.")
        while len(stack) > 1 and indent <= stack[-1][0]:
            stack.pop()
        parent = stack[-1][1]
        val_str = rest.strip()
        if not val_str:
            child: Dict[str, Any] = {}
            parent[key] = child
            stack.append((indent, child))
        elif val_str.startswith("#"):
            if _DESIGN_HEX_RE.match(val_str):
                raise ValueError(
                    f"Malformed DESIGN.md frontmatter line {line_no}: unquoted hex color '{val_str}' "
                    "(quote hex strings e.g. \"#2563EB\" for YAML compatibility)."
                )
            child = {}
            parent[key] = child
            stack.append((indent, child))
        else:
            parent[key] = _unquote_strict(val_str, line_no)
    return root, body


@dataclass
class DesignTokens:
    colors_rgb: List[Tuple[int, int, int]] = field(default_factory=list)
    fonts: Set[str] = field(default_factory=set)
    radii_px: List[float] = field(default_factory=list)
    font_sizes_px: List[float] = field(default_factory=list)

    def has_any(self) -> bool:
        return bool(self.colors_rgb or self.fonts or self.radii_px or self.font_sizes_px)


def _extract_font_families(raw_font_stack: str) -> List[str]:
    out: List[str] = []
    for part in raw_font_stack.split(","):
        cleaned = part.strip().strip("\"'").lower()
        if cleaned and not cleaned.startswith("var("):
            out.append(cleaned)
    return out


def _parse_len_to_px(raw_val: str) -> Optional[float]:
    v = raw_val.strip().lower()
    if v in ("0", "0px", "0rem"):
        return 0.0
    m_px = re.fullmatch(r"(\d+(?:\.\d+)?)px", v)
    if m_px:
        return float(m_px.group(1))
    m_rem = re.fullmatch(r"(\d+(?:\.\d+)?)rem", v)
    if m_rem:
        return float(m_rem.group(1)) * 16.0
    return None


def parse_design_md_tokens(text: str) -> DesignTokens:
    """Parses optional YAML frontmatter (1- or 2-level) and clause-aware prose tokens from DESIGN.md."""
    tokens = DesignTokens()
    seen_hex: Set[str] = set()
    seen_radii: Set[float] = set()
    seen_sizes: Set[float] = set()

    def _add_hex(raw: str) -> None:
        norm = _normalize_hex6(raw)
        if norm and norm[0] not in seen_hex:
            seen_hex.add(norm[0])
            tokens.colors_rgb.append(norm[1])

    def _add_radius(px: Optional[float]) -> None:
        if px is not None and px > 0 and px not in seen_radii:
            seen_radii.add(px)
            tokens.radii_px.append(px)

    def _add_size(px: Optional[float]) -> None:
        if px is not None and px > 0 and px not in seen_sizes:
            seen_sizes.add(px)
            tokens.font_sizes_px.append(px)

    fm, body = _parse_simple_design_frontmatter(text)
    if isinstance(fm, dict):
        for sec_key in ("colors", "fonts", "font-sizes", "fontSizes", "typography", "rounded", "radii", "border-radius"):
            if sec_key in fm and not isinstance(fm[sec_key], dict):
                raise ValueError(f"Malformed DESIGN.md frontmatter: `{sec_key}` must be a mapping.")
        colors_map = fm.get("colors")
        if isinstance(colors_map, dict):
            for v in colors_map.values():
                if isinstance(v, str):
                    for hm in _DESIGN_HEX_RE.finditer(v):
                        _add_hex(hm.group(0))
        fonts_map = fm.get("fonts")
        if isinstance(fonts_map, dict):
            for v in fonts_map.values():
                if isinstance(v, str):
                    tokens.fonts.update(_extract_font_families(v))
        fs_map = fm.get("font-sizes") or fm.get("fontSizes")
        if isinstance(fs_map, dict):
            for v in fs_map.values():
                if isinstance(v, str):
                    _add_size(_parse_len_to_px(v))
        typo_map = fm.get("typography")
        if isinstance(typo_map, dict):
            for entry in typo_map.values():
                if isinstance(entry, dict):
                    ff = entry.get("fontFamily") or entry.get("font-family")
                    if isinstance(ff, str):
                        tokens.fonts.update(_extract_font_families(ff))
                    fsz = entry.get("fontSize") or entry.get("font-size")
                    if isinstance(fsz, str):
                        _add_size(_parse_len_to_px(fsz))
                elif isinstance(entry, str):
                    tokens.fonts.update(_extract_font_families(entry))
        rounded_map = fm.get("rounded") or fm.get("radii") or fm.get("border-radius")
        if isinstance(rounded_map, dict):
            for v in rounded_map.values():
                if isinstance(v, str):
                    _add_radius(_parse_len_to_px(v))

    # Clause-aware prose extraction (frontmatter already stripped; respects negative headings & clauses)
    in_fence = False
    in_neg_section = False
    in_radius_section = False
    in_type_section = False
    for raw_line in body.splitlines():
        s_line = raw_line.strip()
        if s_line.startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence or not s_line:
            continue
        m_head = re.match(r"^(#{1,6})\s+(.+)$", s_line)
        if m_head:
            htitle = m_head.group(2)
            in_neg_section = bool(_DESIGN_NEG_HEADING_RE.search(htitle)) and not bool(_DESIGN_BOTH_HEADING_RE.search(htitle))
            hl = htitle.lower()
            in_radius_section = "radius" in hl or "corner" in hl or "spacing" in hl
            in_type_section = "typography" in hl or "font" in hl
            continue
        if in_neg_section:
            continue

        # Split line into clauses honoring negating boundaries ("instead of", "rather than")
        clauses: List[Tuple[str, bool]] = []
        last = 0
        next_neg = False
        for cm in _DESIGN_CLAUSE_SPLIT_RE.finditer(s_line):
            seg = s_line[last:cm.start()].strip()
            if seg:
                clauses.append((seg, next_neg))
            boundary = cm.group(0).strip()
            next_neg = bool(_DESIGN_NEG_BOUNDARY_RE.match(boundary))
            last = cm.end()
        tail = s_line[last:].strip()
        if tail:
            clauses.append((tail, next_neg))

        for clause, forced_neg in clauses:
            if forced_neg:
                continue
            neg_m = _DESIGN_DIR_NEG_RE.search(clause)
            aff_part = clause[:neg_m.start()] if neg_m else clause
            if not aff_part.strip():
                continue
            for hm in _DESIGN_HEX_RE.finditer(aff_part):
                _add_hex(hm.group(0))
            if in_radius_section or "radius" in aff_part.lower():
                for pm in _CSS_PX_VAL_RE.finditer(aff_part):
                    val_px = float(pm.group(1))
                    if 0 < val_px <= 64:
                        _add_radius(val_px)
            if in_type_section:
                for fm_bt in _DESIGN_BACKTICK_FONT_RE.finditer(aff_part):
                    cand = fm_bt.group(1).strip().lower()
                    if cand not in {"true", "false", "none", "auto"} and not cand.startswith("mode"):
                        tokens.fonts.add(cand)
                for pm in _CSS_PX_VAL_RE.finditer(aff_part):
                    val_px = float(pm.group(1))
                    if 10 <= val_px <= 96:
                        _add_size(val_px)
                for rm in _CSS_REM_VAL_RE.finditer(aff_part):
                    val_px = float(rm.group(1)) * 16.0
                    if 10 <= val_px <= 96:
                        _add_size(val_px)
    return tokens


def _assert_no_symlink_in_rel_path(path: Path, *, label: str) -> None:
    """Rejects symlinks along relative path segments (or leaf when absolute) without rejecting OS /tmp symlinks."""
    if path.is_symlink():
        raise ValueError(f"Refusing symlinked {label}: {path}")
    if not path.is_absolute():
        cur = Path(".")
        for part in path.parts:
            cur = cur / part
            if cur.is_symlink():
                raise ValueError(f"Refusing symlinked {label} path segment: {cur}")


def _read_bounded_regular_text(path: Path, *, max_bytes: int, label: str) -> str:
    """Opens path with O_NOFOLLOW, verifies S_ISREG, reads <= max_bytes+1, and decodes UTF-8-sig."""
    _assert_no_symlink_in_rel_path(path, label=label)
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(os.fspath(path), flags)
    except FileNotFoundError as exc:
        raise ValueError(f"{label} not found: {path}") from exc
    except OSError as exc:
        raise ValueError(f"Cannot safely open {label} ({path}): {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Refusing non-regular {label}: {path}")
        if st.st_size > max_bytes:
            raise ValueError(f"{label} exceeds {max_bytes} byte limit ({st.st_size} bytes): {path}")
        chunks: List[bytes] = []
        total = 0
        while True:
            buf = os.read(fd, 65536)
            if not buf:
                break
            total += len(buf)
            if total > max_bytes:
                raise ValueError(f"{label} exceeds {max_bytes} byte limit: {path}")
            chunks.append(buf)
        return b"".join(chunks).decode("utf-8-sig")
    finally:
        os.close(fd)


def _load_design_tokens(path: Path) -> Optional[DesignTokens]:
    dtext = _read_bounded_regular_text(path, max_bytes=MAX_DESIGN_MD_BYTES, label="DESIGN.md")
    parsed_toks = parse_design_md_tokens(dtext)
    return parsed_toks if parsed_toks.has_any() else None


def _discover_ancestor_file(start_dir: Path, filename: str, *, max_levels: int = 8) -> Optional[Path]:
    """Walks up lexically from abspath(start_dir) refusing non-system symlinked ancestor dirs and non-regular matches."""
    try:
        cur = Path(os.path.abspath(start_dir))
    except (OSError, RuntimeError, ValueError) as exc:
        raise ValueError(f"Cannot inspect ancestor directory {start_dir}: {exc}") from exc
    stop_roots = {
        Path(os.path.abspath(os.sep)),
        Path("/tmp"),
        Path("/var"),
        Path("/private"),
        Path("/private/tmp"),
        Path("/private/var"),
        Path(os.path.abspath(tempfile.gettempdir())),
    }
    try:
        stop_roots.add(Path(tempfile.gettempdir()).resolve())
    except OSError:
        pass
    for _ in range(max_levels):
        if cur in stop_roots:
            break
        if cur.is_symlink():
            raise ValueError(f"Refusing symlinked ancestor directory while searching for {filename}: {cur}")
        cand = cur / filename
        if os.path.lexists(cand):
            if cand.is_symlink():
                raise ValueError(f"Refusing symlinked {filename}: {cand}")
            if not cand.is_file():
                raise ValueError(f"Refusing non-regular {filename}: {cand}")
            return cand
        if any(os.path.lexists(cur / marker) for marker in _PROJECT_ROOT_MARKERS):
            break
        if cur.parent == cur:
            break
        cur = cur.parent
    return None


@dataclass
class _IgnoreEntry:
    source: str       # "inline" | "config"
    kind: str         # "next-line" | "file" | "value" | "rule" | "config-file"
    rule_id: str      # UI-N or "" for config-file
    location: str
    reason: str
    target_line: int = 0
    value_sub: str = ""
    file_glob: str = ""
    used: bool = False


@dataclass
class IgnoreConfig:
    entries: List[_IgnoreEntry] = field(default_factory=list)

    def unused_ignores(self) -> List[UnusedIgnore]:
        return [
            UnusedIgnore(
                source=entry.source,
                rule_id=entry.rule_id or "*",
                location=entry.location,
                detail=entry.value_sub or entry.file_glob or entry.rule_id,
                reason=entry.reason,
            )
            for entry in self.entries
            if not entry.used
        ]


def load_ignore_config(path: Path) -> IgnoreConfig:
    """Loads and strictly validates .plumbwork-ui-ignore.json (blocking rules cannot be blanket-disabled)."""
    raw = _read_bounded_regular_text(path, max_bytes=MAX_IGNORE_CONFIG_BYTES, label="ignore config")
    try:
        data = json.loads(raw)
    except (ValueError, RecursionError) as exc:
        raise ValueError(f"Malformed ignore config {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"Ignore config root must be a JSON object: {path}")

    allowed_keys = {"ignoreValues", "ignoreFiles", "ignoreRules", "$schema", "_doc"}
    unknown = set(data.keys()) - allowed_keys
    if unknown:
        raise ValueError(f"Unknown keys in ignore config {path}: {', '.join(sorted(unknown))}")

    def _require_list(sec: str) -> List[Any]:
        val = data.get(sec)
        if val is None:
            return []
        if not isinstance(val, list):
            raise ValueError(f"`{sec}` must be a JSON array in {path}")
        return val

    def _require_str(item: Dict[str, Any], key: str, label: str, *, required: bool = True) -> str:
        val = item.get(key)
        if val is None and not required:
            return ""
        if not isinstance(val, str):
            raise ValueError(f"{label}.{key} must be a string in {path}")
        return val.strip()

    cfg = IgnoreConfig()
    loc = path.name

    for idx, item in enumerate(_require_list("ignoreValues")):
        if not isinstance(item, dict):
            raise ValueError(f"ignoreValues[{idx}] must be an object in {path}")
        bad_k = set(item.keys()) - {"rule", "value", "reason", "file"}
        if bad_k:
            raise ValueError(f"ignoreValues[{idx}] has unknown key(s) {', '.join(sorted(bad_k))} in {path}")
        rule = _require_str(item, "rule", f"ignoreValues[{idx}]").upper()
        val = _require_str(item, "value", f"ignoreValues[{idx}]")
        reason = _require_str(item, "reason", f"ignoreValues[{idx}]")
        fglob = _require_str(item, "file", f"ignoreValues[{idx}]", required=False)
        if rule not in RULES:
            raise ValueError(f"ignoreValues[{idx}] invalid rule {rule!r} in {path}")
        if not val or val == "*":
            raise ValueError(f"ignoreValues[{idx}] requires a specific non-wildcard value in {path}")
        if RULES[rule].blocking:
            if not fglob:
                raise ValueError(f"ignoreValues[{idx}] for blocking rule {rule} requires a non-empty `file` scope in {path}")
            if len(val) < 4 or not any(ch.isalnum() for ch in val):
                raise ValueError(
                    f"ignoreValues[{idx}] for blocking rule {rule} requires a specific value (>=4 chars with alphanumerics) in {path}"
                )
        if len(reason) < 3:
            raise ValueError(f"ignoreValues[{idx}] requires a non-empty reason in {path}")
        cfg.entries.append(
            _IgnoreEntry(
                source="config",
                kind="value",
                rule_id=rule,
                location=f"{loc}#ignoreValues[{idx}]",
                reason=reason,
                value_sub=val.lower(),
                file_glob=fglob,
            )
        )

    for idx, item in enumerate(_require_list("ignoreRules")):
        if not isinstance(item, dict):
            raise ValueError(f"ignoreRules[{idx}] must be an object in {path}")
        bad_k = set(item.keys()) - {"rule", "reason"}
        if bad_k:
            raise ValueError(f"ignoreRules[{idx}] has unknown key(s) {', '.join(sorted(bad_k))} in {path}")
        rule = _require_str(item, "rule", f"ignoreRules[{idx}]").upper()
        reason = _require_str(item, "reason", f"ignoreRules[{idx}]")
        if rule not in RULES:
            raise ValueError(f"ignoreRules[{idx}] invalid rule {rule!r} in {path}")
        if RULES[rule].blocking:
            raise ValueError(
                f"ignoreRules[{idx}] cannot blanket-disable blocking rule {rule} in {path} "
                "(use scoped ignoreValues with file, value, and reason instead)."
            )
        if len(reason) < 3:
            raise ValueError(f"ignoreRules[{idx}] requires a non-empty reason in {path}")
        cfg.entries.append(
            _IgnoreEntry(
                source="config",
                kind="rule",
                rule_id=rule,
                location=f"{loc}#ignoreRules[{idx}]",
                reason=reason,
            )
        )

    for idx, item in enumerate(_require_list("ignoreFiles")):
        if not isinstance(item, dict):
            raise ValueError(f"ignoreFiles[{idx}] must be an object in {path}")
        bad_k = set(item.keys()) - {"path", "reason"}
        if bad_k:
            raise ValueError(f"ignoreFiles[{idx}] has unknown key(s) {', '.join(sorted(bad_k))} in {path}")
        fpath = _require_str(item, "path", f"ignoreFiles[{idx}]")
        reason = _require_str(item, "reason", f"ignoreFiles[{idx}]")
        if not fpath:
            raise ValueError(f"ignoreFiles[{idx}] requires a non-empty path/glob in {path}")
        if len(reason) < 3:
            raise ValueError(f"ignoreFiles[{idx}] requires a non-empty reason in {path}")
        cfg.entries.append(
            _IgnoreEntry(
                source="config",
                kind="config-file",
                rule_id="",
                location=f"{loc}#ignoreFiles[{idx}]",
                reason=reason,
                file_glob=fpath,
            )
        )
    return cfg


def _extract_inline_ignores(text: str, line_starts: Sequence[int], *, is_js_like: bool) -> List[_IgnoreEntry]:
    """Extracts reasoned inline plumbwork-ui-ignore-{next-line,file} directives strictly from real comments (skipping strings/attrs)."""
    comment_spans: List[Tuple[int, int, str, bool]] = []  # (start, end, body, is_closed)
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        # Skip single/double/backtick quoted strings & HTML attribute values (avoiding e.g. accept="image/*")
        if ch in ("\"", "'", "`"):
            q = ch
            i += 1
            while i < n:
                c2 = text[i]
                if c2 == "\\" and i + 1 < n:
                    i += 2
                    continue
                if c2 == q:
                    i += 1
                    break
                if q != "`" and c2 == "\n":
                    break
                i += 1
            continue
        if text.startswith("<!--", i):
            end = text.find("-->", i + 4)
            if end != -1:
                comment_spans.append((i, end + 3, text[i + 4 : end], True))
                i = end + 3
            else:
                comment_spans.append((i, n, text[i + 4 :], False))
                i = n
            continue
        if text.startswith("/*", i):
            end = text.find("*/", i + 2)
            if end != -1:
                comment_spans.append((i, end + 2, text[i + 2 : end], True))
                i = end + 2
            else:
                comment_spans.append((i, n, text[i + 2 :], False))
                i = n
            continue
        if is_js_like and text.startswith("//", i) and (i == 0 or text[i - 1] != ":"):
            end = text.find("\n", i + 2)
            j = end if end != -1 else n
            comment_spans.append((i, j, text[i + 2 : j], True))
            i = j
            continue
        i += 1

    entries: List[_IgnoreEntry] = []
    for start_off, end_off, body, is_closed in comment_spans:
        end_line = bisect.bisect_right(line_starts, max(start_off, end_off - 1))
        for m in _INLINE_IGNORE_DIRECTIVE_RE.finditer(body):
            kind = m.group(1).lower()
            if kind == "next-line" and not is_closed:
                continue
            rule_id = m.group(2).upper()
            reason = m.group(3).strip().rstrip("*/->").strip()
            if rule_id not in RULES or len(reason) < 3:
                continue
            entries.append(
                _IgnoreEntry(
                    source="inline",
                    kind=kind,
                    rule_id=rule_id,
                    location=f"L{end_line}",
                    reason=reason,
                    target_line=(end_line + 1) if kind == "next-line" else 0,
                )
            )
    return entries


def _css_block_scan_extended(
    clean_css: str,
    base_offset: int,
    effective_mode: str,
    design_tokens: Optional[DesignTokens],
    raw_hits: List[Tuple[str, int, str]],
    *,
    has_rtl_context: bool = False,
    has_cursive_rtl: bool = False,
    interactive_classes: Optional[Set[str]] = None,
    hover_candidates: Optional[List[Tuple[int, str]]] = None,
) -> bool:
    """Single-pass CSS scanner for UI-3 (plain-CSS blobs/@apply), UI-6 (root touch-action), UI-11..UI-12, UI-14..UI-16, UI-18..UI-22, UI-24; returns whether any positive :focus/focus: exists."""
    iclasses = interactive_classes if interactive_classes is not None else set()
    reported_kf_ui22: Set[str] = set()
    ui20_candidates: List[Tuple[Set[str], int, str]] = []
    scripting_none_visible: Set[str] = set()
    has_focus = False
    for raw_sel, selector, sel_off, decls, apply_dirs, at_ctx, in_keyframes in _iter_css_blocks_ctx(clean_css):
        if in_keyframes:
            if effective_mode != "game":
                kf_key = next((a for a in at_ctx if a.startswith(("@keyframes", "@-webkit-keyframes"))), "@keyframes")
                if kf_key not in reported_kf_ui22:
                    for d_off, prop_l, _val_l, raw_decl in _parse_css_decls(decls):
                        if _CSS_LAYOUT_PROP_RE.match(prop_l):
                            reported_kf_ui22.add(kf_key)
                            raw_hits.append(("UI-22", base_offset + d_off, raw_decl))
                            break
            continue
        if _CSS_KEYFRAME_SEL_RE.match(raw_sel):
            continue

        sel_parts = _split_css_selector_list(selector)
        sel_l = selector.lower()
        sel_no_not_focus = _CSS_NOT_FOCUS_RE.sub("", sel_l)
        if ":focus" in sel_no_not_focus:
            has_focus = True
        is_heading_sel = bool(_CSS_HEADING_SEL_RE.search(sel_l))
        is_exempt_side_sel = bool(sel_parts)
        for part in sel_parts:
            p_segs = _split_css_combinators(part)
            subj_no_not = _strip_css_not_clauses(p_segs[-1]) if p_segs else ""
            if not (
                bool(_CSS_UI12_EXEMPT_SEL_RE.search(subj_no_not))
                or _class_tokens_hit_segments(
                    (cm.group(1).lower() for cm in _CSS_CLASS_TOKEN_IN_SEL_RE.finditer(subj_no_not)),
                    _UI12_EXEMPT_CLASS_SEGMENTS,
                )
            ):
                is_exempt_side_sel = False
                break
        in_safe_reveal_at = any(
            a.startswith("@starting-style") or _media_requires_scripting(a, "enabled")
            for a in at_ctx
        )
        in_scripting_none_at = any(_media_requires_scripting(a, "none") for a in at_ctx)
        reveal_tokens: Set[str] = set()
        all_reveal_tokens: Set[str] = set()
        for part in sel_parts:
            clean_part = _strip_css_not_clauses(part)
            p_toks = {m.group(0).lower() for m in _CSS_REVEAL_TOK_RE.finditer(clean_part)}
            if p_toks:
                all_reveal_tokens.update(p_toks)
            if (
                _CSS_REVEAL_SEL_RE.search(clean_part)
                and not _CSS_JS_GUARD_RE.search(clean_part)
                and not (
                    bool(_CSS_UI20_OVERLAY_SEL_RE.search(clean_part))
                    or _class_tokens_hit_segments(
                        (cm.group(1).lower() for cm in _CSS_CLASS_TOKEN_IN_SEL_RE.finditer(clean_part)),
                        _UI20_OVERLAY_SEGMENTS,
                    )
                )
            ):
                reveal_tokens.update(p_toks or {clean_part.strip().lower()})
        is_page_root_sel = False
        for part in sel_parts:
            m_wrap = _CSS_IS_WHERE_WRAP_RE.match(part.strip())
            root_cands = _split_css_selector_list(m_wrap.group(1)) if m_wrap else [part]
            for rc in root_cands:
                r_segs = _split_css_combinators(rc)
                if not r_segs or "::" in r_segs[-1]:
                    continue
                subj_r, anc_r = r_segs[-1], r_segs[:-1]
                subj_rl = subj_r.lower()
                if (subj_rl == "*" or subj_rl.startswith("*:not(")) and all(_CSS_ROOT_ELEM_SEG_RE.match(a) for a in anc_r):
                    is_page_root_sel = True
                    break
                if _CSS_ROOT_ELEM_SEG_RE.match(subj_r) and all(_CSS_ROOT_ANCESTOR_SEG_RE.match(a) for a in anc_r):
                    is_page_root_sel = True
                    break
            if is_page_root_sel:
                break

        # UI-21: collect positive :hover candidates (cached block interactivity for @apply)
        block_is_interactive: Optional[bool] = None
        if hover_candidates is not None and ":hover" in sel_l and ":focus" not in sel_no_not_focus:
            for part in sel_parts:
                if ":hover" in part.lower() and _selector_part_is_interactive(part, iclasses):
                    hover_candidates.append((base_offset + sel_off, part))
                    block_is_interactive = True
                    break

        # @apply checks (UI-3 blob/unshaded AI gradient, UI-6 root touch-action, UI-11, UI-20 opacity-0, UI-21 hover/focus, UI-22, UI-24)
        apply_op_zero: Optional[Tuple[int, str]] = None
        apply_op_visible = False
        last_apply_touch: Optional[Tuple[int, bool, str]] = None
        if apply_dirs:
            all_ap_tokens = [tok for _, raw_ap in apply_dirs for tok in raw_ap.split()[1:]]
            all_ap_lower = [t.lower() for t in all_ap_tokens]
            first_ap_off, first_ap_raw = apply_dirs[0]
            if is_page_root_sel:
                last_t_ap: Optional[Tuple[int, str]] = None
                for ap_off_t, raw_ap_t in apply_dirs:
                    if any(t.rsplit(":", 1)[-1].strip("!").lower().startswith("touch-") for t in raw_ap_t.split()[1:]):
                        last_t_ap = (ap_off_t, raw_ap_t)
                if last_t_ap is not None:
                    last_apply_touch = (last_t_ap[0], _tw_touch_action_blocks_zoom(all_ap_lower), last_t_ap[1])
            if _is_tw_decorative_blob(all_ap_lower):
                raw_hits.append(("UI-3", base_offset + first_ap_off, first_ap_raw))
            if any(_TW_GRADIENT_BG_RE.match(t) for t in all_ap_tokens) and any(
                _TW_UNSHADED_AI_GRADIENT_STOP_RE.match(t) for t in all_ap_tokens
            ):
                raw_hits.append(("UI-3", base_offset + first_ap_off, first_ap_raw))
            if any(_TW_BG_CLIP_TEXT_RE.match(t) for t in all_ap_tokens) and any(
                _TW_GRADIENT_BG_RE.match(t) for t in all_ap_tokens
            ):
                raw_hits.append(("UI-11", base_offset + first_ap_off, first_ap_raw))
            if any(_TW_ANY_FOCUS_RE.match(t) for t in all_ap_tokens):
                has_focus = True
            hover_ap_recorded = False
            for ap_off, raw_ap in apply_dirs:
                ap_toks = raw_ap.split()[1:]
                for t in ap_toks:
                    tl = t.lower()
                    if tl == "opacity-0":
                        apply_op_zero = (ap_off, raw_ap)
                        apply_op_visible = False
                    elif tl.startswith("opacity-") and tl != "opacity-0":
                        apply_op_zero = None
                        apply_op_visible = True
                if hover_candidates is not None and not hover_ap_recorded and any(_TW_HOVER_RE.match(t) for t in ap_toks):
                    if block_is_interactive is None:
                        block_is_interactive = any(_selector_part_is_interactive(p, iclasses) for p in sel_parts)
                    if block_is_interactive:
                        hover_candidates.append((base_offset + ap_off, raw_ap))
                        hover_ap_recorded = True
                if effective_mode != "game":
                    if any(
                        (m_tr := _TW_ARB_TRANSITION_RE.match(t)) is not None
                        and _transition_animates_layout(m_tr.group(1).replace("_", " ").lower())
                        for t in ap_toks
                    ):
                        raw_hits.append(("UI-22", base_offset + ap_off, raw_ap))
                if has_rtl_context:
                    if any(_TW_RTL_PHYSICAL_RE.match(t) for t in ap_toks) or (
                        has_cursive_rtl and any(_is_tw_pos_tracking(t) for t in ap_toks)
                    ):
                        raw_hits.append(("UI-24", base_offset + ap_off, raw_ap))

        parsed = list(_parse_css_decls(decls))
        if not parsed:
            if in_scripting_none_at and apply_op_visible and all_reveal_tokens:
                scripting_none_visible.update(all_reveal_tokens)
            elif not in_safe_reveal_at and apply_op_zero is not None and reveal_tokens:
                ui20_candidates.append((reveal_tokens, base_offset + apply_op_zero[0], apply_op_zero[1]))
            if is_page_root_sel and last_apply_touch is not None and last_apply_touch[1]:
                raw_hits.append(("UI-6", base_offset + last_apply_touch[0], last_apply_touch[2]))
            continue

        # UI-3: Plain-CSS decorative blurred hero blob
        blob_hit = _is_plain_css_blob(parsed)
        if blob_hit is not None:
            raw_hits.append(("UI-3", base_offset + blob_hit[0], blob_hit[1]))

        has_bg_clip_text = False
        bg_clip_hit: Optional[Tuple[int, str]] = None
        has_gradient_bg = False
        has_radius = False
        side_tab_hit: Optional[Tuple[int, str]] = None
        has_thin_border = False
        wide_shadow_hit: Optional[Tuple[int, str]] = None
        last_opacity: Optional[Tuple[int, str, str]] = None
        last_touch_action: Optional[Tuple[int, bool, str]] = None

        for d_off, prop_l, val_l, raw_decl in parsed:
            # UI-6: page-root touch-action blocking pinch-zoom (ignore empty/invalid values)
            if is_page_root_sel and prop_l == "touch-action":
                ta_status = _touch_action_status(val_l)
                if ta_status is not None:
                    last_touch_action = (d_off, ta_status, raw_decl)
            # UI-11: gradient text
            if prop_l in ("background-clip", "-webkit-background-clip") and val_l == "text":
                has_bg_clip_text = True
                bg_clip_hit = (d_off, raw_decl)
            if prop_l in ("background", "background-image") and "gradient(" in val_l:
                has_gradient_bg = True

            # UI-12: rounded + thick single-side border
            if prop_l == "border-radius" and val_l not in ("0", "0px", "none", "inherit", "initial", "unset"):
                has_radius = True
            if prop_l in ("border-left", "border-right") and _CSS_BORDER_SIDE_THICK_RE.match(val_l):
                if not _CSS_NEUTRAL_SIDE_COLOR_RE.search(val_l):
                    side_tab_hit = (d_off, raw_decl)

            # UI-14: extreme negative tracking on non-headings
            if prop_l == "letter-spacing" and not is_heading_sel:
                m_ls = _CSS_LETTER_SPACING_EM_RE.match(val_l)
                if m_ls and float(m_ls.group(1)) <= -0.05:
                    raw_hits.append(("UI-14", base_offset + d_off, raw_decl))

            # UI-15 & UI-16: shadows & borders
            if prop_l == "border" and _CSS_BORDER_1PX_RE.match(val_l):
                has_thin_border = True
            if prop_l == "box-shadow" and val_l not in ("none", "0", "inherit", "initial", "unset"):
                if effective_mode != "game" and _has_hard_offset_shadow(val_l):
                    raw_hits.append(("UI-15", base_offset + d_off, raw_decl))
                for m_blur in _CSS_WIDE_SHADOW_BLUR_RE.finditer(val_l):
                    if float(m_blur.group(1)) >= 16.0:
                        wide_shadow_hit = (d_off, raw_decl)
                        break

            # UI-18: repeating stripes / 2-axis CSS grid background
            if effective_mode != "game" and prop_l in ("background", "background-image"):
                if _CSS_REPEATING_STRIPE_RE.search(val_l) or _CSS_GRID_GRADIENT_PAIR_RE.search(val_l):
                    raw_hits.append(("UI-18", base_offset + d_off, raw_decl))

            # UI-19: DESIGN.md token drift
            if design_tokens is not None and "var(" not in val_l:
                _check_css_decl_design_drift(prop_l, val_l, raw_decl, base_offset + d_off, design_tokens, raw_hits)

            # UI-20: track effective opacity in block
            if prop_l == "opacity":
                last_opacity = (d_off, val_l, raw_decl)

            # UI-22: transition animating layout properties outside game mode
            if effective_mode != "game" and prop_l in ("transition", "transition-property"):
                if _transition_animates_layout(val_l):
                    raw_hits.append(("UI-22", base_offset + d_off, raw_decl))

            # UI-24: RTL physical horizontal sides & positive cursive letter-spacing
            if has_rtl_context:
                if (
                    prop_l in _RTL_PHYSICAL_SIDE_PROPS
                    and val_l not in _RTL_ZERO_OR_NONE
                    and not (prop_l in ("left", "right") and val_l == "auto")
                ):
                    raw_hits.append(("UI-24", base_offset + d_off, raw_decl))
                elif prop_l == "text-align" and val_l in ("left", "right"):
                    raw_hits.append(("UI-24", base_offset + d_off, raw_decl))
                elif has_cursive_rtl and prop_l == "letter-spacing" and _is_positive_css_length(val_l):
                    raw_hits.append(("UI-24", base_offset + d_off, raw_decl))

        if has_bg_clip_text and has_gradient_bg and bg_clip_hit is not None:
            raw_hits.append(("UI-11", base_offset + bg_clip_hit[0], bg_clip_hit[1]))
        if has_radius and side_tab_hit is not None and not is_exempt_side_sel:
            raw_hits.append(("UI-12", base_offset + side_tab_hit[0], side_tab_hit[1]))
        if has_thin_border and wide_shadow_hit is not None:
            raw_hits.append(("UI-16", base_offset + wide_shadow_hit[0], wide_shadow_hit[1]))
        if in_scripting_none_at and all_reveal_tokens:
            if (last_opacity is not None and last_opacity[1] not in ("0", "0.0", "0%")) or (
                last_opacity is None and apply_op_visible
            ):
                scripting_none_visible.update(all_reveal_tokens)
        if not in_safe_reveal_at and reveal_tokens:
            if last_opacity is not None and last_opacity[1] in ("0", "0.0", "0%"):
                ui20_candidates.append((reveal_tokens, base_offset + last_opacity[0], last_opacity[2]))
            elif last_opacity is None and apply_op_zero is not None:
                ui20_candidates.append((reveal_tokens, base_offset + apply_op_zero[0], apply_op_zero[1]))
        if is_page_root_sel:
            eff_ta: Optional[Tuple[int, bool, str]] = None
            if last_touch_action is not None and last_apply_touch is not None:
                eff_ta = last_apply_touch if last_apply_touch[0] > last_touch_action[0] else last_touch_action
            else:
                eff_ta = last_touch_action or last_apply_touch
            if eff_ta is not None and eff_ta[1]:
                raw_hits.append(("UI-6", base_offset + eff_ta[0], eff_ta[2]))
    for cand_toks, c_off, c_span in ui20_candidates:
        if not cand_toks.issubset(scripting_none_visible):
            raw_hits.append(("UI-20", c_off, c_span))
    return has_focus


def _check_css_decl_design_drift(
    prop_l: str,
    val_l: str,
    raw_decl: str,
    abs_offset: int,
    tokens: DesignTokens,
    raw_hits: List[Tuple[str, int, str]],
) -> None:
    if prop_l in ("color", "background-color", "border-color") and tokens.colors_rgb:
        for hm in _DESIGN_HEX_RE.finditer(val_l):
            norm = _normalize_hex6(hm.group(0))
            if not norm or norm[0] in _DESIGN_EXEMPT_HEXES:
                continue
            r, g, b = norm[1]
            if not any(abs(r - tr) <= 6 and abs(g - tg) <= 6 and abs(b - tb) <= 6 for tr, tg, tb in tokens.colors_rgb):
                raw_hits.append(("UI-19", abs_offset, raw_decl))
                return
    elif prop_l == "font-family" and tokens.fonts:
        families = _extract_font_families(val_l)
        if families:
            primary = families[0]
            if primary not in _DESIGN_GENERIC_FONTS and primary not in tokens.fonts:
                raw_hits.append(("UI-19", abs_offset, raw_decl))
    elif prop_l == "border-radius" and tokens.radii_px:
        if "9999px" in val_l or "50%" in val_l or val_l in ("0", "0px", "none", "inherit"):
            return
        for pm in _CSS_PX_VAL_RE.finditer(val_l):
            px = float(pm.group(1))
            if px <= 0:
                continue
            if not any(abs(px - tr) <= 0.5 for tr in tokens.radii_px):
                raw_hits.append(("UI-19", abs_offset, raw_decl))
                return
    elif prop_l == "font-size" and tokens.font_sizes_px:
        if "clamp(" in val_l or "calc(" in val_l:
            return
        px = _parse_len_to_px(val_l)
        if px is not None and px > 0:
            if not any(abs(px - ts) <= 0.5 for ts in tokens.font_sizes_px):
                raw_hits.append(("UI-19", abs_offset, raw_decl))


def _scan_extended_rules(
    text: str,
    path: str,
    effective_mode: str,
    design_tokens: Optional[DesignTokens],
    raw_hits: List[Tuple[str, int, str]],
) -> None:
    """Runs ADR-0024 UI-11..UI-19 and v4.0.0 UI-6/UI-20..UI-24 (+ UI-3/UI-11/UI-12 precision) checks skipping comments and <script> blocks."""
    ext = Path(path).suffix.lower() if path and path != "<stdin>" else ""
    is_jsx = ext in {".jsx", ".tsx"} or ext == ""
    is_strict_jsx = ext in {".jsx", ".tsx"}

    is_standalone_css = ext == ".css"
    clean_standalone_css = _mask_css_comments(text) if is_standalone_css else ""
    masked = ""
    style_blocks: List[Tuple[int, str]] = []
    if not is_standalone_css:
        masked, style_blocks = _scan_markup_regions(text, is_jsx=is_jsx)
        if ext == "" and not style_blocks and "{" in text:
            cand_css = _mask_css_comments(text)
            if next(iter(_iter_balanced_tags(cand_css)), None) is None:
                is_standalone_css = True
                clean_standalone_css = cand_css

    if is_standalone_css:
        has_cursive_rtl = bool(_CURSIVE_RTL_CHAR_RE.search(clean_standalone_css) or _CURSIVE_RTL_LANG_RE.search(clean_standalone_css))
        has_rtl = has_cursive_rtl or bool(_RTL_DIR_RE.search(clean_standalone_css) or _RTL_CHAR_RE.search(clean_standalone_css))
        hover_cands: List[Tuple[int, str]] = []
        has_focus = _css_block_scan_extended(
            clean_standalone_css, 0, effective_mode, design_tokens, raw_hits,
            has_rtl_context=has_rtl, has_cursive_rtl=has_cursive_rtl,
            hover_candidates=hover_cands,
        )
        for m in _PLACEHOLDER_IMG_URL_RE.finditer(clean_standalone_css):
            raw_hits.append(("UI-23", m.start(), m.group(0)))
        if hover_cands and not has_focus:
            for h_off, h_span in hover_cands:
                raw_hits.append(("UI-21", h_off, h_span))
        return

    masked_styles = [(body_off, _mask_css_comments(body_txt)) for body_off, body_txt in style_blocks]
    has_cursive_rtl = bool(
        _CURSIVE_RTL_CHAR_RE.search(masked)
        or _CURSIVE_RTL_LANG_RE.search(masked)
        or any(_CURSIVE_RTL_CHAR_RE.search(cs) or _CURSIVE_RTL_LANG_RE.search(cs) for _, cs in masked_styles)
    )
    has_rtl = has_cursive_rtl or bool(
        _RTL_DIR_RE.search(masked)
        or _RTL_CHAR_RE.search(masked)
        or any(_RTL_DIR_RE.search(cs) or _RTL_CHAR_RE.search(cs) for _, cs in masked_styles)
    )

    for body_offset, clean_style in masked_styles:
        for m in _PLACEHOLDER_IMG_URL_RE.finditer(clean_style):
            raw_hits.append(("UI-23", body_offset + m.start(), m.group(0)))

    prev_heading_level: Optional[int] = None
    prev_kicker_candidate: Optional[Tuple[int, str]] = None
    open_p_uppercase: Optional[Tuple[int, str, int]] = None  # (open_offset, open_whole, content_start)
    has_any_focus = False
    hover_candidates: List[Tuple[int, str]] = []
    interactive_markup_classes: Set[str] = set()
    open_tag_depth = 0
    prev_tag_end = 0

    for offset, whole, is_close, raw_tag, attrs, is_self in _iter_balanced_tags(masked):
        # UI-23: scan rendered text node between previous tag and current tag (exempts all tag attributes & JSX depth-0 JS preamble)
        if offset > prev_tag_end:
            gap = masked[prev_tag_end:offset]
            for m in _PLACEHOLDER_IMG_URL_RE.finditer(gap):
                raw_hits.append(("UI-23", prev_tag_end + m.start(), m.group(0)))
            if (not is_strict_jsx) or open_tag_depth > 0:
                for m in _PLACEHOLDER_COPY_RE.finditer(gap):
                    raw_hits.append(("UI-23", prev_tag_end + m.start(), m.group(0)))
        tag = raw_tag.lower()
        is_void = is_self or tag in SELF_CLOSING_TAGS
        tag_end = offset + len(whole)
        prev_tag_end = tag_end

        if is_close:
            if open_tag_depth > 0:
                open_tag_depth -= 1
            if tag == "p" and open_p_uppercase is not None:
                p_off, p_whole, c_start = open_p_uppercase
                inner_txt = re.sub(r"<[^>]+>", " ", masked[c_start:offset])
                inner_txt = " ".join(inner_txt.split())
                if len(inner_txt) >= 60:
                    raw_hits.append(("UI-14", p_off, p_whole))
                open_p_uppercase = None
            continue

        if not is_void:
            open_tag_depth += 1

        # UI-23: placeholder image URLs inside tag attributes (strictly exempting <input>/<textarea> placeholder attrs)
        attrs_for_url = _INPUT_PLACEHOLDER_ATTR_SPAN_RE.sub(lambda m: _space_mask(m.group(0)), attrs) if tag in ("input", "textarea") else attrs
        attr_base_offset = offset + 1 + len(raw_tag)
        for m in _PLACEHOLDER_IMG_URL_RE.finditer(attrs_for_url):
            raw_hits.append(("UI-23", attr_base_offset + m.start(), m.group(0)))

        cls_tokens = _extract_classes(attrs, include_expr=True)
        cls_lower = [c.lower() for c in cls_tokens]
        inline_style = _extract_inline_style(attrs)
        inline_parsed = list(_parse_css_decls(_inline_style_chunks(inline_style))) if inline_style else []
        jsx_style_m = _JSX_STYLE_ATTR_RE.search(attrs)
        jsx_style = jsx_style_m.group(1) if jsx_style_m else ""
        role_val = (_extract_attr_value(attrs, "role") or "").strip().lower()
        is_heading_tag = tag in {"h1", "h2", "h3", "h4", "h5", "h6"}

        # UI-21: track focus tokens & interactive hover controls in markup
        if any(_TW_ANY_FOCUS_RE.match(c) for c in cls_tokens):
            has_any_focus = True
        is_interactive_elem = (
            tag in _INTERACTIVE_TAGS
            or role_val in _INTERACTIVE_ROLES
            or bool(_HAS_TABINDEX_ATTR_RE.search(attrs))
            or bool(_CLICK_HANDLER_ATTR_RE.search(attrs))
        )
        if is_interactive_elem:
            for c in cls_lower:
                if ":" not in c:
                    interactive_markup_classes.add(c)
            if any(_TW_HOVER_RE.match(c) for c in cls_tokens):
                hover_candidates.append((offset, whole))

        # UI-3: inline plain-CSS decorative blurred hero blob
        if inline_parsed and _is_plain_css_blob(inline_parsed) is not None:
            raw_hits.append(("UI-3", offset, whole))

        # UI-13: Sequential heading hierarchy skip (only after a prior heading appeared)
        if is_heading_tag:
            level = int(tag[1])
            if prev_heading_level is not None and level > prev_heading_level + 1:
                raw_hits.append(("UI-13", offset, whole))
            prev_heading_level = level
            # UI-17: kicker/eyebrow element immediately preceding h1/h2/h3
            if level <= 3 and prev_kicker_candidate is not None:
                raw_hits.append(("UI-17", prev_kicker_candidate[0], prev_kicker_candidate[1]))
            prev_kicker_candidate = None
        else:
            # Track potential kicker/eyebrow element immediately before h1/h2/h3
            has_eyebrow_cls = any(_TW_EYEBROW_CLASS_RE.match(c) for c in cls_lower)
            has_eyebrow_pill = (
                "uppercase" in cls_lower
                and "rounded-full" in cls_lower
                and any(c in {"tracking-wider", "tracking-widest"} for c in cls_lower)
            )
            if tag in {"span", "p", "div", "small", "label"} and (has_eyebrow_cls or has_eyebrow_pill):
                prev_kicker_candidate = (offset, whole)
            elif tag in {"section", "article", "main", "header", "footer", "nav", "ul", "ol", "table", "form"}:
                prev_kicker_candidate = None

        # UI-11: Gradient text (Tailwind, HTML inline style, or JSX style={{ WebkitBackgroundClip: "text" }})
        has_tw_grad_bg = any(_TW_GRADIENT_BG_RE.match(c) for c in cls_tokens)
        has_tw_grad_text = any(_TW_BG_CLIP_TEXT_RE.match(c) for c in cls_tokens) and has_tw_grad_bg
        has_inline_clip = any(p in ("background-clip", "-webkit-background-clip") and v == "text" for _, p, v, _ in inline_parsed)
        has_inline_grad = any(p in ("background", "background-image") and "gradient(" in v for _, p, v, _ in inline_parsed)
        has_jsx_grad_text = bool(
            jsx_style
            and _JSX_BG_CLIP_TEXT_RE.search(jsx_style)
            and (_JSX_GRADIENT_BG_RE.search(jsx_style) or has_tw_grad_bg)
        )
        if has_tw_grad_text or (has_inline_clip and has_inline_grad) or has_jsx_grad_text:
            raw_hits.append(("UI-11", offset, whole))

        # UI-6: Page-root inline/JSX/Tailwind touch-action blocking pinch-zoom (ignore empty/invalid overrides)
        if tag in ("html", "body"):
            in_ta_states = [
                st for _, p, v, _ in inline_parsed if p == "touch-action" and (st := _touch_action_status(v)) is not None
            ]
            has_in_ta_block = bool(in_ta_states and in_ta_states[-1])
            has_in_ta_allow = bool(in_ta_states and not in_ta_states[-1])
            jsx_ta_states = [
                st
                for m_ta in (_JSX_TOUCH_ACTION_RE.finditer(jsx_style) if jsx_style else ())
                if (st := _touch_action_status((m_ta.group(1) or m_ta.group(2) or m_ta.group(3) or "").strip().lower())) is not None
            ]
            has_jsx_ta_block = bool(jsx_ta_states and jsx_ta_states[-1])
            has_jsx_ta_allow = bool(jsx_ta_states and not jsx_ta_states[-1])
            has_tw_ta_block = _tw_touch_action_blocks_zoom(cls_lower) and not (has_in_ta_allow or has_jsx_ta_allow)
            if has_in_ta_block or has_jsx_ta_block or has_tw_ta_block:
                raw_hits.append(("UI-6", offset, whole))

        # UI-12: Side-stripe accent bar on rounded container (exempts blockquote, table cells, alert/status/menuitem, & semantic callout/toast/timeline)
        if (
            tag not in {"blockquote", "td", "th"}
            and role_val not in {"alert", "status", "menuitem"}
            and not _class_tokens_hit_segments(cls_lower, _UI12_EXEMPT_CLASS_SEGMENTS)
        ):
            has_tw_rounded = any(_TW_ROUNDED_NON_NONE_RE.match(c) for c in cls_lower)
            has_tw_side_tab = any(_TW_SIDE_TAB_WIDTH_RE.match(c) for c in cls_lower)
            has_in_radius = any(p == "border-radius" and v not in ("0", "0px", "none") for _, p, v, _ in inline_parsed)
            has_in_side = any(
                p in ("border-left", "border-right")
                and _CSS_BORDER_SIDE_THICK_RE.match(v)
                and not _CSS_NEUTRAL_SIDE_COLOR_RE.search(v)
                for _, p, v, _ in inline_parsed
            )
            if (has_tw_rounded and has_tw_side_tab) or (has_in_radius and has_in_side):
                raw_hits.append(("UI-12", offset, whole))

        # UI-14: Non-heading extreme negative tracking OR body <p> uppercase (>= 60 chars)
        if not is_heading_tag:
            for c in cls_tokens:
                m_tr = _TW_NEG_TRACKING_RE.match(c)
                if m_tr and float(m_tr.group(1)) <= -0.05:
                    raw_hits.append(("UI-14", offset, whole))
                    break
            for _, p, v, _ in inline_parsed:
                if p == "letter-spacing":
                    m_ls = _CSS_LETTER_SPACING_EM_RE.match(v)
                    if m_ls and float(m_ls.group(1)) <= -0.05:
                        raw_hits.append(("UI-14", offset, whole))
                        break
        if tag == "p" and not is_void:
            is_upper_p = "uppercase" in cls_lower or any(p == "text-transform" and v == "uppercase" for _, p, v, _ in inline_parsed)
            if is_upper_p:
                open_p_uppercase = (offset, whole, tag_end)

        # UI-15: Hard offset shadow (outside game mode)
        if effective_mode != "game":
            has_tw_hard_shadow = any(_TW_HARD_OFFSET_SHADOW_RE.match(c) for c in cls_tokens)
            has_in_hard_shadow = any(
                p == "box-shadow" and _has_hard_offset_shadow(v) for _, p, v, _ in inline_parsed
            )
            if has_tw_hard_shadow or has_in_hard_shadow:
                raw_hits.append(("UI-15", offset, whole))

        # UI-16: Thin 1px border + wide soft shadow
        has_tw_thin_border = any(_TW_BORDER_THIN_RE.match(c) for c in cls_lower)
        has_tw_wide_shadow = any(_TW_WIDE_SHADOW_RE.match(c) for c in cls_lower)
        has_in_thin_border = any(p == "border" and _CSS_BORDER_1PX_RE.match(v) for _, p, v, _ in inline_parsed)
        has_in_wide_shadow = any(
            p == "box-shadow" and any(float(m.group(1)) >= 16.0 for m in _CSS_WIDE_SHADOW_BLUR_RE.finditer(v))
            for _, p, v, _ in inline_parsed
        )
        if (has_tw_thin_border or has_in_thin_border) and (has_tw_wide_shadow or has_in_wide_shadow):
            raw_hits.append(("UI-16", offset, whole))

        # UI-18: Inline decorative stripes / grid background
        if effective_mode != "game":
            for _, p, v, _ in inline_parsed:
                if p in ("background", "background-image") and (
                    _CSS_REPEATING_STRIPE_RE.search(v) or _CSS_GRID_GRADIENT_PAIR_RE.search(v)
                ):
                    raw_hits.append(("UI-18", offset, whole))
                    break

        # UI-19: Inline style DESIGN.md token drift
        if design_tokens is not None and inline_parsed:
            for _, p, v, raw_decl in inline_parsed:
                if "var(" not in v:
                    _check_css_decl_design_drift(p, v, raw_decl, offset, design_tokens, raw_hits)

        # UI-20: Markup reveal element hidden at rest (bare opacity-0, inline opacity: 0, or JSX opacity: 0; exempts overlays)
        is_reveal_el = bool(_DATA_REVEAL_ATTR_RE.search(attrs)) or any(_TW_REVEAL_CLASS_RE.match(c) for c in cls_lower)
        if (
            is_reveal_el
            and tag != "dialog"
            and not _has_hidden_or_aria_hidden(attrs)
            and role_val not in {"dialog", "alertdialog", "tooltip"}
            and not _class_tokens_hit_segments(cls_lower, _UI20_OVERLAY_SEGMENTS)
        ):
            in_op_vals = [v for _, p, v, _ in inline_parsed if p == "opacity"]
            has_inline_op0 = bool(in_op_vals and in_op_vals[-1] in ("0", "0.0", "0%"))
            jsx_op_vals = [
                (m_op.group(1) or m_op.group(2) or m_op.group(3) or "").strip().lower()
                for m_op in (_JSX_OPACITY_RE.finditer(jsx_style) if jsx_style else ())
            ]
            has_jsx_op0 = bool(jsx_op_vals and jsx_op_vals[-1] in ("0", "0.0", "0%"))
            if "opacity-0" in cls_lower or has_inline_op0 or has_jsx_op0:
                raw_hits.append(("UI-20", offset, whole))

        # UI-22: Inline / Tailwind arbitrary / JSX transition animating layout properties outside game mode
        if effective_mode != "game":
            ui22_hit = any(
                p in ("transition", "transition-property") and _transition_animates_layout(v)
                for _, p, v, _ in inline_parsed
            ) or any(
                (m_tr := _TW_ARB_TRANSITION_RE.match(c)) is not None
                and _transition_animates_layout(m_tr.group(1).replace("_", " ").lower())
                for c in cls_tokens
            )
            if not ui22_hit and jsx_style:
                for jm in _JSX_TRANSITION_RE.finditer(jsx_style):
                    jval = (jm.group(1) or jm.group(2) or jm.group(3) or "").lower()
                    if _transition_animates_layout(jval):
                        ui22_hit = True
                        break
            if ui22_hit:
                raw_hits.append(("UI-22", offset, whole))

        # UI-24: RTL physical horizontal Tailwind / inline CSS / JSX styles & positive cursive tracking
        if has_rtl:
            ui24_hit = any(_TW_RTL_PHYSICAL_RE.match(c) for c in cls_tokens)
            if not ui24_hit and has_cursive_rtl:
                ui24_hit = any(_is_tw_pos_tracking(c) for c in cls_tokens)
            if not ui24_hit and inline_parsed:
                for _, p, v, _ in inline_parsed:
                    if (
                        p in _RTL_PHYSICAL_SIDE_PROPS
                        and v not in _RTL_ZERO_OR_NONE
                        and not (p in ("left", "right") and v == "auto")
                    ) or (
                        p == "text-align" and v in ("left", "right")
                    ) or (has_cursive_rtl and p == "letter-spacing" and _is_positive_css_length(v)):
                        ui24_hit = True
                        break
            if not ui24_hit and jsx_style:
                for jm in _JSX_RTL_SIDE_RE.finditer(jsx_style):
                    jprop = jm.group(1)
                    jval = (jm.group(2) or jm.group(3) or jm.group(4) or jm.group(5) or "").strip().lower()
                    if jval and jval not in _RTL_ZERO_OR_NONE and not (jprop in ("left", "right") and jval == "auto"):
                        ui24_hit = True
                        break
                if not ui24_hit and _JSX_TEXT_ALIGN_RE.search(jsx_style):
                    ui24_hit = True
                if not ui24_hit and has_cursive_rtl:
                    for jm in _JSX_LETTER_SPACING_RE.finditer(jsx_style):
                        jstr = (jm.group(1) or jm.group(2) or "").strip().lower()
                        jnum = jm.group(3)
                        if jstr and _is_positive_css_length(jstr):
                            ui24_hit = True
                            break
                        if jnum:
                            try:
                                fv = float(jnum)
                                if math.isfinite(fv) and fv > 0.0:
                                    ui24_hit = True
                                    break
                            except ValueError:
                                pass
            if ui24_hit:
                raw_hits.append(("UI-24", offset, whole))

    # UI-23: trailing rendered text after final tag
    if prev_tag_end < len(masked):
        tail_gap = masked[prev_tag_end:]
        for m in _PLACEHOLDER_IMG_URL_RE.finditer(tail_gap):
            raw_hits.append(("UI-23", prev_tag_end + m.start(), m.group(0)))
        if (not is_strict_jsx) or open_tag_depth > 0:
            for m in _PLACEHOLDER_COPY_RE.finditer(tail_gap):
                raw_hits.append(("UI-23", prev_tag_end + m.start(), m.group(0)))

    # Single-pass <style> evaluation (after DOM loop so interactive_markup_classes is populated)
    for body_offset, clean_style in masked_styles:
        if _css_block_scan_extended(
            clean_style, body_offset, effective_mode, design_tokens, raw_hits,
            has_rtl_context=has_rtl, has_cursive_rtl=has_cursive_rtl,
            interactive_classes=interactive_markup_classes, hover_candidates=hover_candidates,
        ):
            has_any_focus = True
    if hover_candidates and not has_any_focus:
        for h_off, h_span in hover_candidates:
            raw_hits.append(("UI-21", h_off, h_span))


def _extract_classes(attrs: str, *, include_expr: bool = False) -> List[str]:
    tokens: List[str] = []
    for m in CLASS_ATTR_RE.finditer(attrs):
        raw = m.group(1) or m.group(2) or m.group(3) or ""
        tokens.extend(t for t in raw.split() if t)
    if include_expr:
        for m in _CLASS_EXPR_RE.finditer(attrs):
            expr = m.group(1) or ""
            for sm in _QUOTED_STR_IN_EXPR_RE.finditer(expr):
                raw = sm.group(1) or sm.group(2) or sm.group(3) or ""
                if sm.group(3) is not None and "${" in raw:
                    for interp_m in re.finditer(r"\$\{([^{}]*)\}", raw):
                        for inner_sm in _QUOTED_STR_IN_EXPR_RE.finditer(interp_m.group(1)):
                            inner_raw = inner_sm.group(1) or inner_sm.group(2) or inner_sm.group(3) or ""
                            tokens.extend(t for t in inner_raw.split() if t)
                cleaned = re.sub(r"\$\{[^{}]*\}", " ", raw)
                tokens.extend(t for t in cleaned.split() if t)
    return tokens


def _card_signature(tag: str, classes: Sequence[str], style: str) -> Optional[str]:
    """Returns a normalized structural signature if the element is styled like a card/tile box."""
    has_border_or_shade = any(BOX_BORDER_SHADE_RE.match(c) for c in classes)
    has_surface = any(BOX_SURFACE_RE.match(c) for c in classes)
    has_explicit_card = any(
        c.lower() in {"card", "panel", "tile", "bento-card", "bento-item", "metric-card", "stat-card", "feature-card"}
        for c in classes
    )
    has_inline_box = bool(style and INLINE_BOX_STYLE_RE.search(style))

    if not (has_explicit_card or (has_border_or_shade and has_surface) or has_inline_box):
        return None

    relevant = sorted(c.lower() for c in classes if CARD_CLASS_TOKEN_RE.match(c))
    if not relevant and has_inline_box:
        relevant = ["inline-box"]
    return f"{tag.lower()}:{' '.join(relevant)}"


def _is_exempt_boundary(tag: str, attrs: str, classes: Sequence[str]) -> bool:
    if tag.lower() in EXEMPT_BOUNDARY_TAGS:
        return True
    role_m = ROLE_ATTR_RE.search(attrs)
    if role_m and role_m.group(1).lower() in {"dialog", "alertdialog", "grid", "table", "treegrid"}:
        return True
    if any(c.lower() in {"modal", "dialog", "drawer", "popover"} for c in classes):
        return True
    if DRAGGABLE_ATTR_RE.search(attrs):
        return True
    return False


@dataclass
class _Node:
    tag: str
    offset: int
    span: str
    card_sig: Optional[str]
    exempt_boundary: bool
    child_runs: List[Tuple[Optional[str], int, str]]


def _line_lookup_table(text: str) -> List[int]:
    starts = [0]
    for idx, ch in enumerate(text):
        if ch == "\n":
            starts.append(idx + 1)
    return starts


def _line_and_excerpt(text: str, line_starts: Sequence[int], offset: int) -> Tuple[int, str]:
    line_idx = bisect.bisect_right(line_starts, offset) - 1
    line_num = max(1, line_idx + 1)
    start = line_starts[line_idx]
    end = text.find("\n", start)
    if end == -1:
        end = len(text)
    excerpt = text[start:end].strip()
    if len(excerpt) > 120:
        excerpt = excerpt[:117] + "..."
    return line_num, excerpt


def _mask_html_comments_linear(text: str) -> str:
    if "<!--" not in text:
        return text
    out: List[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        idx = text.find("<!--", pos)
        if idx == -1:
            out.append(text[pos:])
            break
        out.append(text[pos:idx])
        end = text.find("-->", idx + 4)
        if end == -1:
            out.append(_space_mask(text[idx:]))
            break
        out.append(_space_mask(text[idx : end + 3]))
        pos = end + 3
    return "".join(out)


def scan_text(
    text: str,
    *,
    path: str = "<stdin>",
    mode: str = "auto",
    use_ignores: bool = True,
    load_design_system: bool = True,
    design_tokens: Optional[DesignTokens] = None,
    design_md_path: Optional[Path] = None,
    ignore_config: Optional[IgnoreConfig] = None,
    project_root: Optional[Path] = None,
) -> FileReport:
    if mode not in MODES:
        raise ValueError(f"Unsupported mode: {mode}")

    ext_mode = Path(path).suffix.lower() if path and path != "<stdin>" else ""
    if mode == "auto":
        if ext_mode == ".css":
            effective_mode = "utility"
        else:
            mode_probe = _mask_css_comments(_mask_html_comments_linear(text))
            effective_mode = "game" if CANVAS_SIGNAL_RE.search(mode_probe) else "utility"
    else:
        effective_mode = mode

    # Resolve real on-disk anchor strictly when explicit path/root is provided or path exists on disk
    disk_anchor_dir: Optional[Path] = None
    if project_root is not None:
        disk_anchor_dir = Path(project_root)
    elif path and path != "<stdin>":
        cand_file = Path(path)
        try:
            if cand_file.is_file() and not cand_file.is_symlink():
                disk_anchor_dir = cand_file.parent
        except OSError:
            disk_anchor_dir = None

    resolved_tokens = design_tokens
    if resolved_tokens is None and load_design_system:
        if design_md_path is not None:
            resolved_tokens = _load_design_tokens(Path(design_md_path))
        elif disk_anchor_dir is not None:
            found_design = _discover_ancestor_file(disk_anchor_dir, "DESIGN.md")
            if found_design is not None:
                resolved_tokens = _load_design_tokens(found_design)

    resolved_ignore_cfg = ignore_config
    owned_ignore_cfg = False
    if resolved_ignore_cfg is None and use_ignores and disk_anchor_dir is not None:
        found_ign = _discover_ancestor_file(disk_anchor_dir, ".plumbwork-ui-ignore.json")
        if found_ign is not None:
            resolved_ignore_cfg = load_ignore_config(found_ign)
            owned_ignore_cfg = True

    line_starts = _line_lookup_table(text)
    raw_hits: List[Tuple[str, int, str]] = []

    # 1. Structural HTML / JSX pass for UI-1 (sibling card clones) & UI-2 (nested cards)
    stack: List[_Node] = [
        _Node(tag="__root__", offset=0, span="", card_sig=None, exempt_boundary=False, child_runs=[])
    ]
    reported_ui1_offsets: set[int] = set()
    reported_ui2_offsets: set[int] = set()

    def _flush_sibling_runs(children: List[Tuple[Optional[str], int, str]]) -> None:
        idx = 0
        while idx < len(children):
            sig, first_offset, first_span = children[idx]
            if not sig:
                idx += 1
                continue
            end = idx + 1
            while end < len(children) and children[end][0] == sig:
                end += 1
            if end - idx >= 3 and first_offset not in reported_ui1_offsets:
                reported_ui1_offsets.add(first_offset)
                raw_hits.append(("UI-1", first_offset, first_span))
            idx = end

    for offset, whole, is_close, raw_tag, attrs, is_self_tok in _iter_balanced_tags(_mask_html_comments_linear(text)):
        tag = raw_tag.lower()
        is_self = is_self_tok or tag in SELF_CLOSING_TAGS

        if not is_close:
            classes = _extract_classes(attrs)
            style = _extract_inline_style(attrs)
            card_sig = _card_signature(tag, classes, style) if tag in CONTAINER_TAGS else None
            exempt = _is_exempt_boundary(tag, attrs, classes)

            # Check UI-2: card inside a card (depth delta 1 or 2) without an exempt boundary
            if card_sig and not exempt:
                for ancestor in reversed(stack[1:]):
                    if ancestor.exempt_boundary:
                        break
                    if ancestor.card_sig is not None:
                        if offset not in reported_ui2_offsets:
                            reported_ui2_offsets.add(offset)
                            raw_hits.append(("UI-2", offset, whole))
                        break

            # Check UI-3 decorative blurred hero blob (absolute/fixed + rounded-full + blur* + chromatic bg)
            blob_classes = _extract_classes(attrs, include_expr=True)
            if blob_classes and _is_tw_decorative_blob([c.lower() for c in blob_classes]):
                raw_hits.append(("UI-3", offset, whole))

            # Record on parent's child list for UI-1 sibling symmetry check
            stack[-1].child_runs.append((card_sig, offset, whole))

            if not is_self:
                stack.append(
                    _Node(
                        tag=tag,
                        offset=offset,
                        span=whole,
                        card_sig=card_sig,
                        exempt_boundary=exempt,
                        child_runs=[],
                    )
                )
        else:
            # Closing tag: pop matching tag if present on stack
            match_idx = None
            for idx in range(len(stack) - 1, 0, -1):
                if stack[idx].tag == tag:
                    match_idx = idx
                    break
            if match_idx is not None:
                while len(stack) > match_idx:
                    popped = stack.pop()
                    _flush_sibling_runs(popped.child_runs)

    while stack:
        popped = stack.pop()
        _flush_sibling_runs(popped.child_runs)

    # 2. UI-3: Unearned AI visual tells (Tailwind or HSL/OKLCH-detected purple/indigo/pink gradients, decorative blobs, >2 backdrop-blur, bounce/ping)
    for m in TAILWIND_AI_GRADIENT_RE.finditer(text):
        raw_hits.append(("UI-3", m.start(), m.group(0)))
    for m in TAILWIND_ARB_GRADIENT_RE.finditer(text):
        arb_val = m.group(1).replace("_", " ")
        if _is_ai_purple_indigo_gradient(arb_val):
            raw_hits.append(("UI-3", m.start(), m.group(0)))
    for grad_start, grad_span, grad_body in _iter_css_gradients(text):
        if _is_ai_purple_indigo_gradient(grad_body):
            raw_hits.append(("UI-3", grad_start, grad_span))

    blur_matches = list(BACKDROP_BLUR_RE.finditer(text))
    if len(blur_matches) > 2:
        for m in blur_matches[2:]:
            raw_hits.append(("UI-3", m.start(), m.group(0)))

    if effective_mode != "game":
        for m in CONTINUOUS_BOUNCE_RE.finditer(text):
            line_num, excerpt = _line_and_excerpt(text, line_starts, m.start())
            if not STATUS_EXEMPT_RE.search(excerpt):
                raw_hits.append(("UI-3", m.start(), m.group(0)))

    # 3. UI-4: Uncalibrated programmer-art primaries in game or canvas mode
    if effective_mode == "game":
        for m in RAW_PRIMARY_HEX_RE.finditer(text):
            raw_hits.append(("UI-4", m.start(), m.group(0)))

    # 4. UI-5: Dead interactive stubs
    for m in DEAD_HREF_RE.finditer(text):
        raw_hits.append(("UI-5", m.start(), m.group(0)))
    for m in EMPTY_ONCLICK_RE.finditer(text):
        raw_hits.append(("UI-5", m.start(), m.group(0)))

    # 5. UI-6..UI-10: Deterministic web accessibility rules (skipping comments and <script> blocks)
    _scan_a11y_rules(text, path, raw_hits)

    # 6. UI-11..UI-24: Extended blocking & advisory structural/typography/RTL/resilience/design-system rules
    _scan_extended_rules(text, path, effective_mode, resolved_tokens, raw_hits)

    raw_hits.sort(key=lambda h: (h[1], RULE_ORDER[h[0]]))

    ext_lower = Path(path).suffix.lower() if path and path != "<stdin>" else ""
    inline_entries = (
        _extract_inline_ignores(text, line_starts, is_js_like=ext_lower in {".jsx", ".tsx", ".vue", ".svelte", ""})
        if use_ignores
        else []
    )
    norm_posix_path = path.replace("\\", "/")
    base_name = Path(path).name if path and path != "<stdin>" else ""

    def _matches_file_glob(glob_pat: str) -> bool:
        if not glob_pat:
            return True
        pat = glob_pat.replace("\\", "/")
        return (
            fnmatch.fnmatch(norm_posix_path, pat)
            or fnmatch.fnmatch(norm_posix_path, f"*/{pat}")
            or (bool(base_name) and fnmatch.fnmatch(base_name, pat))
        )

    findings: List[Finding] = []
    for rule_id, offset, span in raw_hits:
        spec = RULES[rule_id]
        line_num, excerpt = _line_and_excerpt(text, line_starts, offset)
        clean_span = " ".join(span.split())
        if len(clean_span) > 80:
            clean_span = clean_span[:77] + "..."

        suppressed = False
        if use_ignores:
            for entry in inline_entries:
                if entry.rule_id != rule_id:
                    continue
                if entry.kind == "file" or (entry.kind == "next-line" and entry.target_line == line_num):
                    entry.used = True
                    suppressed = True
                    break
            if not suppressed and resolved_ignore_cfg is not None:
                hay_l = f"{clean_span} {excerpt}".lower()
                for entry in resolved_ignore_cfg.entries:
                    if entry.kind == "config-file":
                        # ignoreFiles never blanket-suppresses blocking rules (UI-1..UI-14, UI-20..UI-24)
                        if not spec.blocking and _matches_file_glob(entry.file_glob):
                            entry.used = True
                            suppressed = True
                            break
                    elif entry.kind == "rule":
                        if not spec.blocking and entry.rule_id == rule_id:
                            entry.used = True
                            suppressed = True
                            break
                    elif entry.kind == "value":
                        match_hay = clean_span.lower() if spec.blocking else hay_l
                        if (
                            entry.rule_id == rule_id
                            and _matches_file_glob(entry.file_glob)
                            and entry.value_sub in match_hay
                        ):
                            entry.used = True
                            suppressed = True
                            break
        if suppressed:
            continue

        findings.append(
            Finding(
                rule_id=rule_id,
                category=spec.category,
                severity=spec.severity,
                line_number=line_num,
                excerpt=excerpt,
                matched_span=clean_span,
                fix_hint=spec.fix_hint,
            )
        )

    unused_ignores: List[UnusedIgnore] = []
    if use_ignores:
        for entry in inline_entries:
            if not entry.used:
                unused_ignores.append(
                    UnusedIgnore(
                        source=entry.source,
                        rule_id=entry.rule_id,
                        location=f"{path}:{entry.location}",
                        detail=f"plumbwork-ui-ignore-{entry.kind} {entry.rule_id}",
                        reason=entry.reason,
                    )
                )
        if owned_ignore_cfg and resolved_ignore_cfg is not None:
            unused_ignores.extend(resolved_ignore_cfg.unused_ignores())

    total_lines = max(1, len(line_starts))
    return FileReport(
        path=path,
        mode=effective_mode,
        lines=total_lines,
        findings=findings,
        unused_ignores=unused_ignores,
    )


def _iter_paths(inputs: Sequence[str]) -> Iterable[Path]:
    for raw in inputs:
        p = Path(raw)
        if p.is_symlink():
            raise ValueError(f"Refusing to scan symlink path: {raw}")
        if not p.exists():
            raise FileNotFoundError(f"Path not found: {raw}")
        if p.is_file():
            st = p.stat()
            if st.st_size > MAX_SCAN_FILE_BYTES:
                raise ValueError(
                    f"File exceeds {MAX_SCAN_FILE_BYTES} byte scan limit ({st.st_size} bytes): {raw}"
                )
            yield p
        elif p.is_dir():
            for root, dirs, files in os.walk(p, followlinks=False):
                root_path = Path(root)
                dirs[:] = sorted(
                    d for d in dirs if d not in SKIP_DIRS and not (root_path / d).is_symlink()
                )
                for fname in sorted(files):
                    child = root_path / fname
                    if child.is_symlink() or child.suffix.lower() not in SCAN_EXTENSIONS:
                        continue
                    try:
                        st = child.stat()
                    except OSError:
                        continue
                    if st.st_size <= MAX_SCAN_FILE_BYTES and child.is_file():
                        yield child


def _format_human(reports: Sequence[FileReport], extra_unused: Sequence[UnusedIgnore] = ()) -> str:
    total = sum(len(r.findings) for r in reports)
    all_unused = [u for r in reports for u in r.unused_ignores] + list(extra_unused)
    if total == 0 and not all_unused:
        return "No structural UI slop findings."
    out: List[str] = []
    for report in reports:
        if not report.findings:
            continue
        out.append(f"=== {report.path} (mode={report.mode}, {len(report.findings)} findings) ===")
        for f in report.findings:
            out.append(f"  L{f.line_number} [{f.rule_id}] ({f.severity}) {RULES[f.rule_id].description}")
            out.append(f"    Matched: \"{f.matched_span}\"")
            out.append(f"    Fix:     {f.fix_hint}")
    if all_unused:
        out.append(f"=== Unused UI Ignores ({len(all_unused)}) ===")
        for u in all_unused:
            out.append(f"  [{u.source}] {u.location} ({u.rule_id}): {u.detail} — reason: {u.reason}")
    return "\n".join(out)


def _format_summary(
    reports: Sequence[FileReport],
    *,
    strict: bool = False,
    unused_ignores: Sequence[UnusedIgnore] = (),
    check_unused: bool = False,
) -> str:
    counts: Dict[str, int] = {rid: 0 for rid in RULES}
    total_lines = 0
    blocking_count = 0
    advisory_count = 0
    for r in reports:
        total_lines += r.lines
        for f in r.findings:
            counts[f.rule_id] += 1
            if RULES[f.rule_id].blocking:
                blocking_count += 1
            else:
                advisory_count += 1
    total_findings = blocking_count + advisory_count
    unused_fail = check_unused and len(unused_ignores) > 0
    if blocking_count > 0 or (strict and advisory_count > 0) or unused_fail:
        status = "FAIL (Action Required)"
    elif advisory_count > 0:
        status = f"PASS ({advisory_count} advisory)"
    else:
        status = "PASS"
    lines = [
        f"UI Slop Structural Summary — Files: {len(reports)} | Lines: {total_lines} | Findings: {total_findings} (blocking={blocking_count}, advisory={advisory_count})",
        f"Status: {status}",
        "-" * 72,
    ]
    for rid, spec in RULES.items():
        if counts[rid] > 0:
            lines.append(f"  {rid:<6} {counts[rid]:>4}  ({spec.severity:<8}) {spec.description}")
    if total_findings == 0 and not unused_fail:
        lines.append("  All structural UI checks passed (0 findings).")
    if unused_fail:
        lines.append(f"  Unused UI ignores ({len(unused_ignores)}):")
        for u in unused_ignores:
            lines.append(f"    [{u.source}] {u.location} ({u.rule_id}): {u.detail} — reason: {u.reason}")
    return "\n".join(lines)


def _format_sarif(
    reports: Sequence[FileReport],
    *,
    unused_ignores: Sequence[UnusedIgnore] = (),
    check_unused: bool = False,
) -> str:
    sev_map = {"high": "error", "medium": "warning", "advisory": "note"}
    sarif_rules = [
        {
            "id": spec.rule_id,
            "name": spec.category,
            "shortDescription": {"text": spec.description},
            "help": {"text": spec.fix_hint},
            "defaultConfiguration": {"level": sev_map.get(spec.severity, "warning")},
        }
        for spec in RULES.values()
    ]
    if check_unused and unused_ignores:
        sarif_rules.append(
            {
                "id": "UI-UNUSED-IGNORE",
                "name": "unused-ignore",
                "shortDescription": {"text": "Unused UI ignore directive or config entry"},
                "help": {"text": "Remove stale inline or .plumbwork-ui-ignore.json suppressions that match no findings."},
                "defaultConfiguration": {"level": "warning"},
            }
        )
    results = []
    for report in reports:
        uri = report.path.replace("\\", "/")
        for f in report.findings:
            results.append(
                {
                    "ruleId": f.rule_id,
                    "level": sev_map.get(f.severity, "warning"),
                    "message": {"text": f"{RULES[f.rule_id].description}: \"{f.matched_span}\" — {f.fix_hint}"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": uri},
                                "region": {"startLine": f.line_number},
                            }
                        }
                    ],
                }
            )
    if check_unused:
        for u in unused_ignores:
            results.append(
                {
                    "ruleId": "UI-UNUSED-IGNORE",
                    "level": "warning",
                    "message": {"text": f"Unused {u.source} ignore ({u.rule_id}) at {u.location}: {u.detail} — {u.reason}"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": u.location.replace("\\", "/")},
                            }
                        }
                    ],
                }
            )
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "plumbwork-ui-slop",
                        "informationUri": "https://github.com/tozhax/plumbwork",
                        "rules": sarif_rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(doc, indent=2, ensure_ascii=False)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Deterministic structural UI/CSS/JSX/HTML slop scanner for Plumbwork."
    )
    parser.add_argument("paths", nargs="+", help="Files or directories to scan, or '-' for stdin.")
    parser.add_argument(
        "--mode",
        choices=MODES,
        default="auto",
        help="Domain archetype mode from DESIGN.md (auto, utility, editorial, game). Default: auto.",
    )
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON output.")
    parser.add_argument("--summary", action="store_true", help="Emit a per-rule summary table.")
    parser.add_argument("--sarif", action="store_true", help="Emit SARIF 2.1.0 JSON output.")
    parser.add_argument("--strict", action="store_true", help="Exit 1 on advisory findings (UI-15..UI-19) too.")
    parser.add_argument("--design-md", dest="design_md", default=None, help="Explicit DESIGN.md path for UI-19 token-drift checks.")
    parser.add_argument("--no-design-system", action="store_true", help="Disable automatic DESIGN.md token-drift discovery (UI-19).")
    parser.add_argument("--no-ignores", action="store_true", help="Bypass all inline and .plumbwork-ui-ignore.json suppressions.")
    parser.add_argument(
        "--check-unused-ignores",
        action="store_true",
        help="Report unused inline/config ignore directives and exit 1 if any remain.",
    )

    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 2 if exc.code != 0 else 0

    if sum(bool(flag) for flag in (args.json, args.summary, args.sarif)) > 1:
        sys.stderr.write("error: --json, --summary, and --sarif are mutually exclusive.\n")
        return 2

    reports: List[FileReport] = []
    shared_ignore_cfgs: Dict[Path, IgnoreConfig] = {}
    explicit_design_tokens: Optional[DesignTokens] = None

    try:
        explicit_design_active = bool(args.design_md and not args.no_design_system)
        if explicit_design_active:
            explicit_design_tokens = _load_design_tokens(Path(args.design_md))

        auto_load_design = (not args.no_design_system) and (not explicit_design_active)
        if list(args.paths) == ["-"]:
            content = sys.stdin.read(MAX_SCAN_FILE_BYTES + 1)
            if len(content.encode("utf-8")) > MAX_SCAN_FILE_BYTES:
                raise ValueError(f"Stdin exceeds {MAX_SCAN_FILE_BYTES} byte scan limit")
            reports.append(
                scan_text(
                    content,
                    path="<stdin>",
                    mode=args.mode,
                    use_ignores=not args.no_ignores,
                    load_design_system=auto_load_design,
                    design_tokens=explicit_design_tokens,
                )
            )
        else:
            for file_path in _iter_paths(args.paths):
                text = file_path.read_text(encoding="utf-8-sig")
                cfg_for_file: Optional[IgnoreConfig] = None
                if not args.no_ignores:
                    found_cfg = _discover_ancestor_file(file_path.parent, ".plumbwork-ui-ignore.json")
                    if found_cfg is not None:
                        if found_cfg not in shared_ignore_cfgs:
                            shared_ignore_cfgs[found_cfg] = load_ignore_config(found_cfg)
                        cfg_for_file = shared_ignore_cfgs[found_cfg]
                reports.append(
                    scan_text(
                        text,
                        path=str(file_path),
                        mode=args.mode,
                        use_ignores=not args.no_ignores,
                        load_design_system=auto_load_design,
                        design_tokens=explicit_design_tokens,
                        ignore_config=cfg_for_file,
                    )
                )
    except (OSError, UnicodeDecodeError, ValueError, RuntimeError) as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 2

    extra_unused_cfg: List[UnusedIgnore] = []
    if not args.no_ignores:
        for cfg in shared_ignore_cfgs.values():
            extra_unused_cfg.extend(cfg.unused_ignores())

    blocking_total = sum(len(r.blocking_findings) for r in reports)
    advisory_total = sum(len(r.advisory_findings) for r in reports)
    total_findings = blocking_total + advisory_total
    all_unused = [u for r in reports for u in r.unused_ignores] + extra_unused_cfg

    if args.sarif:
        print(_format_sarif(reports, unused_ignores=all_unused, check_unused=args.check_unused_ignores))
    elif args.json:
        payload: Dict[str, object] = {
            "files": [r.to_dict() for r in reports],
            "total_findings": total_findings,
            "blocking_findings": blocking_total,
            "advisory_findings": advisory_total,
        }
        if args.check_unused_ignores or all_unused:
            payload["unused_ignores"] = [u.to_dict() for u in all_unused]
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    elif args.summary:
        print(_format_summary(reports, strict=args.strict, unused_ignores=all_unused, check_unused=args.check_unused_ignores))
    else:
        print(_format_human(reports, extra_unused=extra_unused_cfg if args.check_unused_ignores else ()))

    has_fail = (
        blocking_total > 0
        or (args.strict and advisory_total > 0)
        or (args.check_unused_ignores and len(all_unused) > 0)
    )
    return 1 if has_fail else 0


if __name__ == "__main__":
    sys.exit(main())
