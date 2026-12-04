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
  UI-6  Viewport zoom disabled        (<meta name="viewport"> with user-scalable=no or maximum-scale < 2)
  UI-7  Focus outline removed         (outline: none/0, outline-none, or outline-hidden without visible focus replacement)
  UI-8  Clickable non-interactive     (<div|span|article|section> click handler missing both role and tabIndex)
  UI-9  Image missing alt             (<img> without alt, decorative aria-hidden/presentation/none, or spread props)
  UI-10 Unlabeled placeholder input   (<input>/<textarea> placeholder-only without bound <label> or accessible name)

Usage:
  python3 skills/ui-refinery/scripts/check_ui_slop.py PATH [PATH ...]
  cat index.html | python3 skills/ui-refinery/scripts/check_ui_slop.py - --mode game
  python3 skills/ui-refinery/scripts/check_ui_slop.py src/ --mode utility --summary
  python3 skills/ui-refinery/scripts/check_ui_slop.py src/ --json

Exit codes: 0 clean, 1 findings, 2 read or argument error.
"""

from __future__ import annotations

import argparse
import bisect
import colorsys
import json
import math
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

SCAN_EXTENSIONS = {".html", ".htm", ".jsx", ".tsx", ".vue", ".svelte", ".css"}
SKIP_DIRS = frozenset({
    "node_modules", ".git", "dist", "build", ".next", "coverage",
    "__pycache__", ".venv", "venv", "target", "vendor",
})
MAX_SCAN_FILE_BYTES = 2 * 1024 * 1024
MODES = ("auto", "utility", "editorial", "game")


@dataclass(frozen=True)
class RuleSpec:
    rule_id: str
    category: str
    severity: str
    description: str
    fix_hint: str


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
        "Viewport meta disables pinch-to-zoom (user-scalable=no or maximum-scale < 2)",
        "R-39 / WCAG 1.4.4: remove user-scalable=no and set maximum-scale >= 2 (or omit it) so zoom stays enabled.",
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
}

RULE_ORDER = {rid: idx for idx, rid in enumerate(RULES)}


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

    def to_dict(self) -> Dict[str, object]:
        return {
            "path": self.path,
            "mode": self.mode,
            "lines": self.lines,
            "findings": [f.to_dict() for f in self.findings],
        }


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
    r"^(?:bg-(?:purple|violet|indigo|pink|fuchsia|blue|cyan|sky|teal|emerald|green|amber|orange|rose|red|lime|yellow)-[0-9]{2,3}(?:/[0-9]{1,3})?"
    r"|bg-(?:gradient|linear)-to-[a-z]+|bg-radial(?:-.*)?|from-(?:purple|violet|indigo|pink|fuchsia|blue|cyan|sky|teal|emerald|green|amber|orange|rose|red)-[0-9]{2,3}(?:/[0-9]{1,3})?)$",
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
            if tok.endswith("%"):
                rgb.append(float(tok[:-1]) / 100.0)
            else:
                rgb.append(float(tok) / 255.0)
        except ValueError:
            return None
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


def _iter_css_rule_blocks(clean_css: str) -> Iterable[Tuple[str, List[Tuple[int, str]]]]:
    """
    Linear O(N) quote-aware brace-depth CSS scanner yielding `(selector, [(decl_offset, raw_decl), ...])`
    for every non-at-rule block while keeping direct declarations separate from nested child rules.
    """
    n = len(clean_css)
    stack: List[Tuple[str, bool, List[Tuple[int, str]]]] = []
    stmt_start = 0
    quote: Optional[str] = None
    i = 0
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
            if stack and not stack[-1][1]:
                raw = clean_css[stmt_start:i]
                if ":" in raw:
                    stack[-1][2].append((stmt_start, raw))
            stmt_start = i + 1
        elif ch == "{":
            hdr = clean_css[stmt_start:i].strip()
            is_wrapper = (not hdr) or hdr.startswith("@")
            stack.append((hdr, is_wrapper, []))
            stmt_start = i + 1
        elif ch == "}":
            if stack:
                hdr, is_wrapper, decls = stack.pop()
                if not is_wrapper:
                    tail = clean_css[stmt_start:i]
                    if ":" in tail:
                        decls.append((stmt_start, tail))
                    if hdr and not _CSS_KEYFRAME_SEL_RE.match(hdr):
                        yield hdr, decls
            stmt_start = i + 1
        i += 1


def _parse_css_decls(decl_chunks: Sequence[Tuple[int, str]]) -> Iterable[Tuple[int, str, str, str]]:
    for chunk_off, raw_decl in decl_chunks:
        colon_idx = raw_decl.find(":")
        if colon_idx == -1:
            continue
        prop_l = raw_decl[:colon_idx].strip().lower()
        val_l = _CSS_IMPORTANT_TAIL_RE.sub("", raw_decl[colon_idx + 1 :].strip()).strip().lower()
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


def _find_css_outline_none(decl_chunks: Sequence[Tuple[int, str]]) -> Optional[Tuple[int, str]]:
    for decl_offset, prop_l, val_l, raw_decl in _parse_css_decls(decl_chunks):
        if prop_l == "outline" and (val_l == "none" or _CSS_ZERO_WIDTH_PREFIX_RE.match(val_l)):
            return decl_offset, raw_decl
        if prop_l == "outline-style" and val_l == "none":
            return decl_offset, raw_decl
    return None


def _css_block_has_focus_replacement(decl_chunks: Sequence[Tuple[int, str]], *, allow_border: bool = False) -> bool:
    for _, prop_l, val_l, _ in _parse_css_decls(decl_chunks):
        if not val_l:
            continue
        if prop_l == "box-shadow" and val_l not in {"none", "0", "inherit", "initial", "unset"}:
            return True
        if prop_l == "outline-offset":
            return True
        if (
            prop_l == "outline"
            and val_l not in {"none", "inherit", "initial", "unset"}
            and not _CSS_ZERO_WIDTH_PREFIX_RE.match(val_l)
        ):
            return True
        if prop_l == "outline-style" and val_l not in {"none", "hidden", "inherit", "initial", "unset"}:
            return True
        if (
            allow_border
            and prop_l in {"border", "border-color"}
            and val_l not in {"none", "transparent", "inherit", "initial", "unset"}
            and not _CSS_ZERO_WIDTH_PREFIX_RE.match(val_l)
        ):
            return True
    return False


def _scan_css_ui7(css_text: str, base_offset: int, raw_hits: List[Tuple[str, int, str]]) -> bool:
    """Scans a CSS stylesheet or <style> block for UI-7; returns whether a global *:focus-visible exists."""
    clean_css = _mask_css_comments(css_text)
    blocks = list(_iter_css_rule_blocks(clean_css))

    has_global_focus_visible = False
    focus_visible_bases: set[str] = set()
    for selector, decls in blocks:
        if ":focus-visible" not in selector.lower():
            continue
        if not _css_block_has_focus_replacement(decls, allow_border=True):
            continue
        for part in selector.split(","):
            part_l = part.strip().lower()
            if ":focus-visible" not in part_l or ":not(:focus-visible)" in part_l:
                continue
            base = _normalize_css_selector_base(part)
            if base in ("", "*"):
                has_global_focus_visible = True
            else:
                focus_visible_bases.add(base)

    for selector, decls in blocks:
        outline_hit = _find_css_outline_none(decls)
        if outline_hit is None:
            continue
        out_off, out_span = outline_hit
        parts = [p.strip() for p in selector.split(",") if p.strip()]
        if not parts:
            continue
        strips_focus_visible = any(
            ":focus-visible" in p.lower() and ":not(:focus-visible)" not in p.lower()
            for p in parts
        )
        if _css_block_has_focus_replacement(decls, allow_border=strips_focus_visible):
            continue
        if strips_focus_visible:
            raw_hits.append(("UI-7", base_offset + out_off, out_span))
            continue
        all_protected = True
        for part in parts:
            part_l = part.lower()
            if ":not(:focus-visible)" in part_l or has_global_focus_visible:
                continue
            if _normalize_css_selector_base(part) not in focus_visible_bases:
                all_protected = False
                break
        if not all_protected:
            raw_hits.append(("UI-7", base_offset + out_off, out_span))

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
        inline_style_m = STYLE_ATTR_RE.search(attrs)
        inline_style = (
            (inline_style_m.group(1) if inline_style_m.group(1) is not None else (inline_style_m.group(2) or ""))
            if inline_style_m
            else ""
        )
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

        # UI-9: <img> missing alt attribute (allowing alt="", aria-hidden="true", role="presentation"/"none", spread)
        if raw_tag in ("img", "IMG"):
            role_val = (_extract_attr_value(attrs, "role") or "").strip().lower()
            if (
                not _SPREAD_ATTR_RE.search(attrs)
                and not _HAS_ALT_ATTR_RE.search(attrs)
                and not _ARIA_HIDDEN_TRUE_RE.search(attrs)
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


def scan_text(text: str, *, path: str = "<stdin>", mode: str = "auto") -> FileReport:
    if mode not in MODES:
        raise ValueError(f"Unsupported mode: {mode}")

    if mode == "auto":
        effective_mode = "game" if CANVAS_SIGNAL_RE.search(text) else "utility"
    else:
        effective_mode = mode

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
            style_m = STYLE_ATTR_RE.search(attrs)
            style = (
                (style_m.group(1) if style_m.group(1) is not None else (style_m.group(2) or ""))
                if style_m
                else ""
            )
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
            if blob_classes:
                cls_lower = [c.lower() for c in blob_classes]
                if (
                    any(c in _TW_BLOB_POS_TOKENS for c in cls_lower)
                    and "rounded-full" in cls_lower
                    and any(_TW_BLOB_BLUR_RE.match(c) for c in cls_lower)
                    and any(_TW_BLOB_CHROMATIC_BG_RE.match(c) for c in cls_lower)
                ):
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

    raw_hits.sort(key=lambda h: (h[1], RULE_ORDER[h[0]]))
    findings: List[Finding] = []
    for rule_id, offset, span in raw_hits:
        spec = RULES[rule_id]
        line_num, excerpt = _line_and_excerpt(text, line_starts, offset)
        clean_span = " ".join(span.split())
        if len(clean_span) > 80:
            clean_span = clean_span[:77] + "..."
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

    total_lines = max(1, len(line_starts))
    return FileReport(path=path, mode=effective_mode, lines=total_lines, findings=findings)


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


def _format_human(reports: Sequence[FileReport]) -> str:
    total = sum(len(r.findings) for r in reports)
    if total == 0:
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
    return "\n".join(out)


def _format_summary(reports: Sequence[FileReport]) -> str:
    counts: Dict[str, int] = {rid: 0 for rid in RULES}
    total_lines = 0
    for r in reports:
        total_lines += r.lines
        for f in r.findings:
            counts[f.rule_id] += 1
    total_findings = sum(counts.values())
    status = "PASS" if total_findings == 0 else "FAIL (Action Required)"
    lines = [
        f"UI Slop Structural Summary — Files: {len(reports)} | Lines: {total_lines} | Findings: {total_findings}",
        f"Status: {status}",
        "-" * 72,
    ]
    for rid, spec in RULES.items():
        if counts[rid] > 0:
            lines.append(f"  {rid:<6} {counts[rid]:>4}  ({spec.severity:<6}) {spec.description}")
    if total_findings == 0:
        lines.append("  All structural UI checks passed (0 findings).")
    return "\n".join(lines)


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

    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 2 if exc.code != 0 else 0

    if args.json and args.summary:
        sys.stderr.write("error: --json and --summary cannot be used together.\n")
        return 2

    reports: List[FileReport] = []
    try:
        if list(args.paths) == ["-"]:
            content = sys.stdin.read(MAX_SCAN_FILE_BYTES + 1)
            if len(content.encode("utf-8")) > MAX_SCAN_FILE_BYTES:
                raise ValueError(f"Stdin exceeds {MAX_SCAN_FILE_BYTES} byte scan limit")
            reports.append(scan_text(content, path="<stdin>", mode=args.mode))
        else:
            for file_path in _iter_paths(args.paths):
                text = file_path.read_text(encoding="utf-8-sig")
                reports.append(scan_text(text, path=str(file_path), mode=args.mode))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 2

    total_findings = sum(len(r.findings) for r in reports)
    if args.json:
        payload = {
            "files": [r.to_dict() for r in reports],
            "total_findings": total_findings,
        }
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    elif args.summary:
        print(_format_summary(reports))
    else:
        print(_format_human(reports))

    return 1 if total_findings > 0 else 0


if __name__ == "__main__":
    sys.exit(main())
