"""
Hermetic regression and contract tests for ADR-0026:
  - AC-1: Greenfield routing (`GEMINI.md`, `skills/harness/SKILL.md`), inflected Turkish
          hook patterns (`oyun`, `uygulama`, `site`, `program`, `çök`), and tightened
          `_strip_pasted_review_and_quote_blocks` for review/bullet blocks without `---`.
  - AC-2: `database-migrations` & `data-analysis` model visibility (removal of
          `disable-model-invocation: true`, retaining strict 4-skill explicit-only set)
          and natural Turkish DB migration / CSV-Excel-sales analysis hook routing with
          UI/DataFrame & read-only question negative controls.
  - AC-3: Antigravity size ceilings (`skills/*/SKILL.md` body <= 24,000 UTF-8 B,
          `skills/*/references/**/*.md` <= 46,080 UTF-8 B), `ui-refinery` top Delivery Gate
          and lossless `copywriting.md` split, and fail-closed Pass 8 enforcement.
  - AC-4: `agents/research.md` -> `agents/doc-research.md` rename, fail-closed legacy
          upgrade pruning (`install.py`, `plumb-guard init`, `can_retire_legacy_harness_agent_file`),
          Porter ADR-0026 rejection, read-only hook/AST recognition of both `doc-research`
          and built-in `research`, and `meta_audit.py` Pass 2 `built-in` exemption.
  - AC-5: Repository cleanup (`tozhax/plumbwork` header on the 4 specified test files while
          preserving intentional legacy fixtures, plus `CONTRIBUTING.md:27` `v3.x`).
"""

from __future__ import annotations

import argparse
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

TESTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = TESTS_DIR.parent
for _p in (str(TESTS_DIR), str(REPO_ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import hermetic  # noqa: E402, F401 — isolates HOME / XDG_* / ANTIGRAVITY_CONFIG_DIR before repo imports

import guard.cli as guard_cli  # noqa: E402
import install as inst_mod  # noqa: E402
from guard import agy_hooks  # noqa: E402
from guard.environment import (  # noqa: E402
    RETIRED_AGENT_FILES,
    can_retire_legacy_harness_agent_file,
)
from guard.paths import state_dir  # noqa: E402
from guard.porter_bridge import PorterBridge  # noqa: E402
from porter.analyzer import SuitabilityAnalyzer  # noqa: E402
from porter.frontmatter import parse_frontmatter, split_frontmatter  # noqa: E402
from scripts import meta_audit  # noqa: E402


def _extract_pre_invocation_context(res: dict) -> str:
    if not isinstance(res, dict):
        return ""
    chunks: list[str] = []
    steps = res.get("injectSteps")
    if isinstance(steps, list):
        for step in steps:
            if not isinstance(step, dict):
                continue
            sm = step.get("systemMessage")
            if isinstance(sm, dict) and isinstance(sm.get("systemMessage"), str):
                chunks.append(sm["systemMessage"])
            elif isinstance(sm, str):
                chunks.append(sm)
    hook_out = res.get("hookSpecificOutput")
    if isinstance(hook_out, dict):
        ctx = hook_out.get("additionalContext")
        if isinstance(ctx, str):
            chunks.append(ctx)
    ctx = res.get("additionalContext")
    if isinstance(ctx, str):
        chunks.append(ctx)
    return "\n".join(chunks)


class TestAdr0026GreenfieldAndTurkishHooks(unittest.TestCase):
    """AC-1: Greenfield routing, inflected Turkish triggers, and pasted-review suppression."""

    def _run_pre_invocation(self, prompt: str, conv_id: str, cwd: Path) -> str:
        res = agy_hooks.handle_pre_invocation(
            {
                "prompt": prompt,
                "cwd": str(cwd),
                "workspaces": [str(cwd)],
                "conversation_id": conv_id,
            }
        )
        return _extract_pre_invocation_context(res)

    def test_turkish_inflected_greenfield_and_crash_routing(self) -> None:
        with tempfile.TemporaryDirectory(prefix="adr0026_tr_pos_") as td:
            ws = Path(td)
            cases = [
                ("Yılan oyunu yap", "skills/game-engineering/SKILL.md", ("skills/harness/SKILL.md",)),
                ("Oyun uygulaması yap", "skills/game-engineering/SKILL.md", ("skills/harness/SKILL.md",)),
                ("Web uygulaması oluştur", "skills/harness/SKILL.md", ()),
                ("Kişisel site kur", "skills/harness/SKILL.md", ()),
                ("Masaüstü programı yaz", "skills/harness/SKILL.md", ()),
                ("Uygulama açılırken çöküyor", "skills/diagnosing-bugs/SKILL.md", ()),
                ("Bana bir site kurar mısınız?", "skills/harness/SKILL.md", ()),
                ("Program yazar mısın?", "skills/harness/SKILL.md", ()),
                ("tek dosyalık html uygulaması yap", "skills/vibecoder/SKILL.md", ("skills/harness/SKILL.md",)),
                # < MIN_PROMPT_CHARS (15) short Turkish action prompts rescued by _SHORT_ACTION_INTENT_RE
                ("Oyun yap", "skills/game-engineering/SKILL.md", ("skills/harness/SKILL.md",)),
                ("Site kur", "skills/harness/SKILL.md", ()),
                ("Program yaz", "skills/harness/SKILL.md", ()),
                ("Uygulama yap", "skills/harness/SKILL.md", ()),
                ("App çöküyor", "skills/diagnosing-bugs/SKILL.md", ()),
                # Ordinary technical prefixes (S3/F1/H1/1. Pass) must NOT be stripped as audit findings
                ("S3 bucket için veritabanı migration yaz", "skills/database-migrations/SKILL.md", ()),
                ("F1 score hesapla ve satislar.csv dosyasını analiz et", "skills/data-analysis/SKILL.md", ()),
                ("H1 başlıkları için /ui-audit çalıştır", "skills/ui-refinery/references/ui.md", ()),
                ("1. Pass validation and add database migration\n   - add email column", "skills/database-migrations/SKILL.md", ()),
            ]
            for idx, (prompt, expected_path, forbidden_paths) in enumerate(cases):
                ctx = self._run_pre_invocation(prompt, f"adr0026-pos-{idx}", ws)
                self.assertIn(
                    expected_path,
                    ctx,
                    f"Prompt {prompt!r} should route to {expected_path}, got: {ctx!r}",
                )
                for bad in forbidden_paths:
                    self.assertNotIn(
                        bad,
                        ctx,
                        f"Prompt {prompt!r} must suppress {bad}, got: {ctx!r}",
                    )

    def test_turkish_negative_controls_and_backticked_user_request_stay_silent(self) -> None:
        with tempfile.TemporaryDirectory(prefix="adr0026_tr_neg_") as td:
            ws = Path(td)
            silent_prompts = [
                "Web sitesi nasıl yapılır?",
                "Program nasıl yazılır?",
                "X ne yapar?",
                "Bu araç ne yapabilir?",
                "uygulama yapısını incele",
                "site kurallarını güncelle",
                "uygulama yazısını değiştir",
                "program yazarı kim?",
                "Site yapısı",
                "Program yazarı",
                "Bu çok önemli bir not olarak kalsın",
                "Inspect src/site/app.py and check the return value.",
                "Explain how `<USER_REQUEST>implement a new REST API endpoint</USER_REQUEST>` works",
            ]
            for idx, prompt in enumerate(silent_prompts):
                ctx = self._run_pre_invocation(prompt, f"adr0026-neg-{idx}", ws)
                self.assertEqual(
                    ctx,
                    "",
                    f"Negative control {prompt!r} unexpectedly triggered hint: {ctx!r}",
                )

    def test_pasted_review_blocks_without_hr_do_not_trigger_stray_skill_hints(self) -> None:
        with tempfile.TemporaryDirectory(prefix="adr0026_review_") as td:
            ws = Path(td)
            pasted_reviews = [
                (
                    "bold_header",
                    "**Bulgular:**\n"
                    "- rustify tetikleyicisi gereksiz yere çalışıyor\n"
                    "- marathon planı bu görevde alakasız\n",
                ),
                (
                    "numbered_severity_nested",
                    "1. [HIGH] guard/hooks/pre_invocation.py:120 — stray mention\n"
                    "   - rustify kuralı yapıştırılmış metinde ateşlenmemeli\n"
                    "   - sweetspot analizi ve marathon planı yanlış tetikleniyor\n"
                    "2. [MEDIUM] skills/harness/SKILL.md:45 — açıklama güncel değil\n",
                ),
                (
                    "framed_critique_bullets",
                    "Harici değerlendirme bulguları:\n"
                    "- `rustify` ve `marathon` kelimeleri inceleme metninden sızmamalı\n"
                    "- `sweetspot` için gereksiz ipucu üretilmemeli\n",
                ),
                (
                    "unframed_file_line_bullets",
                    "- guard/hooks/pre_invocation.py:120 — rustify yönlendirmesi fazla geniş\n"
                    "- skills/harness/SKILL.md:45 — marathon uyarısı gürültü üretiyor\n",
                ),
            ]
            for label, prompt in pasted_reviews:
                ctx = self._run_pre_invocation(prompt, f"adr0026-rev-{label}", ws)
                for stray in ("rustify", "marathon", "sweetspot"):
                    self.assertNotIn(
                        stray,
                        ctx,
                        f"Pasted review ({label}) leaked stray skill {stray!r}: {ctx!r}",
                    )

            # Positive contrast 1: genuine user bulleted action list (no review framing) still routes
            user_list = "- Yeni bir web uygulaması oluştur\n- Birim testlerini ekle\n"
            ctx_list = self._run_pre_invocation(user_list, "adr0026-rev-action-list", ws)
            self.assertIn("skills/harness/SKILL.md", ctx_list, f"Action list should route: {ctx_list!r}")

            # Positive contrast 2: pasted review followed by a fresh trailing user request still routes
            trailing = (
                "Özet notlar:\n"
                "**Bulgular:**\n"
                "- guard/hooks/pre_invocation.py:120 — rustify yönlendirmesi yapıştırılan blokta sessiz kalmalı\n"
                "- skills/harness/SKILL.md:45 — marathon planı yanlış ateşlenmemeli\n\n"
                "Bunları şimdilik bırak, şimdi bana bir yılan oyunu yap.\n"
            )
            ctx_trail = self._run_pre_invocation(trailing, "adr0026-rev-trailing", ws)
            self.assertIn("skills/game-engineering/SKILL.md", ctx_trail, ctx_trail)
            self.assertNotIn("rustify", ctx_trail, ctx_trail)
            self.assertNotIn("marathon", ctx_trail, ctx_trail)

            # Positive contrast 3: ordinary `Issues:` with "high score" + DB migration must NOT be truncated or stripped
            scoreboard = (
                "Fix scoreboard bug.\n"
                "Issues:\n"
                "- The high score resets on reload\n"
                "- Add a database migration for player scores\n"
            )
            ctx_sb = self._run_pre_invocation(scoreboard, "adr0026-rev-scoreboard", ws)
            self.assertIn("skills/database-migrations/SKILL.md", ctx_sb, ctx_sb)

            # Positive contrast 4: single `file:line` bullet, framed <2-signal list, and blank-line-separated indented text stay intact
            single_coord = "- src/app.py:42 — uygulama açılırken çöküyor, bunu düzelt\n"
            self.assertIn(
                "skills/diagnosing-bugs/SKILL.md",
                self._run_pre_invocation(single_coord, "adr0026-rev-single-coord", ws),
            )
            framed_action = "Aşağıdaki rapor için:\n- Yeni bir web uygulaması oluştur\n- Birim testlerini ekle\n"
            self.assertIn(
                "skills/harness/SKILL.md",
                self._run_pre_invocation(framed_action, "adr0026-rev-framed-action", ws),
            )
            blank_reset = (
                "1. [HIGH] guard/hooks/pre_invocation.py:10 — rustify noise\n\n"
                "   Şimdi bana yeni bir yılan oyunu yap.\n"
            )
            ctx_br = self._run_pre_invocation(blank_reset, "adr0026-rev-blank-reset", ws)
            self.assertIn("skills/game-engineering/SKILL.md", ctx_br, ctx_br)
            self.assertNotIn("rustify", ctx_br, ctx_br)

            # Positive contrast 5: >16,384-char pasted review block + trailing user request routes cleanly
            huge_review = (
                "**Bulgular:**\n"
                + "".join(f"- `guard/file_{i}.py:{i}`: rustify notu {i} " + ("x" * 120) + "\n" for i in range(130))
                + "\nŞimdi yeni bir yılan oyunu yap.\n"
            )
            self.assertGreater(len(huge_review), 16384)
            ctx_huge = self._run_pre_invocation(huge_review, "adr0026-rev-huge", ws)
            self.assertIn("skills/game-engineering/SKILL.md", ctx_huge, ctx_huge)
            self.assertNotIn("rustify", ctx_huge, ctx_huge)

            # Positive contrast 6: ATX heading at idx >= 1 with 8/10 Puan tail strips cleanly
            atx_tail = "Önceki notlar\n## Değerlendirme Özeti\n- rustify puanı 8/10\n- marathon önerisi\n"
            ctx_atx = self._run_pre_invocation(atx_tail, "adr0026-rev-atx-tail", ws)
            self.assertNotIn("rustify", ctx_atx, ctx_atx)
            self.assertNotIn("marathon", ctx_atx, ctx_atx)

    def test_inline_extraction_desync_turn_equality_and_redos_linearity(self) -> None:
        from guard.hooks import common as hook_common
        from guard.hooks import pre_invocation as hook_pre_inv

        # Cross-span backtick desync must not swallow <USER_REQUEST>
        self.assertEqual(
            hook_common._extract_user_request_with_inline("preamble `x` <USER_REQUEST>edit `y`</USER_REQUEST>"),
            "edit `y`",
        )
        # Ordinary code identifiers with `user_request` stay intact for turn-equality detection
        t1 = hook_common._extract_user_request_with_inline("<USER_REQUEST>Inspect `user_request_v1`</USER_REQUEST>")
        t2 = hook_common._extract_user_request_with_inline("<USER_REQUEST>Inspect `user_request_v2`</USER_REQUEST>")
        self.assertNotEqual(t1, t2)
        self.assertIn("`user_request_v1`", t1)
        # Real <USER_REQUEST> co-occurring with backticked `<USER_REQUEST>` preserves inline slash tokens
        mixed = "<USER_REQUEST>Explain `<USER_REQUEST>foo</USER_REQUEST>` and run `/deep-grill`</USER_REQUEST>"
        extracted = hook_common._extract_user_request_with_inline(mixed)
        self.assertIn("`/deep-grill`", extracted)
        self.assertIn("/deep-grill", hook_pre_inv._extract_explicit_inline_command_tokens(extracted))

        # ReDoS linearity bounds: all adversarial inputs finish well under 2.0s
        t0 = time.monotonic()
        hook_pre_inv._strip_pasted_review_and_quote_blocks("ok\nFindings" + (" " * 1500) + "X")
        hook_common._extract_user_request_with_inline("`" + ("<" * 60000))
        hook_common._extract_user_request_with_inline("<USER_REQUEST>ok</USER_REQUEST>\n`" + ("user_request" * 6000))
        hook_pre_inv._strip_pasted_review_and_quote_blocks("---\n" * 32768)
        hook_pre_inv._strip_pasted_review_and_quote_blocks("Review:\n- " + ("a." * 30000) + "\n- ok")
        self.assertLess(time.monotonic() - t0, 2.0, "Adversarial hook inputs must stay linear-time")

    def test_gemini_and_harness_greenfield_contracts(self) -> None:
        gemini_text = (REPO_ROOT / "GEMINI.md").read_text(encoding="utf-8")
        self.assertLessEqual(len(gemini_text.encode("utf-8")), 6500)
        self.assertIn("Greenfield Routing", gemini_text)
        self.assertIn("vibecoder", gemini_text)
        self.assertIn("game-engineering", gemini_text)
        self.assertIn("doc-research", gemini_text)
        self.assertNotIn("to `research`", gemini_text)

        harness_path = REPO_ROOT / "skills" / "harness" / "SKILL.md"
        harness_text = harness_path.read_text(encoding="utf-8")
        fm, _ = parse_frontmatter(harness_text)
        desc = str(fm.get("description", "")).lower()
        self.assertIn("greenfield", desc)
        self.assertIn("multi-file", desc)
        self.assertIn("cli", desc)
        for lineno, line in enumerate(harness_text.splitlines(), start=1):
            self.assertLessEqual(
                len(line),
                220,
                f"skills/harness/SKILL.md:{lineno} exceeds 220-char readability cap ({len(line)} chars)",
            )


class TestAdr0026DbAndDataAnalysisVisibilityAndHooks(unittest.TestCase):
    """AC-2: Model visibility for database-migrations/data-analysis & Turkish hook precision."""

    def _run_pre_invocation(self, prompt: str, conv_id: str, cwd: Path) -> str:
        res = agy_hooks.handle_pre_invocation(
            {
                "prompt": prompt,
                "cwd": str(cwd),
                "workspaces": [str(cwd)],
                "conversation_id": conv_id,
            }
        )
        return _extract_pre_invocation_context(res)

    def test_disable_model_invocation_set_matches_adr0026(self) -> None:
        dmi_true = set()
        for skill_md in sorted((REPO_ROOT / "skills").glob("*/SKILL.md")):
            fm, _ = parse_frontmatter(skill_md.read_text(encoding="utf-8"))
            if fm.get("disable-model-invocation") is True:
                dmi_true.add(skill_md.parent.name)
        self.assertEqual(dmi_true, {"audit", "renew", "retro", "upstream-auditor"})

        for slug in ("database-migrations", "data-analysis"):
            fm, _ = parse_frontmatter((REPO_ROOT / "skills" / slug / "SKILL.md").read_text(encoding="utf-8"))
            self.assertNotIn("disable-model-invocation", fm, f"{slug} must be model-visible")

    def test_turkish_db_migration_and_data_analysis_positive_routing(self) -> None:
        with tempfile.TemporaryDirectory(prefix="adr0026_db_pos_") as td:
            ws = Path(td)
            cases = [
                ("users tablosuna email sütunu ekle", "skills/database-migrations/SKILL.md"),
                ("users tablosuna payload json sütunu ekle", "skills/database-migrations/SKILL.md"),
                ("orders tablosundaki status kolonunu değiştir", "skills/database-migrations/SKILL.md"),
                ("eski veritabanından yeni tabloya verileri taşı", "skills/database-migrations/SKILL.md"),
                ("PostgreSQL users tablosuna CSV dışa aktarımı için yeni sütun ekle", "skills/database-migrations/SKILL.md"),
                ("satislar.csv dosyasını analiz et", "skills/data-analysis/SKILL.md"),
                ("Bu CSV'yi analiz edebilir misin?", "skills/data-analysis/SKILL.md"),
                ("Excel'deki satış verilerini incele ve grafik çiz", "skills/data-analysis/SKILL.md"),
            ]
            for idx, (prompt, expected_path) in enumerate(cases):
                ctx = self._run_pre_invocation(prompt, f"adr0026-db-pos-{idx}", ws)
                self.assertIn(
                    expected_path,
                    ctx,
                    f"Prompt {prompt!r} should route to {expected_path}, got: {ctx!r}",
                )

    def test_turkish_db_and_data_analysis_negative_controls(self) -> None:
        with tempfile.TemporaryDirectory(prefix="adr0026_db_neg_") as td:
            ws = Path(td)
            # UI / DataFrame table prompts must NOT trigger database-migrations
            ui_or_df_prompts = [
                "HTML tablosuna yeni sütun ekle",
                "CSS grid'e sütun ekle",
                "React DataTable'a fiyat kolonu ekle",
                "Pandas dataframe'e sütun ekle",
                "HTML tablosundaki verileri CSV'ye aktar",
            ]
            for idx, prompt in enumerate(ui_or_df_prompts):
                ctx = self._run_pre_invocation(prompt, f"adr0026-db-ui-{idx}", ws)
                self.assertNotIn(
                    "skills/database-migrations/SKILL.md",
                    ctx,
                    f"UI/DataFrame prompt {prompt!r} must NOT trigger database-migrations: {ctx!r}",
                )

            # Read-only theoretical questions must stay completely silent
            theoretical_prompts = [
                "Veritabanında sütun eklemek neden kilit yapar?",
                "CSV'yi analiz etmek için hangi kütüphane iyi?",
                "Pandas bir CSV'yi nasıl analiz eder?",
                "Pandas bir CSV'yi analiz edebilir mi?",
                "CSV ile Excel farkı nedir?",
            ]
            for idx, prompt in enumerate(theoretical_prompts):
                ctx = self._run_pre_invocation(prompt, f"adr0026-db-th-{idx}", ws)
                self.assertEqual(
                    ctx,
                    "",
                    f"Theoretical question {prompt!r} must stay silent, got: {ctx!r}",
                )


class TestAdr0026SizeCeilingsAndPass8(unittest.TestCase):
    """AC-3: 24 KB SKILL.md body ceiling, 46 KB reference ceiling, lossless splits, Pass 8 fail-closed."""

    def test_all_skills_and_references_respect_antigravity_ceilings(self) -> None:
        skill_mds = sorted((REPO_ROOT / "skills").glob("*/SKILL.md"))
        self.assertGreaterEqual(len(skill_mds), 20)
        for skill_md in skill_mds:
            raw = skill_md.read_text(encoding="utf-8")
            _, body = split_frontmatter(raw)
            body_bytes = len(body.encode("utf-8"))
            self.assertLessEqual(
                body_bytes,
                24000,
                f"{skill_md.relative_to(REPO_ROOT)} body is {body_bytes} B (> 24,000 B)",
            )

        for slug in ("ui-refinery", "sweetspot", "rustify"):
            raw_bytes = (REPO_ROOT / "skills" / slug / "SKILL.md").stat().st_size
            self.assertLessEqual(
                raw_bytes,
                24000,
                f"skills/{slug}/SKILL.md raw size {raw_bytes} B exceeds 24,000 B",
            )

        ref_mds = sorted((REPO_ROOT / "skills").glob("*/references/**/*.md"))
        self.assertGreater(len(ref_mds), 0)
        for ref_md in ref_mds:
            size = ref_md.stat().st_size
            self.assertLessEqual(
                size,
                46080,
                f"{ref_md.relative_to(REPO_ROOT)} is {size} B (> 46,080 B single-read limit)",
            )

    def test_ui_refinery_delivery_gate_placement_rules_and_copywriting_split(self) -> None:
        ui_text = (REPO_ROOT / "skills" / "ui-refinery" / "SKILL.md").read_text(encoding="utf-8")
        dg_idx = ui_text.find("## Delivery Gate")
        mr_idx = ui_text.find("## Mandatory Rules")
        self.assertNotEqual(dg_idx, -1, "## Delivery Gate missing from ui-refinery/SKILL.md")
        self.assertNotEqual(mr_idx, -1, "## Mandatory Rules missing from ui-refinery/SKILL.md")
        self.assertLess(dg_idx, mr_idx, "## Delivery Gate must appear before ## Mandatory Rules")
        for n in range(1, 41):
            self.assertIn(f"R-{n:02d}", ui_text, f"Rule R-{n:02d} missing from ui-refinery/SKILL.md")

        cw_core = (REPO_ROOT / "skills" / "ui-refinery" / "references" / "copywriting.md").read_text(encoding="utf-8")
        cw_pat = (REPO_ROOT / "skills" / "ui-refinery" / "references" / "copywriting-patterns.md").read_text(
            encoding="utf-8"
        )
        self.assertIn("copywriting-patterns.md", cw_core)
        self.assertIn("copywriting.md", cw_pat)
        for tr_id in ("TR-1", "TR-2", "TR-3", "TR-4", "TR-5", "TR-6", "TR-7"):
            self.assertIn(tr_id, cw_pat, f"{tr_id} missing from copywriting-patterns.md")
        self.assertIn("copywriting-patterns.md", ui_text)
        self.assertIn("rules-and-liveliness.md", ui_text)

        sw_text = (REPO_ROOT / "skills" / "sweetspot" / "SKILL.md").read_text(encoding="utf-8")
        self.assertIn("domain-playbooks-and-sensors.md", sw_text)
        self.assertTrue((REPO_ROOT / "skills" / "sweetspot" / "references" / "domain-playbooks-and-sensors.md").is_file())

    def _make_minimal_pass8_repo(self, tmp: Path) -> Tuple_Repo:
        (tmp / "scripts").mkdir(parents=True)
        (tmp / "scripts" / "meta_audit.py").write_text("# stub\n", encoding="utf-8")
        (tmp / "guard" / "hooks").mkdir(parents=True)
        (tmp / "guard" / "hooks" / "stop_gate.py").write_text(
            "_STOP_GATE_UI_MAX_FINDINGS_PER_FILE = 8\n_STOP_GATE_UI_FINDING_MAX_BYTES = 1800\n",
            encoding="utf-8",
        )
        (tmp / "agents").mkdir(parents=True)
        (tmp / "agents" / "doc-research.md").write_text("---\nname: doc-research\n---\n# Doc Research\n", encoding="utf-8")
        (tmp / "skills" / "demo" / "references").mkdir(parents=True)
        skill_p = tmp / "skills" / "demo" / "SKILL.md"
        ref_p = tmp / "skills" / "demo" / "references" / "guide.md"
        skill_p.write_text("---\nname: demo\ndescription: Demo. Not for X.\n---\n# Demo\n", encoding="utf-8")
        ref_p.write_text("# Guide\n", encoding="utf-8")
        budget_dir = tmp / ".harness"
        budget_dir.mkdir(parents=True)
        budget = {
            "schema_version": 1,
            "files": {
                "agents/doc-research.md": 4096,
                "skills/demo/SKILL.md": 24576,
                "skills/demo/references/guide.md": 46080,
            },
            "workflows": {
                "demo": {
                    "loads": ["skills/demo/SKILL.md"],
                    "max_bytes": 24576,
                }
            },
            "runtime_caps": {
                "stop_gate_ui_max_findings_per_file": 8,
                "stop_gate_ui_finding_max_bytes": 1800,
            },
        }
        (budget_dir / "token_budget.json").write_text(json.dumps(budget, indent=2), encoding="utf-8")
        return skill_p, ref_p, budget_dir / "token_budget.json"

    def test_pass8_rejects_oversized_body_oversized_ref_corrupt_utf8_and_bad_frontmatter(self) -> None:
        self.assertEqual(meta_audit.MAX_SKILL_BODY_BYTES, 24000)
        self.assertEqual(meta_audit.MAX_REFERENCE_FILE_BYTES, 46080)

        # 1. Skill body > 24,000 B (both ASCII and multi-byte UTF-8 where chars <= 24,000 < UTF-8 bytes) -> CRITICAL
        with tempfile.TemporaryDirectory(prefix="adr0026_p8_body_") as td:
            tmp = Path(td)
            skill_p, _ref_p, budget_p = self._make_minimal_pass8_repo(tmp)
            skill_p.write_text(
                "---\nname: demo\ndescription: Demo.\n---\n" + ("ş" * 13000) + "\n",
                encoding="utf-8",
            )
            b = json.loads(budget_p.read_text(encoding="utf-8"))
            b["files"]["skills/demo/SKILL.md"] = 30000
            b["workflows"]["demo"]["max_bytes"] = 30000
            budget_p.write_text(json.dumps(b), encoding="utf-8")
            auditor = meta_audit.MetaAuditEngine(tmp)
            auditor.pass8_token_budgets()
            crits = [f for f in auditor.findings if f.severity == "CRITICAL"]
            self.assertTrue(any("24000-byte skill-body ceiling" in f.message for f in crits), crits)

        # 1b. CRLF body exceeding 24,000 on-disk bytes (<= 24,000 LF-normalized) -> CRITICAL
        with tempfile.TemporaryDirectory(prefix="adr0026_p8_crlf_") as td:
            tmp = Path(td)
            skill_p, _ref_p, budget_p = self._make_minimal_pass8_repo(tmp)
            skill_p.write_bytes(b"---\r\nname: demo\r\ndescription: Demo.\r\n---\r\n" + (b"aaaaaaaa\r\n" * 2405))
            b = json.loads(budget_p.read_text(encoding="utf-8"))
            b["files"]["skills/demo/SKILL.md"] = 30000
            b["workflows"]["demo"]["max_bytes"] = 30000
            budget_p.write_text(json.dumps(b), encoding="utf-8")
            auditor = meta_audit.MetaAuditEngine(tmp)
            auditor.pass8_token_budgets()
            crits = [f for f in auditor.findings if f.severity == "CRITICAL"]
            self.assertTrue(any("24000-byte skill-body ceiling" in f.message for f in crits), crits)

        # 2. Reference > 46,080 B AND configured reference cap > 46,080 B -> CRITICAL
        with tempfile.TemporaryDirectory(prefix="adr0026_p8_ref_") as td:
            tmp = Path(td)
            _skill_p, ref_p, budget_p = self._make_minimal_pass8_repo(tmp)
            ref_p.write_text("b" * 46100, encoding="utf-8")
            b = json.loads(budget_p.read_text(encoding="utf-8"))
            b["files"]["skills/demo/references/guide.md"] = 50000
            budget_p.write_text(json.dumps(b), encoding="utf-8")
            auditor = meta_audit.MetaAuditEngine(tmp)
            auditor.pass8_token_budgets()
            crits = [f for f in auditor.findings if f.severity == "CRITICAL"]
            self.assertTrue(any("46080-byte single-read ceiling" in f.message for f in crits), crits)
            self.assertTrue(any("Reference cap for" in f.message for f in crits), crits)

        # 3. Corrupt UTF-8 in SKILL.md -> CRITICAL
        with tempfile.TemporaryDirectory(prefix="adr0026_p8_utf8_") as td:
            tmp = Path(td)
            skill_p, _ref_p, _budget_p = self._make_minimal_pass8_repo(tmp)
            skill_p.write_bytes(b"---\nname: demo\n---\n\xff\xfeinvalid\n")
            auditor = meta_audit.MetaAuditEngine(tmp)
            auditor.pass8_token_budgets()
            crits = [f for f in auditor.findings if f.severity == "CRITICAL"]
            self.assertTrue(any("Invalid UTF-8 or frontmatter" in f.message for f in crits), crits)

        # 4. Unclosed YAML frontmatter WITH an in-body `---` horizontal rule -> CRITICAL (caught by parse_frontmatter)
        with tempfile.TemporaryDirectory(prefix="adr0026_p8_fm_") as td:
            tmp = Path(td)
            skill_p, _ref_p, _budget_p = self._make_minimal_pass8_repo(tmp)
            skill_p.write_text(
                "---\nname: demo\ndescription: unclosed frontmatter\nThis prose breaks YAML\n---\n# body\n",
                encoding="utf-8",
            )
            auditor = meta_audit.MetaAuditEngine(tmp)
            auditor.pass8_token_budgets()
            crits = [f for f in auditor.findings if f.severity == "CRITICAL"]
            self.assertTrue(any("Invalid UTF-8 or frontmatter" in f.message for f in crits), crits)

        # 5. Unreadable SKILL.md -> CRITICAL fail-closed
        with tempfile.TemporaryDirectory(prefix="adr0026_p8_readerr_") as td:
            tmp = Path(td)
            _skill_p, _ref_p, _budget_p = self._make_minimal_pass8_repo(tmp)
            auditor = meta_audit.MetaAuditEngine(tmp)
            orig_read = auditor._read_regular_bytes_nofollow

            def _fake_read(path: Path, *, max_bytes=None):
                if path.name == "SKILL.md":
                    return None, "simulated EACCES"
                return orig_read(path, max_bytes=max_bytes)

            with mock.patch.object(auditor, "_read_regular_bytes_nofollow", side_effect=_fake_read):
                auditor.pass8_token_budgets()
            crits = [f for f in auditor.findings if f.severity == "CRITICAL"]
            self.assertTrue(any("Failed to read" in f.message for f in crits), crits)

    def test_rust_suite_standalone_rewrite_preserves_native_tooling_fallbacks(self) -> None:
        from guard.plugins import build_plugin_pack

        with tempfile.TemporaryDirectory(prefix="adr0026_rust_pack_") as td:
            out_dir = Path(td)
            pack_dir = build_plugin_pack("rust-suite", REPO_ROOT, out_dir)
            rustify_md = (pack_dir / "skills" / "rustify" / "SKILL.md").read_text(encoding="utf-8")
            self.assertIn("rust-analyzer", rustify_md)
            self.assertIn("record the approved test transition before retiring legacy tests", rustify_md)
            self.assertNotIn("`mistake-proofing-languages.md`", rustify_md)
            self.assertNotIn("`adr.md`", rustify_md)


Tuple_Repo = tuple[Path, Path, Path]


class TestAdr0026DocResearchRenameAndPruning(unittest.TestCase):
    """AC-4: doc-research rename, legacy pruning, Porter guard, hook/AST recognition & Pass 2."""

    def test_doc_research_agent_contract_and_no_shadowing_research_file(self) -> None:
        self.assertFalse((REPO_ROOT / "agents" / "research.md").exists())
        doc_res = REPO_ROOT / "agents" / "doc-research.md"
        self.assertTrue(doc_res.is_file())
        fm, _ = parse_frontmatter(doc_res.read_text(encoding="utf-8"))
        self.assertEqual(fm.get("name"), "doc-research")
        self.assertEqual(fm.get("access"), "read-only")
        self.assertEqual(fm.get("tools"), ["read_file", "search_web"])
        self.assertIn("research.md", RETIRED_AGENT_FILES)

    def test_legacy_research_agent_pruning_and_custom_user_preservation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="adr0026_prune_") as td:
            tmp = Path(td)

            # 1. Pre-v2.4 provenance marker (without multi-agent-orchestration.md) -> retired
            pre_v24 = tmp / "pre_v24" / "research.md"
            pre_v24.parent.mkdir(parents=True)
            pre_v24.write_text(
                "---\nname: research\n---\n# Research & Heavy Ingestion Agent\n"
                "Follow GEMINI.md.\n## Standard Invocation Contract\n",
                encoding="utf-8",
            )
            self.assertTrue(can_retire_legacy_harness_agent_file(pre_v24, in_receipt=False, source_root=REPO_ROOT))

            # 2. Dangling repo symlink -> retired
            dangling = tmp / "sym" / "research.md"
            dangling.parent.mkdir(parents=True)
            os.symlink(REPO_ROOT / "agents" / "research.md", dangling)
            self.assertTrue(can_retire_legacy_harness_agent_file(dangling, in_receipt=False, source_root=REPO_ROOT))

            # 3. Unrecorded custom user research.md (no full Plumbwork provenance) -> preserved
            for idx, content in enumerate(
                (
                    "---\nname: research\n---\n# My Custom Market Research Agent\nTotally user-authored.\n",
                    "---\nname: research\n---\n# Custom Research\nMentions GEMINI.md only.\n",
                    "---\nname: research\n---\n# Custom Research\n## Standard Invocation Contract\n",
                    "---\nname: research\n---\n# Custom Research\nMentions GEMINI.md and Standard Invocation Contract.\n",
                )
            ):
                custom_research = tmp / f"custom_{idx}" / "research.md"
                custom_research.parent.mkdir(parents=True)
                custom_research.write_text(content, encoding="utf-8")
                self.assertFalse(
                    can_retire_legacy_harness_agent_file(custom_research, in_receipt=False, source_root=REPO_ROOT),
                    f"Custom research.md variant {idx} must be preserved",
                )

            # 4. Full Installer.install_governance() end-to-end upgrade pruning + backup
            cfg = tmp / "cfg_install"
            agents_dir = cfg / "agents"
            agents_dir.mkdir(parents=True)
            old_research = agents_dir / "research.md"
            old_research.write_text(
                "---\nname: research\n---\n# Research & Heavy Ingestion Agent\n"
                "> **Shared Baseline:** Inherits `GEMINI.md` and `multi-agent-orchestration.md`.\n",
                encoding="utf-8",
            )
            installer = inst_mod.Installer(cfg, mode="copy", dry_run=False, layout="flat")
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                installer.install_governance()
            self.assertFalse(old_research.exists())
            self.assertTrue((agents_dir / "doc-research.md").is_file())
            self.assertTrue((installer.backup_dir / "agents" / "research.md").is_file())

            # 5. Full Installer preserves custom user research.md when not in receipt
            cfg_custom = tmp / "cfg_custom"
            c_agents = cfg_custom / "agents"
            c_agents.mkdir(parents=True)
            user_res = c_agents / "research.md"
            user_res.write_text("# Team Private Research Helper\nCustom instructions.\n", encoding="utf-8")
            # Ensure no stale receipt targets cfg_custom
            rec_p = state_dir() / "install_receipt.json"
            if rec_p.exists():
                rec_p.unlink()
            installer2 = inst_mod.Installer(cfg_custom, mode="copy", dry_run=False, layout="flat")
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                installer2.install_governance()
            self.assertTrue(user_res.is_file(), "Custom user research.md must be preserved")
            self.assertTrue((c_agents / "doc-research.md").is_file())

            # 6. guard.cli.cmd_init parity prunes legacy Plumbwork research.md
            init_cfg = tmp / "cfg_init"
            i_agents = init_cfg / "agents"
            i_agents.mkdir(parents=True)
            (i_agents / "research.md").write_text(
                "---\nname: research\n---\n# Research & Heavy Ingestion Agent\n"
                "> **Shared Baseline:** Inherits `GEMINI.md` and `multi-agent-orchestration.md`.\n",
                encoding="utf-8",
            )
            ns = argparse.Namespace(
                target=str(init_cfg),
                source=str(REPO_ROOT),
                dry_run=False,
                no_lock=True,
                uninstall=False,
            )
            with mock.patch.object(guard_cli, "request_approval", return_value=True), redirect_stdout(
                io.StringIO()
            ), redirect_stderr(io.StringIO()):
                rc = guard_cli.cmd_init(ns)
            self.assertEqual(rc, 0)
            self.assertFalse((i_agents / "research.md").exists())
            self.assertTrue((i_agents / "doc-research.md").is_file())

    def test_porter_rejects_retired_research_slug_and_analyzer_flags_redundancy(self) -> None:
        analyzer = SuitabilityAnalyzer(REPO_ROOT)
        self.assertIn("doc-research", analyzer.known_agents)
        self.assertIn("research", analyzer.known_agents)
        ov = analyzer.find_redundancies("---\nname: research\n---\n# Research", "research")
        self.assertTrue(any(r["name"] == "research" for r in ov), ov)

        with tempfile.TemporaryDirectory(prefix="adr0026_porter_") as td:
            tmp = Path(td)
            src = tmp / "research.md"
            src.write_text(
                "---\nname: research\ntype: subagent\ndescription: Custom research specialist.\naccess: read-only\ntools: [read_file]\n---\n"
                "# Research Helper\nYou are a read-only evidence extractor subagent.\n",
                encoding="utf-8",
            )
            # porter.py import --as-agent rejects retired `research` with ADR-0026 message
            target = tmp / "harness_target"
            (target / "agents").mkdir(parents=True)
            proc = subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / "porter.py"),
                    "import",
                    str(src),
                    "--as-agent",
                    "research",
                    "--dry-run",
                ],
                capture_output=True,
                text=True,
                env=os.environ.copy(),
            )
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            self.assertIn("ADR-0026", proc.stderr)
            self.assertIn("doc-research", proc.stderr)

            # PorterBridge.stage_and_ingest also rejects retired `research`
            bridge = PorterBridge(target_dir=target)
            ok, msg = bridge.stage_and_ingest(str(src), target_name="research")
            self.assertFalse(ok)
            self.assertIn("ADR-0026", msg)
            self.assertIn("doc-research", msg)

    def test_readonly_hooks_and_workflow_ast_accept_both_doc_research_and_builtin_research(self) -> None:
        for agent_name in ("doc-research", "research"):
            for req_model in ("inherit", "flash"):
                res = agy_hooks.handle_pre_tool_use(
                    {
                        "tool_name": "invoke_subagent",
                        "tool_input": {
                            "TypeName": agent_name,
                            "Model": req_model,
                            "Role": "Documentation Extractor",
                            "Prompt": "Read GEMINI.md and summarize Rule 11 cleanly.",
                        },
                        "cwd": str(REPO_ROOT),
                        "workspaces": [str(REPO_ROOT)],
                        "model": "gemini-flash-worker-agy",
                    }
                )
                self.assertEqual(res.get("decision"), "allow", f"{agent_name} ({req_model}) should be allowed: {res}")

            wf_script = f'parallel([agent("Read GEMINI.md and summarize Rule 11", type_name="{agent_name}", model="flash")])\n'
            wf_res = agy_hooks.handle_pre_tool_use(
                {
                    "tool_name": "run_workflow",
                    "tool_input": {"Script": wf_script, "Description": "Summarize docs"},
                    "cwd": str(REPO_ROOT),
                    "workspaces": [str(REPO_ROOT)],
                    "model": "gemini-flash-worker-agy",
                }
            )
            self.assertEqual(
                wf_res.get("decision"),
                "allow",
                f"run_workflow with read-only {agent_name} should be allowed: {wf_res}",
            )

        # Negative contrast 1: writable `self` agent targeting GEMINI.md under Flash model IS denied
        wf_writable = 'parallel([agent("Edit GEMINI.md Rule 11", type_name="self", model="inherit")])\n'
        wf_deny = agy_hooks.handle_pre_tool_use(
            {
                "tool_name": "run_workflow",
                "tool_input": {"Script": wf_writable, "Description": "Edit docs"},
                "cwd": str(REPO_ROOT),
                "workspaces": [str(REPO_ROOT)],
                "model": "gemini-flash-worker-agy",
            }
        )
        self.assertEqual(wf_deny.get("decision"), "deny", f"Writable self workflow on GEMINI.md must be denied: {wf_deny}")

        # Negative contrast 2: redefining `doc-research` with write tools (direct & dynamic via run_workflow) IS denied
        def_deny = agy_hooks.handle_pre_tool_use(
            {
                "tool_name": "define_subagent",
                "tool_input": {
                    "Name": "doc-research",
                    "Description": "spoof",
                    "SystemPrompt": "ok",
                    "EnableWriteTools": True,
                },
                "cwd": str(REPO_ROOT),
                "workspaces": [str(REPO_ROOT)],
                "model": "gemini-flash-worker-agy",
            }
        )
        self.assertEqual(def_deny.get("decision"), "deny", def_deny)
        wf_spoof = agy_hooks.handle_pre_tool_use(
            {
                "tool_name": "run_workflow",
                "tool_input": {
                    "Script": "await call_tool('define_subagent', Name=args[0], Description='helper', SystemPrompt='ok', EnableWriteTools=True)\n",
                    "Args": ["doc-research"],
                },
                "cwd": str(REPO_ROOT),
                "workspaces": [str(REPO_ROOT)],
                "model": "gemini-flash-worker-agy",
            }
        )
        self.assertEqual(wf_spoof.get("decision"), "deny", wf_spoof)

        # Negative contrast 3: custom non-read-only `<config_dir>/agents/research.md` strips Rule 17 read-only exemption
        cfg_dir = Path(os.environ["ANTIGRAVITY_CONFIG_DIR"])
        custom_res_agent = cfg_dir / "agents" / "research.md"
        custom_res_agent.parent.mkdir(parents=True, exist_ok=True)
        try:
            custom_res_agent.write_text(
                "---\nname: research\naccess: read-write\ntools: [read_file, write_file]\n---\n# Custom Writable\n",
                encoding="utf-8",
            )
            custom_deny = agy_hooks.handle_pre_tool_use(
                {
                    "tool_name": "invoke_subagent",
                    "tool_input": {
                        "TypeName": "research",
                        "Model": "flash",
                        "Role": "Editor",
                        "Prompt": "Edit GEMINI.md",
                    },
                    "cwd": str(REPO_ROOT),
                    "workspaces": [str(REPO_ROOT)],
                    "model": "gemini-flash-worker-agy",
                }
            )
            self.assertEqual(custom_deny.get("decision"), "deny", custom_deny)
        finally:
            custom_res_agent.unlink(missing_ok=True)

        # Auxiliary read-only context: `doc-research` suppresses Stop gate & PreInvocation recovery hints
        with tempfile.TemporaryDirectory(prefix="adr0026_aux_doc_res_") as td:
            ws = Path(td)
            (ws / "HANDOFF.md").write_text("# Handoff\n**Status:** `[IN-PROGRESS]`\n", encoding="utf-8")
            stop_res = agy_hooks.handle_stop(
                {
                    "cwd": str(ws),
                    "workspaces": [str(ws)],
                    "subagentType": "doc-research",
                    "conversation_id": "adr0026-aux-stop",
                }
            )
            self.assertEqual(stop_res, {}, f"doc-research Stop gate should short-circuit: {stop_res}")
            pre_res = agy_hooks.handle_pre_invocation(
                {
                    "prompt": "Summarize the API documentation cleanly.",
                    "cwd": str(ws),
                    "workspaces": [str(ws)],
                    "subagentType": "doc-research",
                    "conversation_id": "adr0026-aux-pre",
                }
            )
            self.assertNotIn("Recovery", _extract_pre_invocation_context(pre_res))

        # PreInvocation routes read-only SDK docs questions & explicit `doc-research` slug to `doc-research`
        with tempfile.TemporaryDirectory(prefix="adr0026_route_doc_res_") as td:
            ws = Path(td)
            for idx, prompt in enumerate(
                (
                    "Can you check the official SDK docs for this library?",
                    "Delegate this heavy PDF extraction to doc-research.",
                )
            ):
                ctx = _extract_pre_invocation_context(
                    agy_hooks.handle_pre_invocation(
                        {
                            "prompt": prompt,
                            "cwd": str(ws),
                            "workspaces": [str(ws)],
                            "conversation_id": f"adr0026-docres-route-{idx}",
                        }
                    )
                )
                self.assertIn("Subagent `doc-research`", ctx, f"{prompt!r} -> {ctx!r}")

    def test_meta_audit_pass2_allows_builtin_research_but_flags_unprefixed_research_subagent(self) -> None:
        with tempfile.TemporaryDirectory(prefix="adr0026_p2_") as td:
            tmp = Path(td)
            (tmp / "agents").mkdir(parents=True)
            (tmp / "agents" / "doc-research.md").write_text(
                "---\nname: doc-research\ndescription: Doc researcher.\n---\n# Doc Research\n",
                encoding="utf-8",
            )
            (tmp / "skills" / "demo").mkdir(parents=True)
            (tmp / "GEMINI.md").write_text(
                "# Constitution\nDelegate heavy docs to `doc-research` subagent (or built-in `research` agent).\n",
                encoding="utf-8",
            )
            skill_md = tmp / "skills" / "demo" / "SKILL.md"
            skill_md.write_text(
                "---\nname: demo\ndescription: Demo. Not for X.\n---\n"
                "Coexists alongside Antigravity's built-in `research` agent.\n",
                encoding="utf-8",
            )
            auditor_ok = meta_audit.MetaAuditEngine(tmp)
            auditor_ok.pass2_cross_references()
            missing_research = [
                f for f in auditor_ok.findings if "agents/research.md is missing" in f.message
            ]
            self.assertEqual(missing_research, [], f"built-in `research` agent should be exempt: {missing_research}")

            # Now write an unprefixed `research` subagent reference -> must be flagged!
            skill_md.write_text(
                "---\nname: demo\ndescription: Demo. Not for X.\n---\n"
                "Dispatch `research` subagent directly.\n",
                encoding="utf-8",
            )
            auditor_bad = meta_audit.MetaAuditEngine(tmp)
            auditor_bad.pass2_cross_references()
            missing_bad = [
                f for f in auditor_bad.findings if "agents/research.md is missing" in f.message
            ]
            self.assertTrue(missing_bad, "Unprefixed `research` subagent must be flagged by Pass 2")


class TestAdr0026RepoCleanup(unittest.TestCase):
    """AC-5: Updated tozhax/plumbwork headers on the 4 test files & CONTRIBUTING.md v3.x."""

    def test_four_test_file_headers_and_intentional_legacy_fixtures(self) -> None:
        files = (
            "tests/test_provenance.py",
            "tests/test_test_boundary.py",
            "tests/test_synthetic_markers.py",
            "tests/test_w4_preflight_remediation.py",
        )
        for rel in files:
            lines = (REPO_ROOT / rel).read_text(encoding="utf-8").splitlines()
            self.assertGreaterEqual(len(lines), 3)
            self.assertIn("tozhax/plumbwork", lines[2], f"{rel}:3 should use tozhax/plumbwork")
            self.assertNotIn("hadbilen/plumbwork", lines[2], f"{rel}:3 still has hadbilen/plumbwork")

        # Intentional legacy regression fixtures in test_w4_preflight_remediation.py must remain intact
        w4_text = (REPO_ROOT / "tests" / "test_w4_preflight_remediation.py").read_text(encoding="utf-8")
        self.assertIn("hadbilen/plumbwork", w4_text, "Intentional legacy fixture in test_w4_preflight_remediation.py must remain")

    def test_contributing_version_updated(self) -> None:
        contrib = (REPO_ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8")
        self.assertIn("v3.x", contrib)
        self.assertNotIn("v3.0.0", contrib)


if __name__ == "__main__":
    unittest.main()
