"""
porter/emitters/universal.py — Universal AGENTS.md emitter (Codex, Copilot and others).
Writes AGENTS.md plus a verbatim `.agents/` support tree (skills with support files, agents).
"""

from __future__ import annotations

from pathlib import Path
from typing import Dict, List, Tuple

from porter.emitters.common import (
    DEGRADED_AGENTS_SUBDIR,
    Plan,
    commit,
    index_section,
    plan_degraded_agents,
    plan_support_tree,
    plan_templates,
    sanitized_body,
    support_executables,
)
from porter.models import UniversalManifest
from porter.sanitizer import ConstitutionalSanitizer


class UniversalEmitter:
    """Exports Plumbwork as a universal AGENTS.md workspace."""

    TARGET = "universal"
    SKILLS_DIR = ".agents/skills"
    AGENTS_DIR = ".agents/agents"
    DEGRADED_AGENTS_DIR = f"{AGENTS_DIR}/{DEGRADED_AGENTS_SUBDIR}"

    @classmethod
    def plan(cls, manifest: UniversalManifest, output_dir: Path) -> Tuple[Plan, Dict[Path, str]]:
        plan, links = plan_support_tree(manifest, output_dir / cls.SKILLS_DIR, output_dir / cls.AGENTS_DIR)
        plan.update(plan_degraded_agents(manifest, output_dir / cls.AGENTS_DIR, target=cls.TARGET))
        plan.update(plan_templates(manifest, output_dir))
        const = ConstitutionalSanitizer.sanitize_for_export(manifest.constitution.get("raw", ""), target=cls.TARGET)
        design = sanitized_body(manifest.design_contract.get("raw", ""), cls.TARGET)
        plan[output_dir / "AGENTS.md"] = f"""# Universal Engineering Harness (AGENTS.md)

> Exported from Plumbwork v{manifest.version}. Load a skill from `{cls.SKILLS_DIR}/`
> when its description matches the task; run the auditor roles in `{cls.AGENTS_DIR}/` as
> independent reviews (separate context where the platform supports it) before delivery.

---

## 1. Behavioral & Engineering Constitution

{const}

---

## 2. Baseline Design Contract & Quality Filter

{design}

---

{index_section(manifest, cls.SKILLS_DIR, cls.AGENTS_DIR, degraded_agents_rel=cls.DEGRADED_AGENTS_DIR, target=cls.TARGET)}
"""
        return plan, links

    @classmethod
    def emit(cls, manifest: UniversalManifest, output_dir: Path, force: bool = False) -> List[Path]:
        output_dir = Path(output_dir)
        plan, links = cls.plan(manifest, output_dir)
        return commit(
            plan,
            links,
            force=force,
            executables=support_executables(manifest, output_dir / cls.SKILLS_DIR),
            output_dir=output_dir,
            target_name=cls.TARGET,
        )
