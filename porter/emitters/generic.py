"""
porter/emitters/generic.py — Generic emitter for any model or coding assistant.
Generates RULES.md plus verbatim `skills/` and `agents/` directories.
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


class GenericEmitter:
    """Exports Plumbwork as generic Markdown rules."""

    TARGET = "generic"
    SKILLS_DIR = "skills"
    AGENTS_DIR = "agents"
    DEGRADED_AGENTS_DIR = f"{AGENTS_DIR}/{DEGRADED_AGENTS_SUBDIR}"

    @classmethod
    def plan(cls, manifest: UniversalManifest, output_dir: Path) -> Tuple[Plan, Dict[Path, str]]:
        plan, links = plan_support_tree(manifest, output_dir / cls.SKILLS_DIR, output_dir / cls.AGENTS_DIR)
        plan.update(plan_degraded_agents(manifest, output_dir / cls.AGENTS_DIR, target=cls.TARGET))
        plan.update(plan_templates(manifest, output_dir))
        const = ConstitutionalSanitizer.sanitize_for_export(manifest.constitution.get("raw", ""), target=cls.TARGET)
        design = sanitized_body(manifest.design_contract.get("raw", ""), cls.TARGET)
        plan[output_dir / "RULES.md"] = f"""# Engineering Rules & Behavioral Invariants

> Exported from Plumbwork v{manifest.version}
> Universal instructions applicable to any model or coding assistant.

---

## Constitution & Engineering Discipline

{const}

---

## Design Contract & Quality Standards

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
