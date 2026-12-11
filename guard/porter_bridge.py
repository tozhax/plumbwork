"""
guard/porter_bridge.py — Bridge to Porter Suitability & Transpilation Engine
Part of Plumbwork (https://github.com/tozhax/plumbwork)
Zero external dependencies: uses strictly the Python standard library.

Ingestion is bound to what the operator reviewed: the inspected content hash must match
the content that is written, destination symlinks are refused, and the governance scope
ends locked (secure default) with a refreshed integrity baseline.
"""

from __future__ import annotations

import hashlib
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

# Ensure repository root is in python path for porter imports
SCRIPT_DIR = Path(__file__).resolve().parent.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from guard.environment import CONSOLIDATED_SKILL_SLUGS, RETIRED_AGENT_FILES, EnvironmentLocker, EnvironmentRegistry
from guard.integrity import FileIntegrityMonitor
from guard.os_adapter import OSProtectionAdapter
from guard.paths import config_dir
from guard.snapshot import SnapshotEngine, _AdapterLocker
from porter import __version__ as PORTER_VERSION
from porter.analyzer import SuitabilityAnalyzer
from porter.archive import inspect_zip
from porter.frontmatter import FrontmatterError, dump_frontmatter, parse_frontmatter_block, split_frontmatter
from porter.sanitizer import ConstitutionalSanitizer
from porter.skill_audit import inspect_directory


class PorterBridge:
    """
    Connects Plumb Guard with the Porter transpiler and suitability gate.
    The target is unlocked ONLY during vetted promotion and re-locked afterwards.
    """

    def __init__(self, target_dir: Optional[Path] = None, os_adapter: Optional[OSProtectionAdapter] = None):
        self.target_dir = Path(target_dir).resolve() if target_dir is not None else config_dir()
        self.os_adapter = os_adapter or OSProtectionAdapter(self.target_dir)
        self.registry = EnvironmentRegistry(os_adapter=self.os_adapter)
        matched_env = self.registry.get_environment("antigravity")
        if matched_env is None or matched_env.get_root() != self.target_dir:
            matched_env = None
            list_fn = getattr(self.registry, "list_environments", None)
            if callable(list_fn):
                for env in list_fn():
                    if env.get_root() == self.target_dir:
                        matched_env = env
                        break
        if matched_env is not None:
            self.env_id: Optional[str] = matched_env.id
            self.locker = EnvironmentLocker(self.registry, matched_env.id)
            self.integrity_monitor = FileIntegrityMonitor.for_environment(matched_env, os_adapter=self.os_adapter)
            self.snapshot_engine = SnapshotEngine.for_environment(matched_env, self.registry)
        else:
            self.env_id = None
            self.locker = _AdapterLocker(self.os_adapter, self.target_dir)
            self.integrity_monitor = FileIntegrityMonitor(self.target_dir, os_adapter=self.os_adapter)
            self.snapshot_engine = SnapshotEngine(self.target_dir, os_adapter=self.os_adapter, locker=self.locker)

    def inspect_content(
        self,
        raw_content: str,
        name: str = "incoming_rule",
        *,
        source_identifier: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Runs the 4-dimensional suitability analysis on raw rule content."""
        analyzer = SuitabilityAnalyzer(harness_root=self.target_dir)
        report = analyzer.analyze(raw_content, source_identifier=source_identifier or name)
        sanitized = ConstitutionalSanitizer.sanitize_for_import(raw_content)

        violations = [issue.message for issue in report.issues if issue.severity == "CRITICAL"]
        warnings = [issue.message for issue in report.issues if issue.severity == "WARNING"]
        recommendations = [issue.suggested_fix for issue in report.issues]

        return {
            "name": report.recommended_name or name,
            "category": report.detected_format,
            "alignment_score": report.constitutional_score,
            "adaptability_score": report.adaptability_score,
            "target_type": report.recommended_type,
            "is_archive": False,
            "is_directory": False,
            "violations": violations,
            "warnings": warnings,
            "recommendations": recommendations,
            "redundancies": report.redundancies,
            "original_content": raw_content,
            "content_sha256": hashlib.sha256(raw_content.encode("utf-8")).hexdigest(),
            "sanitized_content": sanitized,
            "is_admissible": report.is_safe_to_import,
        }

    def _format_bundle_report(
        self,
        report: Any,
        *,
        name: str,
        category: str,
        target_type: str,
        default_recommendation: str,
    ) -> Dict[str, Any]:
        """Formats read-only ZIP archive or skill-directory inspection reports into the shared bridge schema."""
        md = report.to_markdown()
        violations = [
            f"[{h.kind}] {h.member + ': ' if h.member else ''}{h.message}"
            for h in report.hazards
        ]
        warnings = []
        recommendations = [default_recommendation]
        scores = []
        for m in report.members:
            if m.constitutional_score is not None:
                scores.append(m.constitutional_score)
            for issue in m.issues:
                entry = f"{m.name}: {issue.message}"
                if issue.severity == "CRITICAL":
                    violations.append(entry)
                elif issue.severity == "WARNING":
                    warnings.append(entry)
                if issue.suggested_fix:
                    recommendations.append(f"{m.name}: {issue.suggested_fix}")
        alignment_score = 0 if (report.hazards or violations) else (min(scores) if scores else 100)
        return {
            "name": name,
            "category": category,
            "alignment_score": alignment_score,
            "adaptability_score": 100 if report.is_safe else 0,
            "target_type": target_type,
            "is_archive": target_type == "archive",
            "is_directory": target_type == "directory",
            "violations": violations,
            "warnings": warnings,
            "recommendations": recommendations,
            "redundancies": [],
            "original_content": md,
            "content_sha256": hashlib.sha256(md.encode("utf-8")).hexdigest(),
            "sanitized_content": md,
            "is_admissible": report.is_safe,
        }

    def _inspect_zip_archive(self, archive_path: Path) -> Dict[str, Any]:
        """Runs read-only ZIP inspection via porter.archive.inspect_zip."""
        report = inspect_zip(archive_path, harness_root=self.target_dir)
        return self._format_bundle_report(
            report,
            name=archive_path.stem,
            category="ZIP Archive",
            target_type="archive",
            default_recommendation="Archives are read-only evidence (GEMINI.md Rule 16); never unpack or stage blindly.",
        )

    def _inspect_directory_bundle(self, dir_path: Path) -> Dict[str, Any]:
        """Runs read-only skill-bundle directory inspection via porter.skill_audit.inspect_directory."""
        report = inspect_directory(dir_path, harness_root=self.target_dir)
        return self._format_bundle_report(
            report,
            name=dir_path.name,
            category="Skill Directory Bundle",
            target_type="directory",
            default_recommendation="Skill directories are inspected as read-only evidence (GEMINI.md Rule 16); never auto-stage directories into rules/.",
        )

    @staticmethod
    def _is_zip_source(source_path_or_url: str) -> bool:
        import urllib.parse

        if source_path_or_url.startswith(("http://", "https://")):
            return urllib.parse.urlparse(source_path_or_url).path.lower().endswith(".zip")
        return source_path_or_url.lower().endswith(".zip")

    def inspect_source(self, source_path_or_url: str) -> Dict[str, Any]:
        """Loads and inspects an external file path, local skill directory, local ZIP archive, or URL with strict SSRF protection."""
        import stat
        import urllib.parse
        from porter.mcp_audit import MAX_CONFIG_BYTES
        from porter.net import safe_fetch_url

        raw_content = ""
        source_name = "external_rule"
        source_id: Optional[str] = None
        is_zip = self._is_zip_source(source_path_or_url)

        if source_path_or_url.startswith(("http://", "https://")):
            if is_zip:
                raise ValueError(
                    "Remote ZIP archives are not fetched over HTTP(S). "
                    "Download the archive and inspect the local file."
                )
            parsed = urllib.parse.urlparse(source_path_or_url)
            raw_content = safe_fetch_url(source_path_or_url, user_agent=f"PlumbGuard/{PORTER_VERSION}")
            source_name = Path(parsed.path).name or "remote_rule"
            source_id = parsed.path or source_name
        else:
            raw_p = Path(source_path_or_url)
            try:
                lst = os.lstat(raw_p)
            except FileNotFoundError as exc:
                raise FileNotFoundError(f"Source file not found: {source_path_or_url}") from exc
            except OSError:
                raise
            if stat.S_ISDIR(lst.st_mode) or (stat.S_ISLNK(lst.st_mode) and raw_p.is_dir()):
                return self._inspect_directory_bundle(raw_p)
            p = raw_p.resolve()
            if not p.exists():
                raise FileNotFoundError(f"Source file not found: {source_path_or_url}")
            if is_zip or p.suffix.lower() == ".zip":
                if not p.is_file():
                    raise FileNotFoundError(f"Source file not found: {source_path_or_url}")
                return self._inspect_zip_archive(p)
            flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
            fd = os.open(p, flags)
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    raise FileNotFoundError(f"Source path is not a regular file: {source_path_or_url}")
            except BaseException:
                os.close(fd)
                raise
            with os.fdopen(fd, "rb") as f:
                raw_bytes = f.read(MAX_CONFIG_BYTES + 1)
            if len(raw_bytes) > MAX_CONFIG_BYTES:
                raise ValueError(f"Source file exceeds {MAX_CONFIG_BYTES}-byte inspection cap: {source_path_or_url}")
            if b"\x00" in raw_bytes:
                raise ValueError(f"Source file contains embedded NUL bytes (binary content rejected): {source_path_or_url}")
            try:
                raw_content = raw_bytes.decode("utf-8", errors="strict")
            except UnicodeDecodeError as exc:
                raise ValueError(f"Source file is not valid UTF-8: {exc}") from exc
            source_name = p.stem
            source_id = str(p)

        return self.inspect_content(raw_content, name=source_name, source_identifier=source_id)

    def stage_and_ingest(
        self,
        source_path_or_url: str,
        target_name: Optional[str] = None,
        force: bool = False,
        expected_sha256: Optional[str] = None,
    ) -> Tuple[bool, str]:
        """
        Executes the Staging & Ingestion Gate:
        1. Re-inspects the source and checks it matches the reviewed content hash.
        2. Refuses ZIP archives and local skill directories (GEMINI.md Rule 16: inspected as read-only evidence, never extracted or auto-staged).
        3. Synthesizes valid YAML frontmatter via dump_frontmatter when absent.
        4. Takes an automatic pre-ingestion snapshot.
        5. Unlocks the governance scope (only if it is locked).
        6. Writes the sanitized rule into skills/, agents/ or rules/ (never through a symlink).
        7. Refreshes the integrity baseline.
        8. Re-locks the governance scope (always — secure default).
        """
        if self._is_zip_source(source_path_or_url):
            return (
                False,
                "Ingestion rejected: ZIP archives are read-only evidence and are never extracted or installed (GEMINI.md Rule 16).",
            )
        inspection = self.inspect_source(source_path_or_url)
        if inspection.get("is_archive") or inspection.get("target_type") == "archive":
            return (
                False,
                "Ingestion rejected: ZIP archives are read-only evidence and are never extracted or installed (GEMINI.md Rule 16).",
            )
        if inspection.get("is_directory") or inspection.get("target_type") == "directory":
            return (
                False,
                "Ingestion rejected: Skill directories are read-only evidence and cannot be auto-staged into rules/ (GEMINI.md Rule 16).",
            )
        if expected_sha256 and inspection["content_sha256"] != expected_sha256:
            return False, "Ingestion rejected: the source changed after it was reviewed. Inspect it again."
        if not inspection["is_admissible"] and not force:
            return (
                False,
                f"Ingestion rejected: Constitutional Score {inspection['alignment_score']}/100. "
                f"Violations: {'; '.join(inspection['violations'])}",
            )

        raw_name = target_name or inspection["name"]
        name = re.sub(r"[^a-zA-Z0-9_-]", "-", Path(raw_name).name).strip("-").lower() or "imported-rule"

        target_type = inspection["target_type"]
        sanitized = inspection["sanitized_content"]

        try:
            fm, body = split_frontmatter(sanitized)
        except FrontmatterError:
            fm, body = None, sanitized
        parsed_meta: Dict[str, Any] = {}
        if isinstance(fm, str):
            try:
                parsed_meta = dict(parse_frontmatter_block(fm))
            except FrontmatterError:
                parsed_meta = {}
        elif isinstance(fm, dict):
            parsed_meta = dict(fm)
        raw_desc = parsed_meta.get("description")
        default_desc = f"{name} ({target_type}) ingested via Porter."
        clean_desc = raw_desc.strip() if isinstance(raw_desc, str) and raw_desc.strip() else default_desc
        if target_type in ("subagent", "agent"):
            meta: Dict[str, Any] = {
                "name": name,
                "description": clean_desc,
                "mainAgent": False,
                "subagent": True,
                "inheritMcp": False,
                "access": "read-only",
                "tools": ["read_file"],
            }
        else:
            meta = {"name": name}
            for k, v in parsed_meta.items():
                if k not in ("name", "description", "access", "tools", "EnableWriteTools", "EnableSubagentTools"):
                    meta[k] = v
            meta["description"] = clean_desc
            if target_type == "rule":
                valid_triggers = {"always_on", "model_decision", "glob", "manual"}
                cur_trig = str(meta.get("trigger") or "").strip().lower()
                if cur_trig not in valid_triggers:
                    meta["trigger"] = "model_decision"
        header = dump_frontmatter(meta)
        sanitized = f"{header}\n{body.lstrip()}"

        if target_type == "skill":
            if name in CONSOLIDATED_SKILL_SLUGS and not force:
                return (
                    False,
                    f"Ingestion rejected: skill '{name}' overlaps a consolidated ADR-0009 / archived ADR-0014 / ADR-0021 skill slug "
                    "(use the parent skill/reference or opt-in templates/procoder.SKILL.template.md / templates/chisle.SKILL.template.md, or pass force=True to override).",
                )
            dest_dir = self.target_dir / "skills" / name
            dest_file = dest_dir / "SKILL.md"
        elif target_type in ("subagent", "agent"):
            if f"{name.lower()}.md" in RETIRED_AGENT_FILES and not force:
                if name.lower() == "research":
                    return (
                        False,
                        f"Ingestion rejected: agent '{name}' overlaps a retired ADR-0026 agent slug "
                        "(renamed to doc-research to avoid shadowing Antigravity's built-in research agent; pass force=True to override).",
                    )
                return (
                    False,
                    f"Ingestion rejected: agent '{name}' overlaps a consolidated ADR-0022 agent slug "
                    "(merged into spec-consistency-auditor; pass force=True to override).",
                )
            dest_dir = self.target_dir / "agents"
            dest_file = dest_dir / f"{name}.md"
        else:
            dest_dir = self.target_dir / "rules"
            dest_file = dest_dir / f"{name}.md"

        # Containment and symlink invariants (checked lexically on every segment BEFORE resolution)
        segments = (
            (self.target_dir, dest_dir.parent, dest_dir, dest_file)
            if dest_dir.parent != self.target_dir
            else (self.target_dir, dest_dir, dest_file)
        )
        for candidate in segments:
            if os.path.islink(candidate):
                return False, f"Refusing to write through symlink {candidate}."
            try:
                candidate.resolve().relative_to(self.target_dir.resolve())
            except ValueError:
                return False, f"Invalid destination path traversal detected for '{name}'."

        pre_report = self.integrity_monitor.verify()
        if pre_report.baseline_status != "missing" and not pre_report.is_intact:
            return (
                False,
                f"Ingestion aborted: target has pre-existing integrity drift or unreviewed changes "
                f"({pre_report.summary()}). Verify or resolve existing drift before staging new rules.",
            )

        try:
            snap_id, _ = self.snapshot_engine.create_snapshot(label=f"pre_ingest_{name}", kind="pre_ingest")
        except Exception as e:
            return False, f"Ingestion aborted: pre-ingestion snapshot failed ({e})."

        if self.locker.is_locked():
            ok, msg = self.locker.unlock()
            if not ok:
                self.locker.lock()
                return False, f"Ingestion aborted: could not unlock the target ({msg})."

        success = False
        try:
            dest_dir.mkdir(parents=True, exist_ok=True)
            flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(str(dest_file), flags, 0o644)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(sanitized)
                f.write("\n")
            file_count, _ = self.integrity_monitor.save_baseline()
            status_msg = f"Ingested '{name}' ({target_type}) -> {dest_file.name}. Baseline updated ({file_count} files). Snapshot: {snap_id}"
            success = True
        except Exception as e:
            ok, rb_msg = self.snapshot_engine.restore_snapshot(snap_id)
            status_msg = f"Ingestion error: {e}. " + (f"Rolled back to {snap_id}." if ok else f"Rollback failed: {rb_msg}")
        finally:
            relock_ok, relock_msg = self.locker.lock()
            if not relock_ok:
                if success:
                    status_msg = f"{status_msg} [WARNING: Re-lock failed: {relock_msg}]"
                    success = False
                else:
                    status_msg = f"{status_msg} [Re-lock also failed: {relock_msg}]"

        return success, status_msg
