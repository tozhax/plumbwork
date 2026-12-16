"""
guard/hooks/post_tool_use.py — Narrow PostToolUse execution & verification recorder (ADR-0029 / A1 / F-07).
Part of Plumbwork (https://github.com/tozhax/plumbwork)
Zero external dependencies: uses strictly the Python standard library.

Scoped strictly to write and shell execution tools (excluding read-only tools) so Antigravity
correlates PreToolUse -> PostToolUse -> Stop outcomes by `toolCall.id` without adding latency
to file-read/search tool calls.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from guard.paths import HOOK_LOCK_TIMEOUT, is_within

from .common import (
    WRITE_TOOL_NAMES,
    _FlightReconciliation,
    _HEX_OID_RE,
    _UNRECOVERED_FLIGHT_STATES,
    _VerificationCmdSpecs,
    _conversation_id,
    _extract_cmd_from_args_obj,
    _extract_write_targets,
    _extract_ws_flight_conversations,
    _flight_recorder_file,
    _put_bounded_lru,
    _read_ledger_checked,
    _rebuild_ws_flight_entry,
    _safe_int,
    _utc_now_iso,
    _workspaces_from_payload,
    atomic_write_json,
    file_lock,
)


class _PostToolTracker:
    """Bounded flight-recorder outcome tracker for Antigravity PostToolUse events (ADR-0029)."""

    SHELL_TOOLS = _FlightReconciliation.SHELL_TOOL_NAMES
    SOURCE_CODE_EXTS = _FlightReconciliation.SOURCE_CODE_WRITE_EXTS
    MAX_TOOL_CALLS = 64
    MAX_POST_EVENTS = 128

    @staticmethod
    def extract_tool_envelope(payload: Dict[str, Any]) -> Tuple[str, Dict[str, Any]]:
        raw_tc = payload.get("toolCall")
        if isinstance(raw_tc, dict):
            name = str(raw_tc.get("name") or "").strip().lower().rsplit(":", 1)[-1]
            args = raw_tc.get("args") if isinstance(raw_tc.get("args"), dict) else {}
            return name, args
        name = str(payload.get("tool_name") or payload.get("toolName") or "").strip().lower().rsplit(":", 1)[-1]
        raw_in = payload.get("tool_input") if "tool_input" in payload else payload.get("toolInput")
        args = raw_in if isinstance(raw_in, dict) else {}
        return name, args

    @staticmethod
    def extract_outcome(payload: Dict[str, Any]) -> Tuple[bool, bool, str]:
        """Returns `(has_error, exit_code_explicit, err_summary)`."""
        raw_err = payload.get("error")
        raw_exit = payload.get("exitCode") if payload.get("exitCode") is not None else payload.get("exit_code")
        is_err_flag = bool(payload.get("isError") or payload.get("is_error"))
        exit_explicit = isinstance(raw_exit, int) and not isinstance(raw_exit, bool)
        bad_exit = (raw_exit is not None) and (not exit_explicit or raw_exit != 0)
        err_str = raw_err.strip() if isinstance(raw_err, str) else ""
        has_err = (
            is_err_flag
            or bool(err_str)
            or (isinstance(raw_err, dict) and bool(raw_err))
            or bad_exit
        )
        if err_str:
            summary = err_str[:200]
        elif bad_exit:
            summary = f"exitCode={raw_exit}"
        elif has_err:
            summary = "error"
        else:
            summary = ""
        return has_err, exit_explicit, summary

    @staticmethod
    def resolve_verify_workspaces(
        workspaces: Sequence[Path],
        eff_cwd: Optional[Path],
    ) -> List[Path]:
        """Scopes verification outcomes strictly to the workspace matching `eff_cwd` (never cross-broadcasting)."""
        if not workspaces:
            return [eff_cwd] if eff_cwd is not None else []
        if eff_cwd is not None:
            try:
                eff_res = eff_cwd.resolve()
            except (OSError, RuntimeError, ValueError):
                eff_res = eff_cwd
            hits: List[Tuple[int, Path]] = []
            for ws in workspaces:
                try:
                    ws_res = ws.resolve()
                except (OSError, RuntimeError, ValueError):
                    ws_res = ws
                if is_within(eff_cwd, ws) or is_within(eff_res, ws_res):
                    hits.append((len(str(ws_res)), ws))
            if hits:
                hits.sort(key=lambda item: item[0], reverse=True)
                return [hits[0][1]]
            return []
        return [workspaces[0]] if len(workspaces) == 1 else []

    @classmethod
    def update_workspace_records(
        cls,
        ws_updates: Sequence[Tuple[Path, Dict[str, Any]]],
        conv_id: str,
        call_id: str,
        *,
        only_if_planned: bool = False,
    ) -> None:
        if not ws_updates:
            return
        flight_file = _flight_recorder_file()
        try:
            with file_lock(flight_file, timeout=HOOK_LOCK_TIMEOUT):
                ledger_ok, ledger = _read_ledger_checked(flight_file, quarantine=False)
                if not ledger_ok and flight_file.exists():
                    sys.stderr.write(f"[Harness PostToolUse] Refusing to clobber unreadable `{flight_file}`.\n")
                    return
                changed = False
                now_iso = _utc_now_iso()
                for ws_res, spec in ws_updates:
                    if not ws_res.is_dir():
                        continue
                    ws_key = str(ws_res)
                    convs = _extract_ws_flight_conversations(ledger.get(ws_key))
                    prev = convs.get(conv_id) if isinstance(convs.get(conv_id), dict) else {}
                    existing_calls = dict(prev.get("tool_calls")) if isinstance(prev.get("tool_calls"), dict) else {}
                    if only_if_planned and (not call_id or call_id not in existing_calls):
                        continue

                    events: List[Dict[str, Any]] = (
                        list(prev.get("post_tool_events")) if isinstance(prev.get("post_tool_events"), list) else []
                    )
                    ev_seq = _safe_int(prev.get("event_seq"), default=len(events)) + 1
                    mark_write = bool(spec.get("mark_write"))
                    mark_shell = bool(spec.get("mark_shell"))
                    rel_target = str(spec.get("target") or "")

                    if prev:
                        rec = dict(prev)
                        if mark_write:
                            rec["status"] = "in_flight"
                            if not _HEX_OID_RE.match(str(rec.get("base_head") or "")):
                                bh = _FlightReconciliation.read_git_head_oid(ws_res, timeout=2.0)
                                if bh:
                                    rec["base_head"] = bh
                    else:
                        bh = _FlightReconciliation.read_git_head_oid(ws_res, timeout=2.0) if mark_write else ""
                        rec = {
                            "workspace": ws_key,
                            "conversation_id": conv_id,
                            "status": "in_flight" if mark_write else "turn_complete",
                            "seq": 0,
                            "updated_at": now_iso,
                            "base_head": bh,
                            "pre_edit_stash": "",
                            "last_tool": str(spec.get("tool") or ""),
                            "last_target": rel_target if mark_write else "",
                            "touched_files": [],
                            "last_stop_findings_count": 0,
                        }

                    max_seq = max((_safe_int(r.get("seq"), default=0) for r in convs.values()), default=0)
                    rec["seq"] = max_seq + 1
                    rec["updated_at"] = now_iso
                    rec["event_seq"] = ev_seq
                    if mark_write:
                        rec["last_tool"] = str(spec.get("tool") or rec.get("last_tool") or "")
                        if rel_target:
                            rec["last_target"] = rel_target
                            touched = [str(x) for x in (rec.get("touched_files") or []) if isinstance(x, str) and x]
                            if rel_target not in touched:
                                touched.append(rel_target)
                            touched, overflowed = _FlightReconciliation.trim_touched_files(touched)
                            rec["touched_files"] = touched
                            if overflowed:
                                rec["touched_overflow"] = True
                        if mark_shell:
                            rec["has_shell_write"] = True

                    event_item: Dict[str, Any] = {
                        "seq": ev_seq,
                        "id": call_id,
                        "step_idx": _safe_int(spec.get("step_idx"), default=-1),
                        "tool": str(spec.get("tool") or ""),
                        "kind": str(spec.get("kind") or ""),
                        "outcome": str(spec.get("outcome") or ""),
                        "at": now_iso,
                    }
                    for opt_k in (
                        "target", "is_source_code", "ext", "ver_kind", "syntax_lang",
                        "categories", "cmd", "exit_code_explicit", "is_mutating", "error",
                    ):
                        if opt_k in spec and spec[opt_k] not in ("", None, [], ()):
                            event_item[opt_k] = spec[opt_k]
                    events.append(event_item)
                    if len(events) > cls.MAX_POST_EVENTS:
                        events = events[-cls.MAX_POST_EVENTS :]
                    rec["post_tool_events"] = events

                    if call_id:
                        tc_prev = existing_calls.get(call_id) if isinstance(existing_calls.get(call_id), dict) else {}
                        tc_entry = dict(tc_prev)
                        tc_entry.update(
                            {
                                "tool": str(spec.get("tool") or tc_prev.get("tool") or ""),
                                "kind": str(spec.get("kind") or ""),
                                "executed": True,
                                "outcome": str(spec.get("outcome") or ""),
                                "step_idx": _safe_int(spec.get("step_idx"), default=-1),
                                "completed_at": now_iso,
                                "seq": ev_seq,
                            }
                        )
                        if rel_target:
                            tc_entry["target"] = rel_target
                        for opt_k in ("ver_kind", "syntax_lang", "categories", "cmd", "exit_code_explicit", "error"):
                            if opt_k in spec and spec[opt_k] not in ("", None, [], ()):
                                tc_entry[opt_k] = spec[opt_k]
                        _put_bounded_lru(existing_calls, call_id, tc_entry, max_entries=cls.MAX_TOOL_CALLS)
                        rec["tool_calls"] = existing_calls

                    convs[conv_id] = rec
                    primary_c = conv_id
                    if not mark_write and str(rec.get("status") or "") not in ("in_flight", *_UNRECOVERED_FLIGHT_STATES):
                        best_sib = ""
                        best_seq = -1
                        for s_cid, s_rec in convs.items():
                            if s_cid == conv_id or not isinstance(s_rec, dict):
                                continue
                            s_st = str(s_rec.get("status") or "")
                            if s_st == "in_flight" or s_st in _UNRECOVERED_FLIGHT_STATES:
                                s_seq = _safe_int(s_rec.get("seq"), default=0)
                                if s_seq >= best_seq:
                                    best_seq = s_seq
                                    best_sib = s_cid
                        if best_sib:
                            primary_c = best_sib
                    _put_bounded_lru(
                        ledger,
                        ws_key,
                        _rebuild_ws_flight_entry(ws_key, convs, primary_conv=primary_c),
                        max_entries=50,
                    )
                    changed = True

                if changed:
                    atomic_write_json(flight_file, ledger)
        except (OSError, RuntimeError, TimeoutError) as exc:
            sys.stderr.write(f"[Harness PostToolUse] Failed updating `{flight_file}` ({type(exc).__name__}): {exc}\n")


def handle_post_tool_use(payload: Dict[str, Any]) -> Dict[str, Any]:
    """
    Narrow PostToolUse handler (ADR-0029 / A1 / F-07).
    Records actual execution and verification outcomes for write and shell tools keyed by
    `toolCall.id` and always returns `{}` per Antigravity's strict PostToolUse protojson contract.
    """
    if not isinstance(payload, dict):
        return {}
    tool_name, args = _PostToolTracker.extract_tool_envelope(payload)
    if not tool_name:
        return {}
    is_write = tool_name in WRITE_TOOL_NAMES
    is_shell = tool_name in _PostToolTracker.SHELL_TOOLS
    if not is_write and not is_shell:
        return {}

    workspaces = _workspaces_from_payload(payload)
    workspace = workspaces[0] if workspaces else None
    eff_cwd = _FlightReconciliation.resolve_payload_cwd(payload, args, workspace)
    conv_id = _conversation_id(payload)
    call_id = _FlightReconciliation.extract_tool_call_id(payload)
    step_idx = _safe_int(
        payload.get("stepIdx") if payload.get("stepIdx") is not None else payload.get("step_idx"),
        default=-1,
    )
    has_err, exit_explicit, err_summary = _PostToolTracker.extract_outcome(payload)

    if is_write:
        targets = _extract_write_targets(args, unwrap_json=True)
        ws_updates: List[Tuple[Path, Dict[str, Any]]] = []
        for tgt in targets:
            ws_res, rel = _FlightReconciliation.resolve_workspace_target(tgt, workspaces, eff_cwd or workspace)
            if ws_res is None or not rel:
                continue
            ext = Path(rel).suffix.lower()
            ws_updates.append(
                (
                    ws_res,
                    {
                        "tool": tool_name,
                        "kind": "write",
                        "outcome": "error" if has_err else "ok",
                        "target": rel,
                        "is_source_code": ext in _PostToolTracker.SOURCE_CODE_EXTS,
                        "ext": ext,
                        "step_idx": step_idx,
                        "error": err_summary,
                        "mark_write": not has_err,
                        "mark_shell": False,
                    },
                )
            )
        _PostToolTracker.update_workspace_records(ws_updates, conv_id, call_id)
        return {}

    # Shell execution tool
    if tool_name == "manage_task":
        action = str(args.get("Action") or args.get("action") or "").strip().lower()
        if action != "send_input":
            return {}
        cmd = str(args.get("Input") if args.get("Input") is not None else (args.get("input") or "")).strip()
    elif tool_name == "send_command_input":
        cmd = str(
            args.get("Input")
            if args.get("Input") is not None
            else (args.get("input") if args.get("input") is not None else _extract_cmd_from_args_obj(args))
        ).strip()
    else:
        cmd = _extract_cmd_from_args_obj(args).strip()

    if not cmd:
        return {}

    from ._shell_guard import _FlightShellClassifier, _shell_has_unquoted_mutation

    is_daemon = bool(args.get("IsDaemon") or args.get("is_daemon"))
    is_ro = _FlightShellClassifier.is_strictly_readonly(cmd, workspace=eff_cwd or workspace)
    is_mut = (not is_ro) and (
        _shell_has_unquoted_mutation(cmd, allow_readonly_js_eval=True)
        or _FlightShellClassifier.inspect_code_map_write(cmd)[0]
    )
    ver_kind, syn_lang, ver_cats = (
        ("", "", ())
        if is_mut
        else _VerificationCmdSpecs.classify_with_categories(cmd, strict_evidence=True)
    )

    if is_ro and not ver_kind:
        if not call_id or not workspaces:
            return {}
        ro_updates: List[Tuple[Path, Dict[str, Any]]] = []
        for ws in workspaces:
            try:
                ws_res = ws.resolve()
            except (OSError, RuntimeError):
                continue
            ro_updates.append(
                (
                    ws_res,
                    {
                        "tool": tool_name,
                        "kind": "readonly_shell",
                        "outcome": "error" if has_err else "ok",
                        "step_idx": step_idx,
                        "error": err_summary,
                        "mark_write": False,
                        "mark_shell": False,
                    },
                )
            )
        _PostToolTracker.update_workspace_records(ro_updates, conv_id, call_id, only_if_planned=True)
        return {}

    if ver_kind:
        target_ws = _PostToolTracker.resolve_verify_workspaces(workspaces, eff_cwd)
        if has_err:
            v_outcome = "failed"
        elif is_daemon:
            v_outcome = "background"
        elif exit_explicit:
            v_outcome = "passed"
        else:
            v_outcome = "unknown"
        ver_updates: List[Tuple[Path, Dict[str, Any]]] = []
        for ws in target_ws:
            if ws is None:
                continue
            try:
                ws_res = ws.resolve()
            except (OSError, RuntimeError):
                continue
            ver_updates.append(
                (
                    ws_res,
                    {
                        "tool": tool_name,
                        "kind": "verify",
                        "outcome": v_outcome,
                        "ver_kind": ver_kind,
                        "syntax_lang": syn_lang,
                        "categories": list(ver_cats),
                        "cmd": cmd[:120],
                        "exit_code_explicit": exit_explicit,
                        "step_idx": step_idx,
                        "error": err_summary,
                        "mark_write": False,
                        "mark_shell": False,
                    },
                )
            )
        _PostToolTracker.update_workspace_records(ver_updates, conv_id, call_id)
        return {}

    target_ws = _FlightShellClassifier.resolve_target_workspaces(cmd, workspaces, workspace, eff_cwd)
    sh_updates: List[Tuple[Path, Dict[str, Any]]] = []
    for ws in target_ws:
        if ws is None:
            continue
        try:
            ws_res = ws.resolve()
        except (OSError, RuntimeError):
            continue
        sh_updates.append(
            (
                ws_res,
                {
                    "tool": tool_name,
                    "kind": "shell_exec",
                    "outcome": "error" if has_err else "ok",
                    "target": f"<shell:{tool_name}>",
                    "is_mutating": bool(is_mut),
                    "cmd": cmd[:120],
                    "step_idx": step_idx,
                    "error": err_summary,
                    "mark_write": not has_err,
                    "mark_shell": not has_err,
                },
            )
        )
    _PostToolTracker.update_workspace_records(sh_updates, conv_id, call_id)
    return {}
