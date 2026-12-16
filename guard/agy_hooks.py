#!/usr/bin/env python3
"""guard/agy_hooks.py — Native Antigravity 2.0 Lifecycle Hooks CLI Router & PEP 562 Facade (stdlib-only; <=32 KiB, <=160 ch/line)."""

from __future__ import annotations

import json, os, re, stat, sys

FACADE_MAX_BYTES, FACADE_MAX_LINE_LENGTH = 32_768, 160
_LAZY_STDLIB_ATTRS = frozenset({"subprocess", "tomllib"})
_LAZY_PATH_ATTRS = frozenset({"Path", "SCRIPT_DIR", "REPO_ROOT"})
_PATHS_EXPORTS = frozenset({
    "HOOK_LOCK_TIMEOUT", "CorruptStateError", "atomic_write_json", "config_dir", "configured_config_dir",
    "data_dir", "file_lock", "is_within", "move_aside", "read_json", "read_json_strict", "state_dir",
})
_INIT_FILE = __file__
_SCRIPT_DIR_STR = os.path.dirname(os.path.realpath(__file__))
_REPO_ROOT_STR = _INIT_REPO_ROOT = os.path.dirname(_SCRIPT_DIR_STR)
if _REPO_ROOT_STR not in sys.path:
    sys.path.insert(0, _REPO_ROOT_STR)
if __name__ == "__main__":
    _mm = sys.modules.get("__main__")
    try:
        _direct = bool(sys.argv and sys.argv[0]) and os.path.realpath(sys.argv[0]) == os.path.realpath(__file__)
    except OSError:
        _direct = False
    if _direct and _mm is not None and _mm.__dict__ is globals():
        sys.modules.setdefault("guard.agy_hooks", _mm)

PRE_TOOL_USE_MATCHER_TOOLS: tuple[str, ...] = (
    "run_command", "bash", "execute_command", "shell", "send_command_input", "manage_task",
    "run_workflow", "invoke_subagent", "swarm", "post_message", "send_message", "define_subagent",
    "schedule", "call_mcp_tool", "mcp_.*", "write_to_file", "write_file", "replace_file_content",
    "multi_replace_file_content", "edit_file", "create_file", "write", "edit", "multiedit", "notebookedit",
)
PRE_TOOL_USE_MATCHER: str = "|".join(PRE_TOOL_USE_MATCHER_TOOLS)
POST_TOOL_USE_MATCHER_TOOLS: tuple[str, ...] = (
    "run_command", "bash", "execute_command", "shell", "send_command_input", "manage_task",
    "write_to_file", "write_file", "replace_file_content", "multi_replace_file_content",
    "edit_file", "create_file", "write", "edit", "multiedit", "notebookedit",
)
POST_TOOL_USE_MATCHER: str = "|".join(POST_TOOL_USE_MATCHER_TOOLS)

_SUBMODULE_EXPORTS: dict[str, tuple[str, ...]] = {
    "common": tuple("""CONTINUATION_WORDS MAX_CONTEXT_SIGNALS MAX_EXPLICIT_HINTS MAX_HINTS MAX_STRIKES MIN_PROMPT_CHARS REHINT_TURN_GAP WRITE_TOOL_NAMES
_AUTH_HEADING_RE _AUXILIARY_PROMPT_ROLE_RE _AUXILIARY_READONLY_ROLE_NAMES _BENIGN_STDERR_REDIR_RE _CLEAN_BUILD_PASS_RE _COMPILER_OR_TEST_CMD_VERBS
_CONV_ID_FALLBACK_RE _EMPTY_AUTH_TOKENS _EXPLICIT_CMD_TOKEN_RE _FENCE_RE _FenceStripper _FlightReconciliation _GIT_DIR_STRUCTURE_MARKERS
_HARNESS_PLUGIN_NAMES _HEX_OID_RE _HOST_FIXTURE_SECRET_KEY_SUBSTRS _HOST_FIXTURE_SECRET_VAL_RE _INLINE_CODE_RE _INLINE_TAG_CODE_RE _LazyRegex
_NONZERO_EXIT_CODE_RE _PASTED_RE _PATH_WORD_POST _PATH_WORD_PRE _PLUGIN_SKILL_TO_PACK _PY_M_BUILD_MODULES _SHELL_EXEC_TOOL_NAMES _SLASH_POST
_SLASH_PRE _STALE_IN_FLIGHT_SECONDS _SUBCMD_BUILD_RUNNERS _UNICODE_NEWLINE_RE _UNRECOVERED_FLIGHT_STATES _USER_REQUEST_TAG_RE
_VIABLE_HINT_TOKEN_RE _VerificationCmdSpecs _WRITE_TARGET_ARG_KEYS _classify_verification_command _conversation_id _extract_cmd_from_args_obj
_extract_entry_command_line _extract_latest_user_prompt _extract_normalized_auth_section _extract_user_request_prose
_extract_user_request_with_inline _extract_write_targets _extract_ws_flight_conversations _facade_attr _flight_recorder_file
_git_marker_indicates_repo _inspect_transcript_turn_state _inspect_transcript_turn_state_ex
_invokes_compiler_or_test_runner _is_auxiliary_readonly_context _is_fresh_in_flight _is_git_repo_workspace _is_harness_repo_root
_is_substantive_flight_record _iter_jsonl_tail_entries _maybe_record_host_fixture _normalize_markdown_newlines _parse_file_uri _parse_iso_utc
_prune_missing_flight_workspaces _put_bounded_lru _read_bounded_markdown _read_bounded_markdown_checked _read_ledger_checked _read_ledger_safe
_rebuild_ws_flight_entry _redact_fixture_str _resolve_transcript_path _safe_int _sanitize_host_fixture_payload _scan_transcript_turn_window
_scrub_shell_quotes_and_substitutions _strip_html_comments _strip_non_user_prose _upstream_seed_candidates _utc_now_iso _workspace_from_payload
_workspaces_from_payload""".split()),
    "pre_invocation": tuple("""ECOSYSTEM_ROUTING_HINTS SKILL_HINTS _ANY_EXPLICIT_SLUG_RE _AUDIO_VIDEO_EXTS _BENIGN_SEARCH_VERBS _BINARY_ARTIFACT_EXTS
_CAMPAIGN_ID_RE _CANVAS_RE _COMPILER_TRACE_MARKER_RE _CTX_DEFAULT_STEP_BURN _CTX_FRESH_WINDOW_BASELINE _CTX_HANDOFF_TIER1_KEY
_CTX_HANDOFF_TIER2_KEY _CTX_MAX_STEP_BURN _CTX_MIN_STEP_BURN _DISTINCTIVE_SKILL_SLUGS _ECOSYSTEM_ROUTING_HINTS_RAW _GAME_PKG_RE
_HANDOFF_COMMIT_RE _HANDOFF_COMPLETE_RE _HANDOFF_IN_PROGRESS_RE _HEAVY_WORKFLOW_PROSE_RE _HEAVY_WORKFLOW_SLASH_RE _KNOWN_INLINE_EXPLICIT_SLUGS
_KNOWN_INLINE_SLASH_ALIASES _MEDIA_ASSET_DIRS _NON_EXEC_READ_TOOLS _PASTED_AUDIT_FINDING_LINE_RE _PASTED_BLOCKQUOTE_LINE_RE _PASTED_DIFF_LINE_RE
_PASTED_REPORT_BOUNDARY_RE _PASTED_REPORT_SIGNAL_RE _PASTED_TABLE_LINE_RE _PROMPT_LIST_ITEM_RE _PredictiveHandoff _PromptIntentFilter
_QUESTION_ONLY_ACTION_VERB_RE _QUESTION_ONLY_OPENER_RE _QUESTION_ONLY_TR_CLITIC_RE _RAF_RE _RASTER_MEDIA_EXTS _READONLY_HINT_ALLOWLIST_ROUTES
_READONLY_HINT_ALLOWLIST_SKILLS _READONLY_SLASH_RE _ROUTE_EXPLICIT_SLUGS _ROUTE_HINT_BY_KEY _ROUTE_SLASH_ALIASES _RUST_BRIDGE_RE _RetroAdvisory
_SHORT_ACTION_INTENT_RE _SHORT_UNATTRIBUTED_BUILD_RE _SKILL_HINTS_RAW _SKILL_HINT_BY_NAME _SKILL_SLASH_ALIASES _SPRITE_NAME_RE _TASKS_BLOCKED_RE
_TASKS_NEXT_ROW_RE _TASKS_PARTIAL_RE _TASKS_PENDING_RE _TASKS_UNCHECKED_LINE_RE _TRACE_ERROR_MARKER_RE _TRIVIAL_MICRO_EDIT_RE _WEB_ICON_IGNORE_RE
_WS_SKIP_DIRS
_acknowledge_interrupted_flight _call_recovery_hint _collect_context_domain_and_transcript_hints _collect_invocation_skill_hints
_commit_retro_advisory_state _detect_transcript_tool_signals _detect_workspace_domain_signals _detect_workspace_recovery_hint
_effective_compaction_ceiling _estimate_next_job_cost _evaluate_predictive_handoff_advisory _evaluate_retro_advisory
_extract_explicit_inline_command_tokens _extract_mistakes_entry_digests _extract_necessary_literals _extract_planner_token_total
_has_any_explicit_slug_mention _has_explicit_route_slug_mention _has_explicit_slash_command _has_explicit_slug_mention
_inspect_transcript_context_metrics _inspect_workspace_remaining_tasks _is_harness_plugin_active _is_pure_readonly_or_question_prompt
_is_pure_search_or_diff_command _is_rea_mcp_available _load_conv_hint_state _load_model_compaction_ceilings _match_hint_pattern
_optional_plugin_skill_available _read_bounded_bytes_nofollow _read_bounded_json_nofollow _resolve_hint_skill_path _select_tiered_hints
_strip_non_active_tasks_sections _strip_pasted_review_and_quote_blocks handle_pre_invocation""".split()),
    "pre_tool_use": tuple("""COMMAND_TOOL_NAMES HIGH_RISK_MCP_TOOL_NAMES _ALLOWED_TOP_EFFORT_VALUES _BROAD_RUNTIME_DOTDIR_SEAMS _CUSTOMIZATION_BASENAMES
_CUSTOMIZATION_DIR_SEGMENTS _CUST_CMD_HARNESS_DIRS_PAT _CUST_CMD_HARNESS_SLASH_DIRS_PAT _CUST_CMD_TARGET_PAT _CUST_CMD_UNIVERSAL_TARGET_PAT
_HARNESS_SOURCE_FILES _HARNESS_SOURCE_TOP_DIRS _HIGHEST_EFFORT_SLUG_SUFFIXES _MODEL_EMBEDDED_EFFORT_RE _NON_FLAGSHIP_MODEL_TOKEN_RE
_PLUGIN_EXEC_SUFFIXES _PLUGIN_GOVERNANCE_SEGMENTS _PRO_ORCHESTRATOR_RE _PRO_TIER_TOKEN_RE _READONLY_SUBAGENT_TYPES _RUNTIME_CONFIG_SUBDIRS
_SETTINGS_EFFORT_RE _SETTINGS_KV_EFFORT_RE _SETTINGS_KV_MODEL_RE _SETTINGS_MODEL_RE _URI_SCHEME_PREFIX_RE _USER_REQUEST_BLOCK_RE
_USER_SETTINGS_BLOCK_RE _active_artifact_dir _allowed_slug_suffixes_for_effort _canonicalize_check_path _capture_git_baseline _catalog_top_model_spec
_check_customization_model_and_effort _config_root_candidates _custom_enforced_governance_roots _enrich_force_ask_response
_environments_registry_corrupt _evaluate_customization_model_and_effort _expand_highest_effort_slug_aliases _extract_transcript_model_and_effort
_extract_transcript_model_setting _find_harness_repo_root _format_force_ask_reason _governance_roots _handle_pre_tool_use_core _has_linked_git_file
_infer_effort_from_model_label _inspect_workflow_script _is_model_placeholder _is_path_strictly_within_dir _is_plugin_governance_path
_is_pro_orchestrator_slug _is_readonly_subagent _is_runtime_config_subdir _normalize_effort_value _normalize_model_slug _normalize_shell_paths
_payload_cwd _record_flight_pre_write _seed_placeholder_diagnostic _state_root_candidates _targets_customization_structure _targets_governance_dir
_text_targets_customization _workspace_for_target _workspaces_in_harness_scope handle_pre_tool_use""".split()),
    "_shell_guard": tuple("""_ANY_PYTHON_INLINE_OR_HEREDOC_RE _BACKTICK_SPAN_RE _BENIGN_FD_NULL_AT_BARE_RE _BENIGN_FD_NULL_AT_SEP_RE _CALL_ONLY_PY_NAMES
_CD_SEG_RE _CMD_WRAPPER_PREFIX _C_FLAG_LAUNCH_WRAPPERS _DANGEROUS_PY_ENV_RE _DELEGATION_GUARD_ADMIN_RE _DELEGATION_INSTALL_EXEC_RE
_DESTRUCTIVE_CMD_PATTERNS _EXACT_NPM_VER_RE _EXACT_PY_PIN_RE _EXEC_CALL_ARGV_RE _FIND_EXEC_EXTRACT_RE _FORBIDDEN_INLINE_PY_ATTRS
_FlightShellClassifier _GIT_GLOBAL_OPTS _GIT_HOOK_BYPASS_RE _GIT_OPT_ARG _GUARD_ADMIN_BODY _GUARD_ADMIN_RE _GUARD_API_TOKEN_PAT _GUARD_INLINE_PY_RE
_HARNESS_CHECKOUT_GATE_ENTRIES _HEREDOC_PY_HEADER_RE _INLINE_DIR_FLAG_RE _INSTALL_PY_RE _INTERP_SCRIPT_SEG_RE _JsEvalInspector _NON_PYTHON_INTERP_RE
_NON_SHELL_C_FLAG_OWNERS _NPX_SEGMENT_RE _PATHLIB_CLASS_NAMES _PEP263_ENCODING_RE _PIPE_TO_SH_EXTRACT_RE _PURE_READONLY_PY_MODULES _PY_INTERP_OPTS
_PY_MODULE_SCRIPT_RUNNERS _QUOTED_ARG_TOKEN_RE _QUOTED_ITEM_RE _QUOTED_SPAN_RE _READONLY_PY_MODULE_ATTRS _READONLY_PY_M_MODULES
_REMOTE_INTERPRETER_PAT _RM_OR_MV_SEGMENT_RE _SAFE_ENVIRON_READ_METHODS _SAFE_PY_CLI_OPT_RE _SAFE_READONLY_OBJECT_METHODS _SAFE_READONLY_PY_BUILTINS
_SCRIPT_C_EXTRACT_RE _SHELL_C_EXTRACT_RE _SHELL_DOTDOT_TOKEN_RE _SHELL_MUTATION_INDICATOR_RE _SHELL_PUNCT_CHARS _SHELL_VERB_SKIP_NAMES
_SIMPLE_VAR_ASSIGN_RE _SINGLE_WRAPPER_PAT _STR_ARGV_TOKEN_RE _STR_LIST_SEQ_RE _SUBPARSER_OPTS _ShellLex _SkillAndCredShellGuard
_TERMINAL_INJECTION_RE _TERMINAL_MUX_SEGMENT_RE _WORKFLOW_ARCHIVE_READONLY_MODE_RE _WORKFLOW_INSTALL_EXEC_BODY _WORKFLOW_INSTALL_EXEC_RE
_WORKFLOW_MAX_ARG_DEPTH _WORKFLOW_MAX_BYTES _WORKFLOW_MAX_FOLDED_LEN _WORKFLOW_READONLY_MODE_RE _WRAPPER_VAL_FLAGS _blank_quoted_spans
_check_pep263_cookie _cmd_input_buffer_key _collect_workflow_arg_strings _command_mutates_customization_in_cwd
_command_mutates_customization_structure _command_mutates_governance _command_mutates_governance_in_cwd _compiled_cfg_subdir_patterns
_compiled_governance_root_patterns _compiled_state_staging_pattern _compute_trailing_cmd_buffer _detect_harness_plugin_cli_mutation
_detect_out_of_workspace_rm_or_mv _detect_plugin_directory_drop _detect_unpinned_package_exec _eval_workflow_path_expr _eval_workflow_str_expr
_expand_simple_shell_vars _extract_c_flag_payloads _extract_code_map_trace_target _extract_dollar_paren_payloads _extract_indirect_exec_payloads
_extract_shell_c_payloads _extract_shell_path_tokens _extract_workflow_sources _extract_workflow_sources_ex _handle_command_pre_tool_use
_handle_workflow_pre_tool_use _has_unclosed_shell_quote _inspect_external_script_command _is_pinned_npm_spec _is_pinned_py_spec
_is_pure_readonly_python_snippet _is_readonly_open_call _iter_shell_segments_with_cwd _join_shell_line_continuations _load_cmd_input_prefix
_mask_quoted_operators _normalize_governance_globs _python_ast_targets_governance _resolve_shell_dir_token _save_cmd_input_prefix
_scrub_verified_readonly_python_invocations _segment_has_unquoted_redirection_or_subst _shell_has_unquoted_mutation _shell_targets_tasks_md
_strip_benign_fd_null_redirections _strip_unquoted_shell_comments _try_extract_standalone_py_c _unescape_dq_payload _unescape_safe_dq_py
_unquote_single_tokens _unwrap_shell_command_tokens""".split()),
    "_swarm_guard": tuple("""_DELEGATION_MUTATION_VERB_RE _DELEGATION_PATH_TOKEN_RE _SWARM_CHANNEL_MENTION_RE _SWARM_MENTION_RE _SWARM_MUTATION_KEYS
_SWARM_SCOPE_TTL_SECONDS _apply_swarm_entry_mutation _batch_update_swarm_workers_ledger _check_delegated_model_gate _extract_swarm_tokens _flatten_swarm_text
_handle_define_subagent_pre_tool_use _handle_invoke_subagent_pre_tool_use _handle_post_message_pre_tool_use _handle_schedule_pre_tool_use
_handle_send_message_pre_tool_use _handle_swarm_pre_tool_use _inspect_delegation_rule12_text _is_tracked_swarm_cust_worker _merge_swarm_entries
_normalize_swarm_token _persist_post_message_cust_mentions _read_swarm_workers_ledger _record_swarm_cust_worker _swarm_entry_has_cust
_swarm_ledger_context _swarm_scope_key _swarm_targets_customization _swarm_workers_file _text_mutates_governance_path _transcript_subagent_is_downgraded
_update_swarm_workers_ledger _worker_matches_downgraded""".split()),
    "_mcp_guard": tuple("""_MCP_DEBUGGER_ESCAPE_RE _MCP_MUTATING_TOOL_HINT_RE _MCP_PATH_ARG_KEYS_LOWER _READONLY_MCP_ALLOWLIST
_collect_mcp_strings _extract_mcp_target_paths _inspect_mcp_tool_call _normalize_mcp_path_value""".split()),
    "_write_guard": tuple("""_EDIT_REPLACEMENT_KEYS _EDIT_TARGET_KEYS _HANDOFF_ANY_STATUS_RE _HANDOFF_COMPLETE_STATUS_RE _auth_sections_differ
_check_worktree_paths_clean_for_reset _extract_edit_pair _handoff_file_allows_stale_reset _inspect_agent_config_write _is_safe_stale_auth_reset
_old_auth_has_only_parsed_entries _resolve_tasks_md_state _simulate_tasks_write_candidates _summarize_authorized_test_mutation_diff
_write_mutates_authorized_test_section""".split()),
    "_workflow_ast": tuple("""_ALLOWED_STDLIB_WORKFLOW_MODULES _FORBIDDEN_ASYNCIO_EXEC_NAMES _FORBIDDEN_CALLABLE_BUILTINS _FORBIDDEN_CHILD_PROC_MODULES
_FORBIDDEN_DIRECT_FS_ATTRS _FORBIDDEN_DUNDER_NAMES _FORBIDDEN_EXEC_ATTRS _FORBIDDEN_FRAME_ATTRS _FORBIDDEN_OS_EXEC_NAMES _FORBIDDEN_OS_FS_NAMES
_FORBIDDEN_REEXPORT_ATTRS _FORBIDDEN_REFLECTIVE_ATTRS _FORBIDDEN_SYS_ATTRS _FORBIDDEN_WORKFLOW_MODULES _NON_ALIASABLE_FS_ATTRS
_NON_ALIASABLE_WORKFLOW_NAMES _PROTECTED_HOST_PRIMITIVES _SAFE_WORKFLOW_BUILTINS _SAFE_WORKFLOW_HOST_CALLABLES _STDLIB_MODULES
_UNCONDITIONAL_FORBIDDEN_SYS_ATTRS _eval_workflow_const_value _extract_partial_text_and_dynamic""".split()),
    "post_tool_use": ("_PostToolTracker", "handle_post_tool_use"),
    "stop_gate": tuple("""_ACTIVE_TEST_ASSERT_RE _ANSI_OSC_CTRL_RE _CLOCK_INJECTION_RE _CODE_EXTS_FOR_STALE_NEG _COMMENT_ADDED_LINE_RE
_INSCOPE_UNTRACKED_CODE_EXTS _ISO_TIMEBOMB_RE _LIVE_CLOCK_CALL_RE _MD_LINK_RE _NEW_FILE_CAPABILITY_SKIP_RE _NON_GIT_MAX_FILE_BYTES
_NON_GIT_MAX_TOUCHED_FILES _NON_GIT_SCAN_EXTS _NON_GIT_WALK_SKIP_DIRS _NON_NORMAL_STOP_REASONS _PLACEHOLDER_LINK_RE _PY_TEST_DEF_RE
_RECONCILE_BUDGET_SECONDS _RELAXED_JS_RE
_RELAXED_PY_CMP_RE _RELAXED_PY_TRUTHY_RE _RELAXED_UNITTEST_RE _SCANNER_EXEMPT_SUFFIXES _STOP_GATE_BUDGET_SECONDS _STOP_GATE_UI_FINDING_MAX_BYTES
_STOP_GATE_UI_MAX_FINDINGS_PER_FILE _STRICT_JS_EQ_RE _STRICT_PY_EQ_RE _STRICT_READONLY_TOOL_NAMES _STRICT_UNITTEST_EQ_RE _STRING_LIT_RE
_STRUCTURED_VALIDATE_EXTS _StopQualityRules _TAUTOLOGY_JS_RE _TAUTOLOGY_PY_RE _TEST_RUNNER_SNIFF_RE _TEST_SKIP_RE _UI_SLOP_EXTENSIONS _UI_SLOP_SCANNER_LOADED
_UI_SLOP_SCANNER_MOD _UNTRACKED_MAX_BYTES _UNTRACKED_MAX_FILES _audit_stop_strike _authorized_test_modification_text _clear_stop_strikes
_collect_workspace_diff _collect_workspace_diff_status _collect_workspace_diff_status_ex _committed_untouched_test_paths
_compute_workspace_excluded_test_paths _conversation_has_recorded_writes _conversation_write_provenance _extract_diff_paths
_extract_latest_assistant_message _extract_relaxed_assert_subject _extract_strict_assert_subject _filter_diff_excluding_paths
_finding_structural_key _format_ui_slop_finding _has_authorized_test_modifications _inspect_markdown_added_links _inspect_non_git_touched_files
_is_deferrable_question _is_exempt_harness_scanner_path _is_git_unborn_head _is_test_path _load_ui_slop_scanner _normalize_assert_subject
_notify_stop_circuit_breaker _pre_existing_dirty_test_paths _record_flight_stop _resolve_session_flight_base_head _sanitize_operator_text
_scan_stale_negative_assertions _scan_ui_slop_blocking_findings _session_flight_base_head _should_use_session_base_head
_transcript_proves_readonly_turn _ui_slop_finding_identity _unquote_git_diff_path _verify_all_workspaces_test_boundary
_verify_workspace_test_boundary handle_stop inspect_git_diff validate_structured_content validate_ui_slop_content""".split()),
}
_SYMBOL_TO_SUBMODULE: dict[str, str] = {s: m for m, syms in _SUBMODULE_EXPORTS.items() for s in syms}
_SYNTHETIC_PKG_NAME = f"_agy_hooks_pkg_{os.urandom(6).hex()}"


class _HookBootstrapError(RuntimeError):
    pass


def _needs_synthetic_hooks_package() -> bool:
    reg = sys.modules.get("guard.agy_hooks")
    if reg is None or reg.__dict__ is not globals():
        return True
    if getattr(sys, "frozen", False) and not os.path.isfile(os.path.join(_SCRIPT_DIR_STR, "hooks", "__init__.py")):
        return False
    guard_paths = getattr(sys.modules.get("guard"), "__path__", None)
    return guard_paths is not None and not any(os.path.realpath(str(p)) == _SCRIPT_DIR_STR for p in guard_paths)


def _ensure_hooks_package() -> tuple[str, object]:
    import importlib

    if not _needs_synthetic_hooks_package():
        return "guard.hooks", importlib.import_module("guard.hooks")
    pkg_mod = sys.modules.get(_SYNTHETIC_PKG_NAME)
    if pkg_mod is None:
        import importlib.util

        hooks_dir = os.path.join(_SCRIPT_DIR_STR, "hooks")
        init_py = os.path.join(hooks_dir, "__init__.py")
        spec = importlib.util.spec_from_file_location(_SYNTHETIC_PKG_NAME, init_py, submodule_search_locations=[hooks_dir])
        if spec is None or spec.loader is None:
            raise ImportError(f"Cannot load hooks package from {init_py}")
        pkg_mod = importlib.util.module_from_spec(spec)
        sys.modules[_SYNTHETIC_PKG_NAME] = pkg_mod
        try:
            spec.loader.exec_module(pkg_mod)
        except BaseException:
            sys.modules.pop(_SYNTHETIC_PKG_NAME, None)
            raise
    return _SYNTHETIC_PKG_NAME, pkg_mod


def _load_submodule(submod: str) -> tuple[str, object, object]:
    import importlib

    pkg_prefix, pkg_mod = _ensure_hooks_package()
    return pkg_prefix, pkg_mod, importlib.import_module(f"{pkg_prefix}.{submod}")


def _resolve_attr(name: str) -> object:
    g = globals()
    return g[name] if name in g else __getattr__(name)


class _GlobalsProxy:
    _globals = globals()

    def __getattr__(self, name: str) -> object:
        return _resolve_attr(name)


_FACADE_PROXY = _GlobalsProxy()


def _call_with_facade(pkg_mod: object, fn: object, *args: object, **kwargs: object) -> object:
    tok = pkg_mod._ACTIVE_FACADE.set(_FACADE_PROXY)
    try:
        return fn(*args, **kwargs)
    finally:
        pkg_mod._ACTIVE_FACADE.reset(tok)


def _bind_facade_callable(pkg_mod: object, val: object) -> object:
    import functools, inspect

    if inspect.isgeneratorfunction(val):
        @functools.wraps(val)
        def _bound_gen(*args: object, **kwargs: object) -> object:
            gen = _call_with_facade(pkg_mod, val, *args, **kwargs)
            try:
                while True:
                    try:
                        yield _call_with_facade(pkg_mod, next, gen)
                    except StopIteration as stop:
                        return stop.value
            finally:
                _call_with_facade(pkg_mod, gen.close)
        return _bound_gen

    @functools.wraps(val)
    def _bound_callable(*args: object, **kwargs: object) -> object:
        return _call_with_facade(pkg_mod, val, *args, **kwargs)
    return _bound_callable


def __getattr__(name: str) -> object:
    if name in _LAZY_PATH_ATTRS:
        from pathlib import Path as _Path

        val_p: object = _Path if name == "Path" else _Path(_SCRIPT_DIR_STR if name == "SCRIPT_DIR" else _REPO_ROOT_STR)
        globals()[name] = val_p
        return val_p
    if name in _PATHS_EXPORTS:
        import importlib

        val_gp = getattr(importlib.import_module("guard.paths"), name)
        globals()[name] = val_gp
        return val_gp
    if name == "subprocess":
        import importlib

        mod: object = importlib.import_module("subprocess")
        globals()["subprocess"] = mod
        return mod
    if name == "tomllib":
        import importlib

        try:
            mod = importlib.import_module("tomllib")
        except ImportError:  # pragma: no cover
            mod = None
        globals()["tomllib"] = mod
        return mod
    submod = _SYMBOL_TO_SUBMODULE.get(name)
    if submod is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    pkg_prefix, pkg_mod, mod_obj = _load_submodule(submod)
    val = getattr(mod_obj, name)
    return _bind_facade_callable(pkg_mod, val) if (pkg_prefix != "guard.hooks" and callable(val) and not isinstance(val, type)) else val


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(_SYMBOL_TO_SUBMODULE) | _LAZY_STDLIB_ATTRS | _LAZY_PATH_ATTRS | _PATHS_EXPORTS)


def _is_pre_tool_use_event(event: str) -> bool:
    return event.strip().lower().replace("_", "-") in ("pre-tool-use", "pretooluse")


def _is_stop_event(event: str) -> bool:
    return event.strip().lower().replace("_", "-") == "stop"


def _resolve_handler(name: str) -> object:
    try:
        return _resolve_attr(name)
    except (ImportError, SyntaxError) as exc:
        raise _HookBootstrapError(f"{type(exc).__name__}: {exc}") from exc


def _is_fast_pre_invocation_noop(payload: dict[str, object]) -> bool:
    if not isinstance(payload, dict):
        return False
    inv_raw = payload.get("invocationNum") if payload.get("invocationNum") is not None else payload.get("invocation_num")
    if inv_raw is None or isinstance(inv_raw, bool):
        return False
    try:
        if int(inv_raw) <= 1:
            return False
    except (TypeError, ValueError):
        return False
    raw_tx = payload.get("transcriptPath") or payload.get("transcript_path")
    if isinstance(raw_tx, str) and raw_tx.strip():
        tx_path = os.path.expanduser(raw_tx.strip())
    else:
        cid = str(payload.get("conversationId") or payload.get("conversation_id") or "").strip()
        if not cid or cid in ("default", ".", "..") or ".." in cid or not re.match(r"^[A-Za-z0-9._-]{1,128}$", cid):
            return False
        tx_path = os.path.join(os.path.expanduser("~"), ".gemini", "antigravity", "brain", cid, ".system_generated", "logs", "transcript.jsonl")
    if os.path.basename(tx_path) == "transcript.jsonl":
        sib = os.path.join(os.path.dirname(tx_path), "transcript_full.jsonl")
        try:
            sf = os.lstat(sib)
            if not stat.S_ISLNK(sf.st_mode) and stat.S_ISREG(sf.st_mode) and sf.st_size > 0:
                try:
                    sc = os.lstat(tx_path)
                    if sf.st_size >= sc.st_size and sf.st_mtime >= sc.st_mtime:
                        tx_path = sib
                except OSError:
                    tx_path = sib
        except OSError:
            pass
    try:
        lst = os.lstat(tx_path)
        if stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode) or not (0 < lst.st_size <= 2 * 1024 * 1024):
            return False
        st_size, read_sz = lst.st_size, min(lst.st_size, 65536)
        with open(tx_path, "rb") as fh:
            if st_size > read_sz:
                fh.seek(st_size - read_sz)
            tail = fh.read(read_sz)
    except OSError:
        return False
    cut = max((m.start() for m in re.finditer(rb'"(?:type|source)"\s*:\s*"(?:USER_INPUT|USER_EXPLICIT)"', tail, re.I)), default=-1)
    if st_size > read_sz and cut < 0:
        if b"\n" not in tail.rstrip(b"\r\n") or not re.search(rb'"type"\s*:\s*"(?:PLANNER_RESPONSE|TOOL_|ASSISTANT|SYSTEM|CHECKPOINT)', tail, re.I):
            return False
    if cut >= 0:
        after_u = tail[cut:].split(b"\n", 1)
        if len(after_u) < 2 or not after_u[1].strip():
            return False
    sl = (tail[cut:] if cut >= 0 else tail).lower()
    if any(t in sl for t in (b"error", b"fail", b"traceback", b"\\u")) or re.search(rb"command\s+exited\s+with\s+code\s+[1-9]", sl):
        return False
    ck_pos = max((m.start() for m in re.finditer(rb'"type"\s*:\s*"CHECKPOINT"', tail, re.I)), default=-1)
    post_ck = tail[ck_pos:] if ck_pos >= 0 else tail
    lines = post_ck.splitlines()[1:] if (st_size > read_sz and ck_pos < 0) else post_ck.splitlines()
    p_mod = next((pv.strip().lower() for pk in ("modelName", "model_name", "model")
                  if isinstance((pv := payload.get(pk)), str) and pv.strip() and pv.strip().lower() != "auto"), "")
    saw_tok = False
    for raw_ln in reversed(lines):
        if b"planner_response" not in raw_ln.lower():
            continue
        try:
            ent = json.loads(raw_ln.decode("utf-8", errors="replace"))
        except ValueError:
            continue
        if not isinstance(ent, dict) or str(ent.get("type", "")).upper() != "PLANNER_RESPONSE":
            continue
        if str(ent.get("status", "")).upper() in ("ERROR", "FAILED", "CANCELLED", "CANCELED"):
            continue
        u = ent.get("usage") if isinstance(ent.get("usage"), dict) else {}

        def _tok(ks: tuple[str, ...]) -> int:
            for d in (ent, u):
                for k in ks:
                    v = d.get(k)
                    if v is not None and not isinstance(v, bool):
                        try:
                            if (n := int(v)) > 0:
                                return n
                        except (TypeError, ValueError):
                            pass
            return 0

        ti = _tok(("input_tokens", "inputTokens"))
        inc = not ti and bool(ti := _tok(("prompt_tokens", "promptTokens")))
        tc = _tok(("cache_read_tokens", "cacheReadTokens", "cache_read_input_tokens"))
        tk = _tok(("cache_creation_input_tokens", "cacheCreationTokens"))
        if (tot := (max(ti, tc) + tk) if inc else (ti + tc + tk)) > 0:
            saw_tok = True
            mu = p_mod or str(ent.get("model") or ent.get("modelName") or ent.get("model_name") or "").strip().lower()
            if tot >= (340_000 if (re.search(r"\bgemini[- _]?[34]\b", mu) and "placeholder" not in mu) else 90_000):
                return False
            break
    return not (not saw_tok and ck_pos < 0 and b"planner_response" in post_ck.lower())


def dispatch_hook(event: str, payload: dict[str, object]) -> dict[str, object]:
    if os.environ.get("AGY_RECORD_HOST_FIXTURES", "").strip() in ("1", "true", "yes"):
        _resolve_handler("_maybe_record_host_fixture")(event, payload)
    norm = event.strip().lower().replace("_", "-")
    if norm in ("pre-invocation", "preinvocation"):
        if "handle_pre_invocation" not in globals() and _is_fast_pre_invocation_noop(payload):
            return {}
        return _resolve_handler("handle_pre_invocation")(payload)
    if norm in ("pre-tool-use", "pretooluse"):
        return _resolve_handler("handle_pre_tool_use")(payload)
    if norm in ("post-tool-use", "posttooluse"):
        return _resolve_handler("handle_post_tool_use")(payload)
    if norm in ("stop",):
        return _resolve_handler("handle_stop")(payload)
    return {}


_RAW_HOOK_EVENT_RE = re.compile(r'"hookEventName"\s*:\s*"([^"]+)"')
_PTU_TAG, _STOP_TAG = "[Harness PreToolUse Gate]", "[Harness Stop Gate]"


def _report_stop_err(payload: dict[str, object], exc: Exception) -> None:
    conv = str(payload.get("conversationId") or payload.get("conversation_id") or "default")[:64]
    et, em = type(exc).__name__, str(exc)[:200]
    try:
        from guard.audit_log import warn as _aw

        _aw("stop.internal_error", conv_id=conv, error_type=et, error=em)
    except Exception:
        pass
    try:
        from guard.notifier import GuardNotifier, NotificationSeverity

        GuardNotifier().notify(title="Stop Gate Internal Error", message=f"Stop verification failed ({et}): {em}",
                               severity=NotificationSeverity.WARNING, key=f"stop_err:{conv}:{et}", record_audit=False)
    except Exception:
        pass


def main(argv: list[str] | tuple[str, ...] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if len(raw_argv) <= 1 and (not raw_argv or not raw_argv[0].startswith("-")):
        arg_event = raw_argv[0] if raw_argv else ""
    else:
        import argparse

        p = argparse.ArgumentParser(prog="agy_hooks.py", description="Native Antigravity 2.0 lifecycle hooks for Plumbwork.")
        p.add_argument("event", nargs="?", default="", help="Hook event: pre-invocation, pre-tool-use, post-tool-use, or stop.")
        arg_event = p.parse_args(raw_argv).event

    stdin_invalid, raw = False, ""
    try:
        raw = sys.stdin.read().strip()
        parsed = json.loads(raw) if raw else None
        stdin_invalid = not isinstance(parsed, dict)
        payload: dict[str, object] = parsed if isinstance(parsed, dict) else {}
    except Exception:
        stdin_invalid, payload = True, {}

    event = arg_event or str(payload.get("hookEventName") or "")
    if stdin_invalid and not event and raw:
        m_ev = _RAW_HOOK_EVENT_RE.search(raw)
        if m_ev and _is_stop_event(m_ev.group(1)):
            event = m_ev.group(1).strip()

    bad_stdin = "Empty, malformed, or non-object JSON payload on stdin (failing closed)."
    if stdin_invalid and (_is_pre_tool_use_event(event) or not event):
        response: dict[str, object] = {"decision": "deny", "reason": f"{_PTU_TAG} {bad_stdin}"}
    elif stdin_invalid and _is_stop_event(event):
        sys.stderr.write(f"{_STOP_TAG} Malformed, empty, or non-object JSON payload on stdin.\n")
        response = {"decision": "continue", "reason": f"{_STOP_TAG} {bad_stdin}"}
    elif stdin_invalid and event.strip().lower().replace("_", "-") in ("post-tool-use", "posttooluse"):
        sys.stderr.write("[Harness PostToolUse] Malformed JSON on stdin.\n")
        response = {}
    else:
        try:
            response = globals()["dispatch_hook"](event, payload)
        except Exception as exc:
            if _is_pre_tool_use_event(event) or not event:
                sys.stderr.write(f"{_PTU_TAG} Unhandled internal error ({type(exc).__name__}): {exc}\n")
                response = {"decision": "deny", "reason": f"{_PTU_TAG} Internal hook error (failing closed)."}
            elif _is_stop_event(event):
                sys.stderr.write(f"{_STOP_TAG} Unhandled internal error ({type(exc).__name__}): {exc}\n")
                _report_stop_err(payload, exc)
                try:
                    raw_en = payload["executionNum"] if "executionNum" in payload else payload.get("execution_num")
                    exec_num = 0 if (raw_en is None or isinstance(raw_en, bool)) else int(raw_en)
                except (TypeError, ValueError):
                    exec_num = 0
                if isinstance(exc, _HookBootstrapError) and exec_num < 2:
                    response = {"decision": "continue", "reason": f"{_STOP_TAG} Failed to load Stop gate submodule ({exc}) — failing closed."}
                elif exec_num < 1:
                    err_txt = re.sub(r"[\r\n\x00-\x1f]+", " ", f"{type(exc).__name__}: {exc}").strip()[:200]
                    msg = (f"{_STOP_TAG} Unexpected internal error ({err_txt}) — Stop verification could not complete. "
                           "Inform the operator explicitly and verify workspace checks manually.")
                    response = {"decision": "continue", "reason": msg}
                else:
                    response = {}
            else:
                sys.stderr.write(f"[Harness Hook] Unhandled internal error in `{event}` ({type(exc).__name__}): {exc}\n")
                response = {}

    sys.stdout.write(json.dumps(response) + "\n")
    sys.stdout.flush()
    return 0


__all__ = tuple(k for k in __dir__() if not k.startswith("_"))

if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        fb_ev = sys.argv[1] if len(sys.argv) > 1 else ""
        if _is_pre_tool_use_event(fb_ev) or not fb_ev:
            sys.stdout.write(json.dumps({"decision": "deny", "reason": f"{_PTU_TAG} Internal hook error (failing closed)."}) + "\n")
        elif _is_stop_event(fb_ev):
            sys.stderr.write(f"{_STOP_TAG} Fatal fallback error ({type(exc).__name__}): {exc}\n")
            fb_msg = f"{_STOP_TAG} Internal hook error during Stop verification (failing closed)."
            sys.stdout.write(json.dumps({"decision": "continue", "reason": fb_msg}) + "\n")
        else:
            sys.stdout.write("{}\n")
        sys.stdout.flush()
        sys.exit(0)
