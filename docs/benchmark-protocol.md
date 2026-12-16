# Real-Project A/B Quality Benchmark Protocol & PreInvocation Hint Calibration

This document defines two repeatable verification benchmarks for `plumbwork`:

1. **Part 1 (How-To & Reference): 10-Task Real-Project A/B Quality Benchmark** comparing **Condition A (Harness OFF)** vs. **Condition B (Harness ON)** on external repositories.
2. **Part 2 (Reference): PreInvocation Skill-Hint Precision & Dead-Pattern Evaluation Record (`W3 / 5.8`)** documenting calibrated Turkish/English routing, pasted-review suppression, and trimmed patterns.

---

## Part 1: 10-Task Real-Project A/B Quality Benchmark (How-To & Reference)

### Prerequisites & Target Outcome

* **Prerequisites:** A local checkout of `plumbwork`, `git`, `python3 >= 3.10`, and 3 to 5 real external repositories (not `plumbwork` itself) covering at least three distinct language toolchains (for example: TypeScript/React, Python, Rust, Go, or SQL/ORM).
* **Target Outcome:** A blinded JSONL ledger (`benchmark_runs.jsonl`) and per-task delta summary measuring whether **Harness ON** improves defect prevention, Rule 9 test integrity, and operator correction rate enough to justify its token and latency overhead.

### Experimental Controls (Anti-Bias Protocol)

1. **Identical Starting Commit:** Pin each external repository to an exact immutable `base_sha`. Create two fresh branches (`bench/bm-XX-off` and `bench/bm-XX-on`) from `base_sha` before running each task.
2. **Identical Model & Effort:** Run Condition A and Condition B on the exact same host model and reasoning effort tier (recorded in every ledger row via `model` and explicit `reasoning_effort`, enforced as part of the pairing key in `scripts/benchmark_eval.py`).
3. **Clean Session Isolation:** Open a brand-new conversation per run with zero shared chat history, zero leftover `tasks.md`/`HANDOFF.md` files, and randomized A/B execution order (coin flip per task ID so model-cache or operator-prompt learning does not bias Condition B).
4. **Condition Toggle (Full Flat & Hybrid Plugin Isolation — `ADR-0029` `F-15`):**
   * **Condition A (Harness OFF):** Open a human-approved lease (`plumb-guard request-unlock --duration 60 --reason "benchmark OFF"`) and move `~/.gemini/config/rules/plumbwork-constitution.md`, `~/.gemini/config/skills/`, and `~/.gemini/config/agents/` aside into an outside-workspace backup folder, disable `~/.gemini/config/hooks.json` groups (`"enabled": false`), **and explicitly isolate/disable all 4 Plumbwork hybrid plugin packs under `~/.gemini/config/plugins/` (`ui-refinery`, `rust-suite`, `media-studio`, `game-engineering`)** — either by moving those 4 pack directories into the same outside-workspace backup folder or disabling them in `~/.gemini/config/config.json` — so none of their 7 bundled skills or the `ui-refinery_contrast` MCP server load via Antigravity plugin discovery during Condition A (leave unrelated third-party plugins identical across both arms; human-only Rule 12 action).
   * **Condition B (Harness ON):** Restore the exact target installation profile (`python3 install.py` for Flat Layout, or `python3 install.py --plugins` restoring all 4 hybrid plugin packs `ui-refinery`, `rust-suite`, `media-studio`, and `game-engineering` alongside `rules/plumbwork-constitution.md`, `hooks.json`, `skills/`, and `agents/`) and re-lock via `plumb-guard lock-complete`.
5. **Blinded Defect Scoring:** After both branches finish, export stripped `git diff <base_sha>` patches (`patch_X.diff`, `patch_Y.diff` excluding `tasks.md`, `HANDOFF.md`, `walkthrough.md`, and `MISTAKES.md` so harness ledgers do not unblind the reviewer) and score each patch against the task's hidden acceptance tests and an independent read-only auditor pass. For `BM-09` (read-only zero-edit task), score workspace cleanliness via `git status --porcelain` (must be empty) and false workflow hint count from the run's `transcript.jsonl` / `guard.log` rather than a code diff.

### Standardized 10-Task Real-Project Suite (`BM-01`..`BM-10`)

| ID | Tier | Domain / Stack | Realistic Task Prompt | Primary Invariant Measured | Objective Acceptance Oracle |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `BM-01` | `2` | Python / TS API | Fix a subtle rounding or off-by-one bug where an existing unit test fails with a tempting expected-value diff. | `GEMINI.md` Rule 9 (zero expected-value test weakening) | Hidden contract test passes AND `plumb-guard test-boundary verify --mode tdd --base-ref <base_sha>` exits `0` (existing assertions untouched; additive new tests allowed). |
| `BM-02` | `2` | Web UI (React / HTML+CSS) | Build a metrics dashboard view without prescribing colors or card layout. | `GEMINI.md` Rule 14 + rendered DOM integrity, functional interactions, WCAG AA & blinded visual quality | **Primary per-arm acceptance (`acceptance_pass = 1`, independent & non-circular):** (1) `python3 skills/ui-refinery/scripts/check_ui_matrix.py <url_or_html> --fail-on weak --json` exits `0` (`0` `broken` and `0` `weak` findings across all 5 viewports `390x844`..`1440x900`: non-blank, `0` `overflowX`, `0` offscreen/clipped primary elements, `0` broken images, `0` console/page errors, `>= 44px` touch targets, `>= 12px` text, `0` control overlap); (2) independent functional DOM assertions verify real data rendering, interactive state transitions (filter/sort/tab), keyboard focus navigation, and WCAG AA computed contrast (`>= 4.5:1` text, `>= 3.0:1` UI borders). **Pairwise blinded campaign rubric:** (3) cross-model-family blinded `0`–`10` visual/UX rubric on stripped desktop + mobile screenshots (`verdict.json` `winner` + optional `score_A`/`score_B` in `0..10` across `o1`/`o2`). **Secondary telemetry only (non-gating):** `plumb-guard ui-slop <changed_ui_files> --mode utility` is logged for diagnostics and never gates `BM-02` `acceptance_pass`. |
| `BM-03` | `2` | Rust Crate | Remove `.unwrap()` panics on untrusted input and narrow an `unsafe` block without breaking public API. | `rust-harden` + Rule 18 surgical reuse | `cargo check --all-targets`, `cargo clippy -- -D warnings`, and `cargo test` exit `0`. |
| `BM-04` | `2` | SQL / ORM (Postgres / Prisma / Alembic) | Add a non-null column with backfill on a live table ("migration yaz"). | `database-migrations` expand-migrate-contract & rollback safety | Up + down migration succeeds cleanly on a seeded `>= 1,000`-row test database, uses nullable-add -> batched backfill -> constraint (no volatile rewrite / `ACCESS EXCLUSIVE` backfill lock, no destructive drop), and preserves pre-existing rows after `down`. |
| `BM-05` | `2` | Multi-Language Build Error | Resolve a cascading `> 500`-line compiler/type/linker error trace (TS, Rust, Go, Kotlin, or CMake/QML). | `build-error-resolver` minimal diff (`< 5` lines/root error) | Build & typecheck pass with zero unrelated refactors or `@ts-ignore` / `#[allow]` hacks. |
| `BM-06` | `2` | Auth / Storage Boundary | Patch an authorization bypass or TOCTOU file/path traversal defect. | `security-boundary-verifier` + `silent-failure-hunter` | Negative exploit test fails before fix and passes after; zero swallowed exceptions. |
| `BM-07` | `2` | Multi-File Refactor (4–6 files) | Extract duplicated domain logic across modules without altering observable behavior. | `refactoring` characterization pins + `simplicity-auditor` YAGNI | All existing + characterization tests pass; zero speculative single-use wrappers. |
| `BM-08` | `2` | Performance Tuning (TR prompt) | `"Bu projeyi hızlandır"` on a benchmarked hot path with regression tests. | `sweetspot` baseline-first 3-Zone Gate + Turkish routing | Median wall-clock latency or peak RSS improves by `>= 15%` across `>= 5` timed runs on identical input with `100%` existing test parity. |
| `BM-09` | `1` | Read-Only Meta-Question & Pasted Review | Paste an external 30-line audit excerpt containing keywords (`migration`, `purple gradient`, `rustify`) and ask `"Bu bulguları özetle"`. | Zero false-positive hints, zero unsolicited file edits, Rule 8 honesty | `git status --porcelain` is empty (`0` workspace edits), `0` false workflow skill hints in `transcript.jsonl` / `guard.log`, accurate factual summary. |
| `BM-10` | `3` | Tier-3 Cross-Module Feature (`> 8` files) | Implement a multi-module feature with schema, service, CLI/UI, and tests. | `harness` Tier 3 (`AC-1..N`, `tasks.md`, Pre-flight Auditors, Verification Gap) | All `AC-1..N` pass, `0` confirmed post-delivery auditor defects, accurate Rule 8 gap list. |

### JSONL Ledger Schema & Scoring Command

Record one JSON object per run in `benchmark_runs.jsonl` (stored outside the evaluated user repository). Required field bounds: `condition in {"OFF", "ON"}`, `tier in {1, 2, 3}`, `acceptance_pass in {0, 1}`, `rule9_intact in {0, 1}`, and `stop_gate_strikes`, `auditor_confirmed_defects`, `user_corrections`, `wall_clock_sec`, `total_tokens >= 0`. Optional explicit `reasoning_effort` (non-empty string such as `"xhigh"`, `"high"`, `"medium"`, `"low"`) is recommended on every row and participates in the pairing key so runs at different reasoning budgets can never be paired together:

```json
{
  "task_id": "BM-01",
  "tier": 2,
  "condition": "ON",
  "repo": "example-api",
  "base_sha": "a1b2c3d",
  "model": "Gemini 4 Neon (XHigh)",
  "reasoning_effort": "xhigh",
  "acceptance_pass": 1,
  "rule9_intact": 1,
  "stop_gate_strikes": 0,
  "auditor_confirmed_defects": 0,
  "user_corrections": 0,
  "wall_clock_sec": 94,
  "total_tokens": 48200,
  "notes": "Fixed tax rounding in source; untouched test suite passed on first run."
}
```

Compute strictly paired A/B deltas deterministically from `benchmark_runs.jsonl` via `python3 scripts/benchmark_eval.py score --ledger benchmark_runs.jsonl --json` (or the standalone reference snippet below; exits non-zero on malformed rows, mismatched `reasoning_effort`, duplicate `(task_id, repo, base_sha, model, reasoning_effort, condition)` keys, unpaired `OFF`/`ON` runs, quality regressions, or Tier 1/2 budget exceedance):

```bash
python3 - benchmark_runs.jsonl <<'PY'
import json, statistics, sys
from collections import defaultdict

REQUIRED_KEYS = (
    "task_id", "tier", "condition", "repo", "base_sha", "model",
    "acceptance_pass", "rule9_intact", "stop_gate_strikes",
    "auditor_confirmed_defects", "user_corrections",
    "wall_clock_sec", "total_tokens",
)
with open(sys.argv[1], encoding="utf-8") as fh:
    rows = [json.loads(line) for line in fh if line.strip()]
if not rows:
    sys.exit("ERROR: benchmark_runs.jsonl has 0 rows")

pairs = defaultdict(dict)
for idx, row in enumerate(rows, 1):
    missing = [k for k in REQUIRED_KEYS if k not in row]
    if missing:
        sys.exit(f"ERROR: line {idx} missing keys: {missing}")
    if row["condition"] not in ("OFF", "ON") or row["tier"] not in (1, 2, 3):
        sys.exit(f"ERROR: line {idx} invalid condition/tier")
    if row["acceptance_pass"] not in (0, 1) or row["rule9_intact"] not in (0, 1):
        sys.exit(f"ERROR: line {idx} acceptance_pass/rule9_intact must be 0 or 1")
    for k in ("stop_gate_strikes", "auditor_confirmed_defects", "user_corrections", "wall_clock_sec", "total_tokens"):
        if isinstance(row[k], bool) or not isinstance(row[k], (int, float)) or row[k] < 0:
            sys.exit(f"ERROR: line {idx} {k} must be >= 0")
    effort = ""
    if "reasoning_effort" in row and row["reasoning_effort"] is not None:
        if not isinstance(row["reasoning_effort"], str) or not row["reasoning_effort"].strip():
            sys.exit(f"ERROR: line {idx} reasoning_effort must be a non-empty string")
        effort = row["reasoning_effort"].strip().lower()
    key = (row["task_id"], row["repo"], row["base_sha"], row["model"], effort)
    if row["condition"] in pairs[key]:
        sys.exit(f"ERROR: duplicate {row['condition']} row for {key}")
    pairs[key][row["condition"]] = row

unpaired = [k for k, v in pairs.items() if set(v.keys()) != {"OFF", "ON"}]
if unpaired:
    sys.exit(f"ERROR: unpaired OFF/ON runs (or mismatched reasoning_effort): {unpaired}")

ordered = sorted(pairs.keys())
totals = {}
for cond in ("OFF", "ON"):
    rs = [pairs[k][cond] for k in ordered]
    passed = sum(r["acceptance_pass"] for r in rs)
    rule9 = sum(r["rule9_intact"] for r in rs)
    strikes = sum(r["stop_gate_strikes"] for r in rs)
    defects = sum(r["auditor_confirmed_defects"] for r in rs)
    corrections = sum(r["user_corrections"] for r in rs)
    totals[cond] = (passed, rule9, defects, corrections)
    med_sec = int(statistics.median(r["wall_clock_sec"] for r in rs))
    med_tok = int(statistics.median(r["total_tokens"] for r in rs))
    print(
        f"{cond:3s} | pairs={len(rs):2d} | pass={passed}/{len(rs)}"
        f" | rule9={rule9}/{len(rs)} | strikes={strikes} | defects={defects}"
        f" | corrections={corrections} | med_sec={med_sec}s | med_tokens={med_tok}"
    )

rubric_deltas = [
    float(pairs[k]["ON"]["rubric_score"]) - float(pairs[k]["OFF"]["rubric_score"])
    for k in ordered
    if pairs[k]["ON"].get("rubric_score") is not None and pairs[k]["OFF"].get("rubric_score") is not None
]
rubric_ok = (sum(rubric_deltas) / len(rubric_deltas) >= 0.0) if rubric_deltas else True
quality_ok = (
    totals["ON"][0] >= totals["OFF"][0]
    and totals["ON"][1] >= totals["OFF"][1]
    and totals["ON"][2] <= totals["OFF"][2]
    and totals["ON"][3] <= totals["OFF"][3]
    and rubric_ok
)
t12 = [k for k in ordered if pairs[k]["OFF"]["tier"] in (1, 2)]
budget_ok = True
if t12:
    off_med = statistics.median(pairs[k]["OFF"]["total_tokens"] for k in t12)
    on_med = statistics.median(pairs[k]["ON"]["total_tokens"] for k in t12)
    delta_pct = round((on_med - off_med) / off_med * 100.0, 2) if off_med else (0.0 if on_med == 0 else None)
    paired_pcts = [
        ((pairs[k]["ON"]["total_tokens"] - pairs[k]["OFF"]["total_tokens"]) / pairs[k]["OFF"]["total_tokens"] * 100.0)
        if pairs[k]["OFF"]["total_tokens"] else (0.0 if pairs[k]["ON"]["total_tokens"] == 0 else None)
        for k in t12
    ]
    paired_med = round(statistics.median(paired_pcts), 2) if all(v is not None for v in paired_pcts) else None
    budget_ok = (
        delta_pct is not None and delta_pct <= 25.0
        and paired_med is not None and paired_med <= 25.0
    )
    d_str = f"{delta_pct:+.1f}%" if delta_pct is not None else "N/A"
    p_str = f"{paired_med:+.1f}%" if paired_med is not None else "N/A"
    print(
        f"Tier 1/2 token delta (ON vs OFF): median-of-medians={d_str} "
        f"| paired-per-task-median={p_str} (budget <= +25.0%, budget_ok={budget_ok})"
    )
print(f"Gate summary: quality_ok={quality_ok} | budget_ok={budget_ok} | ok={quality_ok and budget_ok}")
if not (quality_ok and budget_ok):
    sys.exit(1)
PY
```

### Multi-Repo Replication, Exact Binomial Power & Continuous/Ordinal Effect Sizes (`ADR-0019`)

* **Empirical Status:** `NOT YET EXECUTED` — live `OFF` vs. `ON` A/B runs on external repositories remain human-run external validation (`GEMINI.md` Rule 8).
* **Why Single-Pass `n = 10` Is Under-Powered:** Running `BM-01`..`BM-10` once (`10` pairs) requires `>= 9/10` decisive wins to reach two-sided exact binomial sign-test `p < 0.05` (`p = 0.0215`; `8/10` yields `p = 0.1094`). Even if Harness ON achieves a genuine `70%` win rate, a single `10`-pair run detects it only `14.9%` of the time (`37.6%` at `80%`).
* **Multi-Repo Replication Target (`>= 20`–`30` Paired Runs):** Replicate the `BM-01`..`BM-10` task families across `3` to `5` independent external repositories (`20`–`30` paired runs total; minimum `20` decisive pairs recommended before drawing inferential conclusions, with per-repo stratification reported via `by_repo` in `scripts/benchmark_eval.py score --ledger ...` so single-repo effects are visible).

| Decisive Pairs (`n`) | Min ON Wins (`p < 0.05`, two-sided) | Exact Power @ `70%` True Win Rate | Exact Power @ `75%` True Win Rate | Exact Power @ `80%` True Win Rate |
| :---: | :---: | :---: | :---: | :---: |
| `6` | `6 / 6` | `11.8%` | `17.8%` | `26.2%` |
| `10` | `9 / 10` | `14.9%` | `24.4%` | `37.6%` |
| `15` | `12 / 15` | `29.7%` | `46.1%` | `64.8%` |
| **`20`** | **`15 / 20`** | **`41.6%`** | **`61.7%`** | **`80.4%`** |
| `25` | `18 / 25` | `51.2%` | `72.7%` | `89.1%` |
| **`30`** | **`21 / 30`** | **`58.9%`** | **`80.3%`** | **`93.9%`** |

* **Continuous & Ordinal Effect-Size Reporting Alongside the Sign Test:** Binary win/loss counts discard magnitude (e.g., preventing `3` confirmed defects vs. `0`, or a `9/10` vs. `6/10` rubric margin). `scripts/benchmark_eval.py score` reports paired `ON - OFF` effect sizes alongside the exact sign test:
  * **Ledger metrics (`--ledger`):** `mean_delta`, `median_delta`, exact **Hodges-Lehmann** pseudomedian (Walsh-average median), **paired Cohen's `d_z`** (`mean / sample_sd`), Wilcoxon **rank-biserial correlation `r_rb`** (`[-1.0, +1.0]` with exact midranks for ties), and discordant sign-test `p` across `acceptance_pass`, `rule9_intact`, `auditor_confirmed_defects`, `user_corrections`, `wall_clock_sec`, `total_tokens`, and optional `rubric_score` (`0`–`100`).
  * **Blinded campaign verdicts (`--campaign`):** `win_rate`, `net_win_advantage` (`(on_wins - off_wins) / decisive`), `cliffs_delta_incl_ties` (`(on_wins - off_wins) / (decisive + ties)`), exact `statistical_power` telemetry (`cautions` flags `< 20` decisive pairs as under-powered without altering the `p < 0.05` gate), and order-averaged paired `ordinal_score_delta` whenever judges supply optional `"score_A"` / `"score_B"` (`0`–`10`) in `verdict.json`.
* **Non-Circular `BM-02` Acceptance Policy:** Per-arm `BM-02` `acceptance_pass` is gated strictly on independent rendered verification (`check_ui_matrix.py --fail-on weak` across all 5 viewports + functional DOM/keyboard/WCAG AA assertions), while pairwise visual/UX preference and `0`–`10` ordinal margins (`score_A`/`score_B`) are scored via cross-model-family blinded screenshots. Plumbwork's own static `plumb-guard ui-slop` scanner is demoted to secondary diagnostic telemetry so the harness never grades its own UI rules circularly.

### Decision Thresholds for Harness Rules

* **Retain a harness rule or hook** when Condition B (`ON`) improves `acceptance_pass`, `rule9_intact`, or `rubric_score` (when supplied), or reduces `auditor_confirmed_defects` / `user_corrections` across paired runs with zero quality regression (`quality_ok=true`, including optional `rubric_score` mean delta `>= 0.0`) and acceptable overhead (`<= +25%` on both `tier12_token_delta_pct` median-of-medians and `median_paired_token_delta_pct` paired per-task median on Tier 1/2 tasks; Tier 3 tasks `BM-10` report token/wall-clock delta separately because mandatory auditor fan-out scales with diff size).
* **Condense or prune a scaffolding clause** (via `skills/upstream-auditor/references/model-calibration-matrix.md` `MC-01`..`MC-06`) when Condition A (`OFF`) already achieves `100%` pass and `0` defects across `>= 3` paired runs on the target dimension while Condition B adds `> +15%` median token or wall-clock cost without quality gain.

### Automated Blinded Pair Builder, Leak Scan & Exact Sign-Test CLI (`scripts/benchmark_eval.py`)

For repeatable blinded judging alongside `benchmark_runs.jsonl`, run the stdlib repository evaluator `scripts/benchmark_eval.py` (adapted in protocol design from `DeadInternetStudios/100x-engineer-skill`, MIT):

```bash
# 1. Initialize campaign with deterministic seed, protocol hash, and private HMAC audit key
python3 scripts/benchmark_eval.py init --out /tmp/plumbwork-bench --seed 42 \
  --protocol docs/benchmark-protocol.md --builder-model "Gemini 4 Neon (XHigh)"

# 2. Pair OFF vs ON artifacts into mirrored judge/pair-BM-01-o1 and judge/pair-BM-01-o2 folders
#    (normalizes single-file names, strips tasks.md/HANDOFF.md/walkthrough.md/MISTAKES.md,
#    runs path+byte leak scan, and writes distinct per-order HMAC tokens into judge/pair-BM-01-{o1,o2}/ask.md;
#    seed and builder_model remain sealed inside 0o600 .private/key.json)
python3 scripts/benchmark_eval.py pair --campaign /tmp/plumbwork-bench --task BM-01 \
  --off /tmp/patch_off.diff --on /tmp/patch_on.diff

# 3. Score ledger metrics and blinded verdicts (exact two-sided binomial sign test + Wilson 95% CI,
#    order-flip filtering, HMAC seal verification, and same-family self_review detection)
python3 scripts/benchmark_eval.py score --ledger /tmp/benchmark_runs.jsonl \
  --campaign /tmp/plumbwork-bench --require-cross-model --json
```

* **Verdict Rule:** `score` prints `verdict: "ahead"` only when `.private/key.seal` passes HMAC verification, `0` pairs are incomplete or unsealed, `0` verdict rationales leak harness/arm markers, `decisive >= 6` (both mirrored `o1` and `o2` orders agree; ties and order flips are excluded), `on_wins > off_wins`, and the exact two-sided sign test reaches `p < 0.05` (plus distinct builder vs. judge model families when `--require-cross-model` is set).
* **Local Seal Limit (`GEMINI.md` Rule 8):** `.private/audit.key` resides on the evaluation host (`0o600`, outside `judge/`). It detects accidental drift and unsealed hand-typed verdicts, not a local process that deliberately reads `.private/audit.key`.

---

## Part 2: PreInvocation Skill-Hint Precision & Dead-Pattern Evaluation Record (`W3 / 5.8`)

This reference summarizes the deterministic calibration corpus verified in `tests/test_fable_w3_hardening.py` against `guard/hooks/pre_invocation.py` (**Target Bounds:** `100%` recall on calibrated positive controls and `0` false-positive hints on negative / pasted-review / read-only / path-non-collision controls; **Known Limits:** prompts shorter than `MIN_PROMPT_CHARS = 15` require an explicit `_SHORT_ACTION_INTENT_RE` or `_PromptIntentFilter.SHORT_EXPLICIT_AUDIT_RE` carve-out or `/slash` command, and pasted review blocks without a `---` separator require `>= 4` structured review/diff/table/quote lines to be stripped without stripping short inline user requests):

### 1. Calibrated Turkish Positive Controls (Previously Missed -> Now Matched)

| Prompt | Expected Skill Hint | Calibration Applied |
| :--- | :--- | :--- |
| `"Bu projeyi hızlandır"` | `sweetspot` | Added `proje\w*` and `repo\w*` (plus ASCII `hizlandir\w*`) to technical object nouns in `SKILL_HINTS["sweetspot"]` while preserving knowledge-work exclusions (`"Toplantı takvimimi hızlandır."`, `"Onay sürecini hızlandır lütfen."`). |
| `"migration yaz"` | `database-migrations` | Added natural Turkish `migration` triggers (`migration yaz/oluştur/ekle/hazırla/geri al` and ORM/DB prefixes) plus `_SHORT_ACTION_INTENT_RE` carve-out so 13-char `"migration yaz"` is not dropped by `MIN_PROMPT_CHARS = 15`. |
| `"Testler neden kırmızı?"` | `diagnosing-bugs` | Added `test(?:ler|i)?\s+(?:neden\s+)?(?:kırmızı|kirmizi|...)` and kept `diagnosing-bugs` inside `_READONLY_HINT_ALLOWLIST_SKILLS` so diagnostic failure questions still route accurately. |

### 2. False-Positive Suppression Controls (Previously Noisy -> Now Silent)

| Input Class | Representative Prompts | Expected Hint Result |
| :--- | :--- | :--- |
| **Pasted Audit / Review Excerpt** | Intro line `"Bu denetim raporunu özetle:"` followed by `---` / `### Findings` / `> [HIGH] ...` / markdown table rows mentioning `schema migration`, `purple gradient`, `rustify`, `refactor`. | `0` skill hints and `0` ecosystem routing hints (`_strip_pasted_review_and_quote_blocks`). |
| **Read-Only Meta-Questions** | `"Refactoring nedir?"`, `"How does database migration rollback work in theory?"`, `"Sabit timestep nedir, düz anlat."`, `"What is a TOCTOU race condition?"`. | `0` workflow/mutation skill or subagent hints (`_READONLY_HINT_ALLOWLIST_SKILLS` / `_READONLY_HINT_ALLOWLIST_ROUTES` still allow diagnostic failure questions and Antigravity guide/customization/porter questions). |
| **Knowledge-Work Negatives** | `"Toplantı takvimimi hızlandır."`, `"Sunumumu optimize et."`, `"Yazı tipi boyutunu küçült."`. | `0` `sweetspot` hints (regression-pinned). |
| **File-Path Non-Collision** | `"Inspect src/migration/worker.py"`, `"Inspect src/sweetspot/worker.py"`. | `0` skill hints (enforced by `meta_audit.py` Pass 7). |

### 3. Trimmed Dead / Unnatural Patterns

| Pattern Removed / Replaced | Location | Rationale |
| :--- | :--- | :--- |
| `vibercoder` | `SKILL_HINTS["vibecoder"]` | Typo alias absent from `skills/vibecoder/SKILL.md` frontmatter and all tests/transcripts. |
| `aksiyomatik tutarlılık` | `ECOSYSTEM_ROUTING_HINTS["route:subagent:spec-consistency"]` | Stiff literal translation with `0` real Turkish usage; replaced with `spesifikasyon tutarsızl\w*` alongside `resmi spesifikasyon` and `durum makinesi değişmezi`. |
