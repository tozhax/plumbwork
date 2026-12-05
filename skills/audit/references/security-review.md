# Security Review Skill

This skill enforces zero-trust security checks, defense-in-depth principles, and verifiable security boundaries.

## When to Activate

- Running a pre-deployment security checklist across secrets, HTTP headers, transport security, and cloud infrastructure
- User explicitly invokes `/security-review` or requests a `security review checklist`
- Verifying authentication, authorization, untrusted input/upload handling, API endpoints, credentials, or payment boundaries before release
- **Boundary Disambiguation:** For active code design of hard-to-misuse interfaces and compile-time state guards, use `~/.gemini/config/skills/harness/references/mistake-proofing.md`. For read-only adversarial boundary audits with negative test generation, use `/audit --boundary` (`~/.gemini/config/skills/audit/SKILL.md`).

## Context Hygiene & Think in Code

* **Computational Scanning:** When scanning for secrets, authorization boundaries, or injection vectors, do not pull source files one by one into conversation context. Execute targeted shell one-liners (`run_command` via ripgrep, Python, find) to extract only suspect lines.
* **Secret Protection:** Never emit `.env` files, SSH keys, or API tokens into command stdout or chat output.

## Subagent Orchestration

For critical security audits, authentication/authorization overhauls, or multi-tenant data boundaries, dispatch the `security-boundary-verifier` subagent via `invoke_subagent` to avoid polluting the main conversation context. The subagent inspects bounded file slices and authors reproducible negative boundary tests for the primary session to execute and verify.

---

## Security Verification Checklists

### 1. Secrets & Credentials Management
- [ ] No hardcoded API keys, secrets, private keys, or tokens in source code or git history.
- [ ] All credentials loaded strictly via environment variables or secret vaults.
- [ ] `.env*` files explicitly listed in `.gitignore`.
- [ ] Secret leaks scanned via computational check that reports LOCATIONS only, never values: `git grep -n -I -E -i "(api_key|secret|private_key|token)[[:space:]]*[:=]" | cut -d: -f1,2`.

### 2. Input Validation & Boundaries
- [ ] All inputs validated at system boundaries with strict typed schemas (e.g. Zod, Pydantic, Joi).
- [ ] Whitelist validation enforced over blacklists.
- [ ] File uploads validate magic bytes / MIME types, file extensions, and strict size caps.
- [ ] Path traversal prevented: reject `..`, unnormalized paths, or use `path.basename` / safe path resolution.

### 3. Injection Prevention (SQL / Command / Template)
- [ ] All SQL queries parameterized or executed through safe query builders/ORMs; zero raw string interpolation.
- [ ] Shell execution (`exec`, `spawn`, `subprocess`) uses argument arrays without `shell=True` / shell expansion (ban dynamic inputs in always-shell helpers such as Python `subprocess.getoutput` / `getstatusoutput` and `os.popen`).
- [ ] HTML sanitization enforced for user-provided markup (DOMPurify with restricted allowed tags/attributes).
- [ ] React / Vue default escaping preserved; avoid `dangerouslySetInnerHTML` or `v-html` unless strictly sanitized.

### 4. Authentication & Authorization
- [ ] Authentication tokens stored in `httpOnly`, `Secure`, `SameSite=Strict` cookies (avoid vulnerable `localStorage`).
- [ ] Authorization / permission checks performed on every private endpoint and server action; do not rely on client-side routing guards.
- [ ] Row Level Security (RLS) enabled on all multi-tenant database tables with strict user ownership policies.
- [ ] Internal tools, background workers, and agent or Model Context Protocol (`MCP`) tool handlers bind caller and tenant identity exclusively from verified session/transport metadata or cryptographically signed job envelopes (never trusting model-supplied identity arguments), using least-privilege per-job principals for callerless workers rather than ambient root or service-wide administrator privilege.
- [ ] Passwords hashed using Argon2id or bcrypt meeting Open Worldwide Application Security Project (`OWASP`) minimum cost floors (`Argon2id` memory `>= 19,456` kibibytes, iterations `>= 2`, parallelism `>= 1`; or `bcrypt` work factor `>= 12`).

### 5. Transport & Header Security (CSP & CSRF)
- [ ] Content Security Policy (CSP) configured without `'unsafe-inline'` or `'unsafe-eval'`, with `base-uri 'self'`, `object-src 'none'`, and `frame-ancestors 'none'`.
- [ ] State-changing requests (POST/PUT/DELETE) protected by CSRF tokens or SameSite strict cookies.
- [ ] Security headers active: `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Strict-Transport-Security`.

### 6. Rate Limiting & DoS Protection
- [ ] Rate limiting active on authentication endpoints (login, register, password reset) and public APIs.
- [ ] Expensive endpoints (search, report generation, AI completion) protected by stricter per-user/IP caps.
- [ ] Payload size limits configured on incoming JSON/multipart requests.

### 7. Information Leakage & Error Handling
- [ ] User-facing error responses generic; stack traces, internal paths, and db errors logged strictly server-side.
- [ ] Logging utilities redact sensitive fields (`password`, `token`, `cardNumber`, `cvv`, `ssn`).

### 8. Dependency & Supply-Chain Security
- [ ] Dynamic execution tags (`@latest`, unpinned dependencies) forbidden.
- [ ] Lockfiles (`package-lock.json`, `pnpm-lock.yaml`, `poetry.lock`, `Cargo.lock`, `uv.lock`) committed, verified, and cross-checked against known compromised package versions / OSV advisories.
- [ ] Containers & Dockerfiles: pin base images to immutable digests or exact versions (no `:latest`), forbid `curl`/`wget | sh` in `RUN`, and never bake secrets into `ARG`, `ENV`, or `COPY .env` layers.
- [ ] Vulnerability audit run via computational gate: `npm audit` or `pip-audit`.

### 9. Mobile Security (OWASP MASVS)
- [ ] Android `AndroidManifest.xml`: `android:debuggable` is not `true` in release builds; `android:allowBackup="false"` (or explicit backup rules) for apps handling sensitive state; `android:usesCleartextTraffic` is not `true` unless narrowly scoped to loopback/dev.
- [ ] Android IPC & Storage: no exported `ContentProvider`/`Service`/`Activity` missing explicit permission guards; no `MODE_WORLD_READABLE` / `MODE_WORLD_WRITABLE` shared preferences or files.
- [ ] Android WebView: `addJavascriptInterface` restricted to trusted origins only; `setAllowFileAccessFromFileURLs(false)` and `setAllowUniversalAccessFromFileURLs(false)` enforced.
- [ ] iOS Transport & Storage: App Transport Security (`NSAllowsArbitraryLoads`) is not disabled globally in `Info.plist`; tokens, session keys, and credentials live in iOS Keychain / Android Keystore (`EncryptedSharedPreferences`), never plain `UserDefaults`, `AsyncStorage`, or unencrypted `SharedPreferences`.

### 10. CI/CD Pipelines & AI Agent Setup Security
- [ ] GitHub Actions: `pull_request_target` workflows never check out untrusted PR head code with write/secret access; avoid `permissions: write-all` (use least-privilege job-scoped permissions).
- [ ] GitHub Actions Supply Chain: pin every third-party `uses:` action to an immutable 40-character commit SHA (never moving tags or branches); pass untrusted event fields (`github.event.pull_request.title`, `issue.body`, `head_ref`) exclusively through `env:` variables without direct interpolation inside `run:` scripts.
- [ ] AI Agent & MCP Config Hygiene: no unpinned package runners (`npx -y`, `npm exec`/`npm x`, `bunx`/`bun x`, `pnpm dlx`/`yarn dlx`, `uvx`/`uv tool run`, `pipx run` without exact version or 40-char commit pin) in `mcp_config.json`, `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.zed/settings.json`, `opencode.json[c]`, or `.codex/config.toml`; disable external `$ref` resolution on untrusted MCP tool `inputSchema` objects (prevents SSRF/local file read).
- [ ] AI Agent Secrets, Transport & Permissions: zero plaintext tokens/API keys in MCP `env`/`headers` (use `${ENV_VAR}` references); remote MCP endpoints use `https://` (cleartext `http://` restricted strictly to loopback); forbid `bypassPermissions`, forbid `enableAllProjectMcpServers: true`, forbid unrestricted `"allow": ["Bash"]`, and forbid `sandbox_mode = "danger-full-access"`.
- [ ] External Rules & Skills Hygiene: inspect third-party rules/skills/bundles (single files, skill directories, or ZIP archives) with `plumb-guard porter inspect <target>` (or `plumb-porter inspect` / repo `python3 porter.py inspect`, paired with `plumb-guard doctor` for active configs) to reject invisible Unicode `Cf`/Tag/BiDi characters, host credential-store reads (`~/.ssh`, `~/.aws`, `~/.gnupg`), piped remote scripts (`curl` or `wget` into a shell), script AST credential-to-network exfiltration, obfuscated `base64`+`exec` payloads, MCP tool poisoning, and mixed-script homoglyphs.

---

## Optional Deterministic Pre-Scan (`safe-anything`, MIT)

When `safe-anything` (a 100% Rust static scanner covering code SAST, redacted secrets, OWASP MASVS mobile, Docker/K8s/Terraform/GHA configs, OSV dependency CVEs, and AI agent setups) is installed locally, run it **before** manual triage so auditor subagents focus on verifying findings and architectural boundaries:

1. **Pinned Install Only (`GEMINI.md` Rule 12):** Never run unpinned dynamic execution (`npx` without an exact pinned version). If the user opts to install the CLI locally, pin the audited version:
   ```bash
   cargo install safe-anything --version =1.2.1 --locked
   ```
2. **Offline-First Pre-Scan:** Default to `--offline` so lockfile dependency names are not transmitted to external `OSV.dev` unless the user explicitly approves online CVE lookups:
   ```bash
   safe-anything <target-path> --offline --json
   ```
   Treat CLI exit code `2` or MCP `isError` with an `incomplete` list as an **unverified/failed scan** (never a clean pass; report the exact skipped boundary under `GEMINI.md` Rule 8).
3. **Scope Boundary & Antigravity Coverage Gap:** `safe-anything` `v1.2.1` (`112` rules) does **not** scan Antigravity-specific paths (`.agents/`, `agents/*.md`, `hooks.json`). Always pair it with Plumbwork's native `plumb-guard porter inspect` (or `plumb-porter inspect`), `plumb-guard doctor`, and auditor subagents (`security-boundary-verifier`, `silent-failure-hunter`).
4. **Graceful Fallback:** If `safe-anything` is not installed on the host, skip the optional binary step without auto-installing anything and execute the manual Pre-Deployment Verification Gate below.

---

## Pre-Deployment Verification Gate

1. **Static Secret Scan:** Run `git diff origin/main --name-only -G "(key|secret|token|password)[[:space:]]*[:=]"` to list files that add secret-like assignments (file names only; inspect them without echoing values).
2. **Cloud & Infrastructure:** For deployments, IAM, logging/monitoring or CI/CD changes, also apply the checklist in `~/.gemini/config/skills/audit/references/cloud-infrastructure-security.md`.
3. **Endpoint Auth Audit:** Verify every exported route / controller implements explicit auth guard.
4. **Automated Security Tests:** Run integration tests verifying unauthorized access returns 401/403.
5. **Boundary & Result Requirement:** For every reported vulnerability, name the lower-trust principal, accepted input or action, crossed control boundary, and concrete owner-observable result; do not elevate a checklist preference or self-impact into a severity-ranked vulnerability.
6. **Source Visibility Discipline:** When external controls (reverse proxy, Web Application Firewall (WAF), Identity and Access Management (IAM) policy, or broker Access Control Lists (ACLs)) are absent from the repository, mark the item `[OPEN QUESTION]` with the exact missing deployment fact instead of assuming those controls exist or are missing.
7. **Internal Security Posture Ledger (`SECURITY_POSTURE.md`):** When `SECURITY_POSTURE.md` exists in the repository (`~/.gemini/config/skills/audit/SKILL.md` §3.B), verify every `[ENFORCED]` row's cited code path and test path exist on disk (reporting missing paths as `[FACT]` `HIGH` findings), and block release sign-off if any `` `[REQUIRED — UNVERIFIED]` `` row sets `Release Blocker = YES`.
8. **Response-Order Remediation (`AgriciDaniel/pya` MIT Pattern):** Whenever an active secret-stealing package, malicious hook/CI workflow, backdoor, or exposed credential is discovered, enforce strict containment sequencing: **(1) isolate and remove the active exfiltration/persistence vector first** (package, hook, workflow, backdoor), **(2) verify zero remaining persistence**, **(3) revoke and rotate all exposed credentials/sessions**, and **(4) patch root cause and pin immutable versions**. Never rotate tokens before removing the active stealer.
9. **Optional Authorized Local DAST Replay (`ghostsecurity` Apache-2.0 Pattern, Defensive Scope Only):** When the operator explicitly requests live verification against a locally owned server (`localhost` / disposable test container), run authorized negative HTTP replay strictly *after* static triage and coverage-ledger mapping (`~/.gemini/config/skills/audit/references/boundary-verification-playbooks.md` §7); never probe third-party or unauthorized infrastructure.
