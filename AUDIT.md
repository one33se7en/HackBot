# HackBot vs MASTER.md — Full Gap Assessment

Methodology source: `1.md` (MASTER.md)
Code audited: `hackbot/wildcard_scope.py`, `hackbot/agents/engine.py`, `hackbot/tools/*`, `hackbot/skills/loader.py`, `hackbot/evidence.py`, `hackbot/coverage.py`, `hackbot/small_scope.py`

---

## VERDICT LEGEND

- IMPLEMENTED — code exists and works
- PARTIAL — code exists but incomplete or broken
- MISSING — no code at all
- WRONG — code exists but contradicts the methodology

---

## 1. Identity and Objective (Section 1)

| Principle | Status | Detail |
|-----------|--------|--------|
| Depth over superficial coverage | PARTIAL | Methodology says "20+ meaningful variations per vuln class per endpoint". Code has `min_iterations=20` on exploit agent but `max_iterations=0` and `max_duration_seconds=ALL_REMAINING_TIME` means only the first phase runs. |
| Evidence over assumptions | IMPLEMENTED | Engine forces real request/response. `create_candidate` requires evidence. |
| Application understanding before testing | PARTIAL | Recon-2 runs before exploit. But no separate "application mapping" phase exists — recon-2 is told to do recon AND test simultaneously in the same prompt. |
| Persistent documentation | PARTIAL | notes.md exists per subdomain. But no structured knowledge base (see Section 4). |
| Specialist skill invocation | IMPLEMENTED | SkillLoader loads per-vuln skill files. 44 skill files exist on disk. |

---

## 2. Global Execution Rules (Section 2)

| Rule | Status | Detail |
|------|--------|--------|
| 1. Read program scope first | MISSING | No code reads or parses bug bounty program policy. The `instructions` CLI flag is free text. No scope.md created. |
| 2. Never interact outside scope | IMPLEMENTED | ScopeEnforcer wraps all HTTP/browser/shell tools. Verified blocking gitlab.com in nasa run. |
| 3. Persistent assessment state | PARTIAL | state.json exists. But it's a single dict, not structured per the methodology. |
| 4. Never assume assessed without evidence | PARTIAL | CoverageMatrix tracks endpoint x vuln. But verdicts are `confirmed/dead/partial/skipped/untested` — missing PENDING, IN_PROGRESS, BLOCKED, HUMAN_REVIEW_REQUIRED statuses. |
| 5. Never fabricate output | IMPLEMENTED | Engine passes real tool results to DeepSeek. |
| 6. Treat target content as untrusted | PARTIAL | Engine has scope enforcer. No explicit instruction-injection protection in prompts sent to DeepSeek. |
| 7. Researcher-controlled accounts | IMPLEMENTED | tempmail.py creates throwaway emails. accounts.json stores test accounts. |
| 8. Respect rate limits | MISSING | No rate limiting mechanism. No detection of 429 responses to pause. |
| 9. No destructive testing | PARTIAL | In system prompt only. No mechanical enforcement. |
| 10. Invoke specialist skill per vuln | IMPLEMENTED | SkillLoader.load_single() called per vuln in exploit phase. |
| 11. Don't mark complete until overseer reviews | WRONG | Overseer agent exists but it's a separate phase that runs AFTER the phase it's supposed to gate. No actual gate mechanism — recon oversee can't reject and re-run recon. |
| 12. Resume from last checkpoint | PARTIAL | Enum checks for existing files. But per-subdomain assessment has no checkpoint/resume — if killed mid-assessment, starts over. |
| 13. Request human intervention | PARTIAL | `request_human_review` tool exists. But it just writes to a file — no actual pause mechanism, no blocking on human response. |

---

## 3. Assessment Classification (Section 3)

| Requirement | Status | Detail |
|-------------|--------|--------|
| Mode A (small-scope) vs Mode B (wildcard) | IMPLEMENTED | CLI `--scope small` vs `--scope wildcard` dispatches to different runners. |
| Small-scope methodology | PARTIAL | `small_scope.py` exists but it's a simplified runner, not the full A1-A6 pipeline. No permission matrix building, no role modeling, no test case generation. |
| "Discovery is not assessment" | WRONG | Enum finds 133k subs → httpx probes them → pipeline runs. But the pipeline's broken phase budgets mean the bot treats "continuous agent running" as assessment when it's really just one long recon session. |

---

## 4. Persistent Knowledge and State (Section 4)

### Required directory structure vs actual:

| Required (1.md) | Actual (HackBot) | Status |
|------------------|-------------------|--------|
| `assessment/scope.md` | None | MISSING |
| `assessment/master-state.json` | `work/state.json` | PARTIAL — single dict, not structured |
| `assessment/notes.md` | `work/notes.md` | IMPLEMENTED |
| `assessment/assets.json` | `work/subdomains.json` | PARTIAL — hosts only, no scope verification, no assessment priority |
| `assessment/skill-registry.md` | None | MISSING |
| `assessment/human-review.md` | None | MISSING — human reviews go to file but not aggregated |
| `assessment/findings/candidates/` | `candidates/` | IMPLEMENTED |
| `assessment/findings/validated/` | `findings/` | PARTIAL — no validated vs confirmed distinction |
| `assessment/findings/rejected/` | `rejected/` | IMPLEMENTED |
| `assessment/findings/reports/` | `reports/` | IMPLEMENTED |
| Per-target `notes.md` | `work/subdomains/{host}/notes.md` | IMPLEMENTED |
| Per-target `state.json` | None per target | MISSING |
| Per-target `technology.md` | None | MISSING — tech is in httpx JSON but not documented per target |
| Per-target `features.md` | None | MISSING |
| Per-target `roles.md` | None | MISSING |
| Per-target `permissions-matrix.md` | None | MISSING |
| Per-target `accounts.md` | `work/accounts.json` (global) | PARTIAL — global not per-target |
| Per-target `endpoints.jsonl` | None (endpoints in coverage.json) | PARTIAL — coverage.json is flat, not per-target |
| Per-target `javascript.jsonl` | None | MISSING |
| Per-target `test-cases.jsonl` | None | MISSING |
| Per-target `coverage.json` | `work/coverage.json` (global) | PARTIAL — global not per-target |
| Per-target `leads.md` | None per target | MISSING |

### notes.md content requirements:

| Required field | Status | Detail |
|----------------|--------|--------|
| Application purpose | MISSING — left to agent's discretion |
| Architecture and technology stack | PARTIAL — agent sometimes writes this |
| Authentication mechanisms | PARTIAL |
| Session behavior | MISSING |
| Application features | MISSING |
| User roles | MISSING |
| Permission boundaries | MISSING |
| Organization/tenant boundaries | MISSING |
| Resource ownership relationships | MISSING |
| Business workflows | MISSING |
| Relevant documentation | MISSING |
| Security observations | PARTIAL — agent writes these ad hoc |
| Untested assumptions | MISSING |
| Research leads | MISSING |
| Completed activities | MISSING |
| Pending activities | MISSING |
| Human intervention requirements | MISSING |

### Endpoint inventory requirements:

| Required field | Status | Detail |
|----------------|--------|--------|
| URL and HTTP method | IMPLEMENTED in coverage.json |
| Discovery source | MISSING |
| Associated feature | MISSING |
| Authentication requirements | MISSING |
| Applicable roles | MISSING |
| Parameters and content type | PARTIAL — `_params` field exists but rarely populated |
| Resource ownership requirements | MISSING |
| Observed behavior | MISSING |
| Applicable vulnerability classes | PARTIAL — all classes applied to all endpoints |
| Assessment status | PARTIAL — verdict exists but only 5 states, not 9 |
| Evidence references | MISSING |

### Assessment status:

| Required status | Exists in code | Detail |
|-----------------|---------------|--------|
| PENDING | No | coverage uses "untested" |
| IN_PROGRESS | No | No status for active testing |
| PASSED | No | coverage uses "dead" (confusing name) |
| POTENTIAL_FINDING | No | coverage uses "partial" |
| VALIDATED | No | Findings have separate status |
| REJECTED | No | coverage uses "skipped" |
| NOT_APPLICABLE | No | No justification mechanism |
| BLOCKED | No | No blocked status |
| HUMAN_REVIEW_REQUIRED | No | No coverage-level human review |

---

## 5-9. Small-Scope Phases A1-A5

| Phase | Status | Detail |
|-------|--------|--------|
| A1 — Application Initialization | PARTIAL | small_scope.py creates dirs. No program policy parsing. No multi-org workspace setup. |
| A2 — Comprehensive Application Mapping | MISSING | No structured feature mapping. No per-feature documentation. The bot does ad-hoc exploration. No requirement to read official docs. |
| A3 — Authorization and Permission Modeling | MISSING | No role identification. No permission matrix construction. No multi-role account creation. No authorization boundary modeling. |
| A4 — JavaScript and API Surface Review | PARTIAL | JS analysis skill exists and gets loaded. But no structured JS inventory (javascript.jsonl). No proxy history review step. No source map check step. |
| A5 — Security Test Planning | MISSING | No test case generation from application knowledge. No test-cases.jsonl. The bot just runs vulns from VULN_CHECKLIST against all endpoints generically. |

---

## 10. Specialist Skill Invocation (Section 10)

### Required skills vs available on disk:

| Required skill (1.md) | Skill file on disk | In VULN_CHECKLIST |
|------------------------|-------------------|-------------------|
| `broken-access-control` | broken-access-control.md | YES (bac) |
| `idor-bola` | idor.md | YES (idor) |
| `broken-function-level-authorization` | None | NO — MISSING |
| `forbidden-bypass` | 403-bypass.md | YES (forbidden_bypass) |
| `horizontal-privilege-escalation` | privilege-escalation.md (combined) | YES (privesc) |
| `vertical-privilege-escalation` | privilege-escalation.md (combined) | YES (privesc) |
| `tenant-isolation` | None | NO — MISSING |
| `authentication-security` | authentication-bypass.md | YES (auth_bypass) |
| `account-takeover` | account-takeovers.md | NO — not in checklist |
| `mfa-security` | 2fa-bypass.md | NO — not in checklist |
| `session-management` | session-attacks.md | NO — not in checklist |
| `jwt-security` | jwt.md | NO — not in checklist |
| `oauth-security` | oauth-authentication.md | NO — not in checklist |
| `business-logic` | business-logic.md | YES |
| `api-security` | api-security.md | NO — not in checklist |
| `websocket-security` | websocket.md | NO — not in checklist |
| `file-upload-security` | file-upload-vulnerabilities.md | YES |
| `client-side-security` | None | NO — MISSING |
| `cross-site-scripting` | xss.md | NO — removed from checklist by user |
| `csrf` | csrf.md | NO — removed from checklist by user |
| `cors` | cors.md | NO — removed from checklist by user |
| `csp-security` | csp-bypass.md | NO — not in checklist |
| `open-redirect` | open-redirect.md | NO — removed from checklist by user |
| `sql-injection` | sql-injection.md | YES |
| `nosql-injection` | nosql-injection.md | YES |
| `xxe` | xxe-injection.md | YES |
| `ssrf` | ssrf.md | YES |
| `path-traversal` | path-traversal.md | YES |
| `ssti` | server-side-template-injection.md | YES |
| `insecure-deserialization` | insecure-deserialization.md | YES |
| `command-injection` | os-command-injection.md | YES |
| `http-request-smuggling` | http-request-smuggling.md | YES |
| `web-cache-poisoning` | web-cache-poisoning.md | YES |
| `web-cache-deception` | web-cache-deception.md | YES |
| `crlf-injection` | crlf-injection.md | YES |
| `information-disclosure` | information-disclosure.md | YES |
| `availability-security` | denial-of-service.md | NO — not in checklist |

**Summary:** 20 of 34 required skills are in VULN_CHECKLIST. 14 skills exist on disk but aren't wired into the checklist. 3 skill files are completely missing (`broken-function-level-authorization`, `tenant-isolation`, `client-side-security`). Some were intentionally removed by user (XSS, CORS, open-redirect, CSRF) but methodology says they should be there.

---

## 11-18. Wildcard Assessment (Sections 11-18)

### Phase B1 — Asset Discovery

| Requirement | Status | Detail |
|-------------|--------|--------|
| Canonical asset inventory | PARTIAL | subdomains.json has host, status_code, tech. Missing: scope verification, reachability, application category, authentication availability, assessment priority, assessment state. |
| Deduplicate assets | IMPLEMENTED | `_dedup_wildcard_hosts` collapses UUID catch-all hosts. |
| Classify before assessment | PARTIAL | Pre-triage from httpx data. But classification is 6 simple types, not the 5 categories A-E. |

### Phase B2 — Asset Classification (Section 13)

| Required category | HackBot equivalent | Status |
|-------------------|-------------------|--------|
| Category A — Interactive Application | `SUB_TYPE_APP` / `SURFACE_FULL_APP` | PARTIAL — no transition to small-scope methodology for complex apps |
| Category B — Authentication-Gated | `SUB_TYPE_AUTH_GATED` | PARTIAL — no cookie-scope sharing check, no structured auth bypass sequence |
| Category C — Minimal/Error | `SUB_TYPE_DEAD` / `SUB_TYPE_STATIC` | WRONG — dead hosts are skipped entirely. Methodology says to still run waymore, dorks, CVE checks. |
| Category D — Redirecting | `SUB_TYPE_REDIRECT` | PARTIAL — redirect hosts get `RESPONSE_TYPE_3XX` branch but no proxy-history JS check |
| Category E — Specialized Service | None | MISSING — no concept of specialized services (APIs, storage, infrastructure) |

### Single-Asset Execution (Section 12)

| Requirement | Status | Detail |
|-------------|--------|--------|
| One subdomain at a time | IMPLEMENTED | `single_host_mode=True` on engine |
| Maintain focus until complete | WRONG | Phase budgets broken — first phase eats all time, host never completes the pipeline |
| Separate knowledge base per asset | PARTIAL | Per-host notes.md dir exists. But coverage.json and endpoints are global. |

### Category-specific reconnaissance

| Requirement | Status | Detail |
|-------------|--------|--------|
| Cat A: Identify app purpose, tech stack, auth, accounts, CRUD, crawl, waymore, JS review | PARTIAL | Recon-2 prompt mentions most of these. But no structured output — agent writes ad-hoc notes. |
| Cat A: Cookie scope sharing across subdomains | MISSING | Mentioned in recon-2 prompt text but no mechanical implementation. |
| Cat A: Transition to small-scope for complex apps | MISSING | No code path from wildcard to small-scope mid-assessment. |
| Cat B: Check all access paths before marking BLOCKED | PARTIAL | Auth bypass skill loaded. But no structured sequence (check registration → check SSO → check cookie scope → check JS → waymore → auth bypass skill → mark BLOCKED). |
| Cat C: Don't dismiss error pages | WRONG | Pre-triage kills ALL 404s. Methodology says to still check waymore, dorks, CVEs, fuzzing. |
| Cat C: Google/DuckDuckGo dorks | MISSING | No dorking capability. |
| Cat D: Check proxy history for JS during redirect | PARTIAL | Mentioned in prompt. No mechanical step. |
| Cat E: Specialized service handling | MISSING | No concept of this. |

---

## 19-28. Agent Orchestration (Part III)

### Mandatory Pipeline (Section 19)

| Required stage | HackBot equivalent | Status |
|----------------|-------------------|--------|
| INITIALIZATION | Triage agent | PARTIAL — triage classifies but doesn't initialize per-asset state files |
| RECON | `_run_recon2_auth` | IMPLEMENTED — but gets ALL remaining time budget |
| RECON CREATIVE | `_run_recon_creative` | IMPLEMENTED — never executes (budget exhausted by RECON) |
| RECON OVERSEER | `_run_recon_oversee` | PARTIAL — exists but is not a gate: cannot reject and re-run recon. Output ignored. |
| SECURITY ASSESSMENT | `_run_exploit_phase` | IMPLEMENTED — never executes (budget exhausted) |
| ASSESSMENT CREATIVE | `_run_exploit_creative` | IMPLEMENTED — never executes |
| ASSESSMENT OVERSEER | `_run_exploit_oversee` | PARTIAL — exists but not a gate |
| VALIDATOR | `_run_validate_subdomain` + `_run_validation` (global) | IMPLEMENTED — per-sub + global |
| IMPACT REVIEW | `_run_escalation` (global only) | PARTIAL — escalator exists but is GLOBAL only, not per-sub as a separate agent. No "Impact Review" vs "Escalator" distinction. |
| REPORTER | `_run_reporting` | IMPLEMENTED |
| COMPLETION REVIEW | None | MISSING — no final completion review gate |

**Key structural difference:** Methodology has 11 stages per asset. HackBot has 8 per subdomain + 4 global. The 8 per-sub stages NEVER ALL EXECUTE because `_phase_duration()` returns all remaining time for every phase.

### Agent roles and responsibilities

| Agent | Methodology requirement | HackBot implementation | Gap |
|-------|------------------------|----------------------|-----|
| Recon Agent (20) | Returns: notes, endpoint inventory, feature inventory, tech inventory, JS inventory, leads, coverage status | Returns: `AgentResult` with `output` (free text), `findings`, `leads`, `notes`. No structured inventories. | No structured output. Agent writes ad-hoc text. Runner parses nothing from the output. |
| Recon Creative (21) | Reviews recon results. Returns new research tasks to Recon. | Runs as independent agent. Gets notes as context. Cannot "return tasks to Recon" — it's a one-shot agent. | No feedback loop — creative can't trigger re-run of recon. |
| Recon Overseer (22) | Returns APPROVED / REWORK_REQUIRED / BLOCKED / HUMAN_REVIEW. Gate before exploit. | Runs as independent agent. Output ignored. No gate mechanism. | NOT A GATE. Output not checked. Recon is never re-run. |
| Security Assessment (23) | Consumes approved recon artifacts. Invokes specialist skills per vuln. One endpoint at a time, one vuln at a time, 20+ variations. | `_run_exploit_phase` loops per vuln from VULN_CHECKLIST. Loads skill per vuln. But `max_iterations=0` and no phase budget means it never starts. | Structurally correct but broken by budget issue. When budget is fixed, this would work. |
| Assessment Creative (24) | Reviews assessment, generates additional test cases. | `_run_exploit_creative` exists. Same issue — never runs. | Never executes. |
| Assessment Overseer (25) | Verifies coverage matches plan. Inspects artifacts. | `_run_exploit_oversee` exists. Same issue — never runs. And even if it did, it's not a gate. | Never executes. Not a gate. |
| Validator (26) | Eliminates false positives. 7-point verification. CIA triad. VALIDATED/REJECTED/etc. | `_run_validate_subdomain` + `_run_validation`. Checks CIA. But finding statuses are `candidate/confirmed/proven/verified/submittable` — not the methodology's statuses. | Different status model. No NEEDS_MORE_EVIDENCE or HUMAN_REVIEW_REQUIRED. |
| Impact Review (27) | Separate from validator. Escalates impact. Chains findings. | `_run_escalation` combines impact review + escalation into one global step. No finding chaining. | Merged with escalator. No cross-finding chaining. |
| Reporter (28) | Title, summary, prerequisites, steps, HTTP evidence, expected/actual, impact, severity. | `_run_reporting` generates reports. Report template exists. | PARTIAL — template exists but quality depends on what the agent writes. No mechanical enforcement of report sections. |

### Agent Handoff Contract (Section 33)

| Required in handoff | Status | Detail |
|--------------------|--------|--------|
| Target identifier | IMPLEMENTED | hostname passed to each phase method |
| Authorized scope | IMPLEMENTED | ScopeEnforcer attached to all tools |
| Current assessment phase | PARTIAL | Phase name logged. Not in agent context. |
| Relevant knowledge files | PARTIAL | `_build_context` loads notes and phase outputs. But not structured per the contract. |
| Assigned task | IMPLEMENTED | Task prompt built per phase |
| Available test resources | PARTIAL | Accounts loaded. But no structured resource list. |
| Applicable skill references | IMPLEMENTED | Skill loaded per vuln class |
| Existing evidence | PARTIAL | Findings list passed. Not per-endpoint evidence. |
| Expected deliverables | MISSING | Agent not told what structured output to produce |
| Safety constraints | PARTIAL | In system prompt. Not per-task. |
| Completion criteria | MISSING | No explicit "you are done when..." criteria per phase |

| Required in return | Status | Detail |
|-------------------|--------|--------|
| Task status | MISSING | AgentResult has `success` bool only |
| Work completed | PARTIAL | `output` is free text |
| Files updated | MISSING | Not tracked |
| Evidence references | MISSING | Not returned per-task |
| New observations | PARTIAL | In `notes` list |
| Outstanding questions | MISSING |
| Newly generated tasks | MISSING | No task generation mechanism |
| Blockers | MISSING |
| Recommended next phase | MISSING |

---

## 29. Coverage Tracking

| Requirement | Status | Detail |
|-------------|--------|--------|
| Endpoint x vulnerability matrix | IMPLEMENTED | CoverageMatrix class |
| Track per asset | WRONG | Single global matrix. Not per-subdomain. |
| Track per feature | MISSING |
| Track per role | MISSING |
| Track per auth state | MISSING |
| Track per ownership boundary | MISSING |
| Track skill invocation | MISSING |
| Track candidate validation | PARTIAL | Findings have status. Not in coverage matrix. |
| Completion = resolved test cases, not request volume | MISSING | No completion calculation at all |
| Report blocked/unassessed separately | MISSING |

---

## 30. Recursive Discovery Management

| Requirement | Status | Detail |
|-------------|--------|--------|
| New feature → add to inventory | MISSING | No automatic inventory update from agent discoveries |
| Deduplicate against existing | PARTIAL | Endpoint dedup in coverage.json (by key) |
| Generate assessment tasks from new discovery | MISSING | No task generation |
| JS reveals new page → re-enter recon loop | MISSING | Mentioned in prompt text. No mechanical loop. |
| Dedup + explicit completion criteria to prevent infinite loops | MISSING |

---

## 31. Human Intervention Protocol

| Requirement | Status | Detail |
|-------------|--------|--------|
| `request_human_review` tool | IMPLEMENTED | Tool exists, writes to file |
| Structured request format | MISSING | Tool takes free text, not the structured format |
| Pause affected task | MISSING | Agent continues after requesting review |
| Don't repeat same request | MISSING | No dedup for human review requests |
| Specific triggers (CAPTCHA, MFA, scope ambiguity, etc.) | MISSING | No mechanical trigger — depends on agent deciding to call the tool |

---

## 32. Skill Registry

| Requirement | Status | Detail |
|-------------|--------|--------|
| Registry mapping skill IDs to files | PARTIAL | `VULN_CLASS_TO_SKILL` dict in loader.py. But not a persistent file. No runtime registry. |
| Per-entry: purpose, inputs, outputs, prereqs | MISSING | Just name → file mapping |
| Record invocation status | MISSING | No tracking of which skills were actually invoked |
| Record unavailable skills as coverage gaps | MISSING | Silently skips missing skills |

---

## 34. Definition of Done

| Requirement | Status |
|-------------|--------|
| Recon reviewed by overseer | NOT A GATE — overseer runs but output ignored |
| Functionality documented | AD HOC — depends on agent |
| Skills invoked | PARTIAL — exploit phase loops through checklist |
| Coverage recorded | PARTIAL — global matrix, missing per-asset |
| Leads resolved | MISSING — no lead tracking system |
| Findings validated or rejected | IMPLEMENTED — validation + disagreement check |
| Findings reported | IMPLEMENTED |
| Blocked coverage identified | MISSING |
| Human review resolved | MISSING — no resolution tracking |
| Completion overseer approved | MISSING — no completion review |

---

## SUMMARY: Critical Gaps

### Must fix (the bot literally cannot follow the methodology without these):

1. **Phase budgets** — `_phase_duration()` returns ALL remaining time. Every phase must have a capped budget so all 8 (or 11) phases actually execute per subdomain.

2. **Overseer agents must be GATES** — Recon overseer must return APPROVED/REWORK_REQUIRED, and the runner must check the return and re-run recon if needed. Same for assessment overseer. Currently they're decorative.

3. **Per-subdomain state and coverage** — Coverage matrix, endpoints, and state must be per-target, not global. The methodology explicitly requires per-asset tracking.

4. **Structured agent output** — Agents return free text. The runner doesn't parse anything from agent output. The methodology requires structured handoff data (task status, files updated, evidence references, blockers, recommended next phase).

5. **Category C hosts (404/5xx) should NOT be auto-killed** — Pre-triage currently skips ALL 404s. Methodology says to still run waymore, dorks, tech fingerprint, CVE checks.

### Should fix (methodology says these are required but bot could function without):

6. **Missing pipeline stages** — Need: INITIALIZATION (per-asset state setup), IMPACT REVIEW (separate from escalator), COMPLETION REVIEW (final gate).

7. **Assessment status model** — Need 9 statuses (PENDING through HUMAN_REVIEW_REQUIRED), not the current 5 (untested/dead/partial/skipped/confirmed).

8. **Skill registry** — Need persistent registry tracking what was invoked, what's missing, what's blocked.

9. **14 missing skills from checklist** — account-takeover, MFA, session, JWT, OAuth, API security, websocket, CSP, availability, tenant-isolation, broken-function-level-auth, client-side-security (and user-removed: XSS, CORS, CSRF, open-redirect).

10. **Recursive discovery loop** — When JS reveals new pages, the bot should mechanically re-enter recon. Currently prompt-only.

11. **Human intervention protocol** — Needs structured format, task pause, dedup. Currently just writes free text to a file.

12. **Per-target file structure** — technology.md, features.md, roles.md, permissions-matrix.md, endpoints.jsonl, javascript.jsonl, test-cases.jsonl, leads.md — none of these exist.

13. **Rate limit handling** — No 429 detection or pause mechanism.

14. **Google/DuckDuckGo dorking** — No capability at all. Methodology requires it for Category C hosts.

### Nice to have:

15. **Cookie scope sharing across subdomains** — Code mentions it in prompts but no mechanical implementation.
16. **Small-scope A1-A5 pipeline** — small_scope.py exists but doesn't implement the full permission modeling, feature mapping, test case generation methodology.
17. **Wildcard-to-small-scope transition** — When a wildcard subdomain is a complex app, methodology says transition to small-scope. No code path for this.
