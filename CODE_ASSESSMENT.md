# HackBot — full code assessment

**Assessment snapshot: 2026-12-19 13:58 IST** · `/Users/one33se7en/HackBot`
Supersedes the earlier 12:46 draft in this path. The companion design contract is
[SHOULD_MINDMAP.md](SHOULD_MINDMAP.md); the earlier implementation snapshot is [MINDMAP.md](MINDMAP.md).

> **Fix-status update (14:14 IST):** the scope-enforcement bypass (§3.1), host-coverage/completion
> gate (§3.2–3.3) and persisted state inconsistency (§4) were fixed in the follow-up pass; see
> [FIX_REPORT.md](FIX_REPORT.md) and [STATE_REPAIR_REPORT.md](STATE_REPAIR_REPORT.md). Test suite is
> now 76 tests, all passing. The MTN policy decision remains **HOLD** (see
> [MTN_POLICY_REVIEW.md](MTN_POLICY_REVIEW.md)). Sections below preserve the 13:58 assessment
> evidence; treat §3.1–3.3 and §4 as the fixed baseline rather than open items.

## Verdict

The project is a genuine, testable autonomous-assessment harness, not a mock. The core
orchestration runs end to end and **24 tests now pass**. It is **not yet safe or correct enough
to call a complete one-hour assessment successful**. Two hard failures dominate:

1. A live scan produced an **out-of-scope request attempt** through a shell-loop bypass; the
   controller was stopped after this was observed.
2. The pipeline can mark a host complete with almost all coverage unresolved; the newly
   written completion helper still only checks phase statuses, not coverage or human reviews.

There is **no HackBot controller or scan worker running at this snapshot time**. Do not resume
the same engagement as if the last run completed successfully without repairing the findings below.

---

## 1. Scope and verification method

- Read all 34 active Python files, both test files, configuration, skills, prompts, methodology,
  monitor notes, and representative engagement state. Current code: **13,928 Python lines**.
- Static checks: `python3 -m compileall -q hackbot` passes; all package modules import;
  `pyflakes` reports only unused imports / missing-f-string-placeholder style warnings.
- Tests: `python3 -m unittest discover -s tests` → **Ran 24 tests … OK** (1.16 s).
  `tests/test_harness_regressions.py` covers budgets, notes binding, inventory, observations,
  engine quality/auth guards, managed processes; `tests/test_audit_regressions.py` covers the
  host-scope, small-scope, completion-gate, evidence-step, CLI and metrics fixes below.
- Isolated probes (temporary dirs only) and a full **stub-LLM wildcard smoke test**:
  one Category-A host traversed initialization → all 11 host phases → global floors,
  validation, disagreement, escalation, report, finalization. It made 13 fake model calls and
  ended with `completion_review = PASSED`. This validates wiring, not real-model correctness.
- Preflight evidence from this session: DeepSeek chat calls to `deepseek-chat`,
  `deepseek-reasoner`, and `deepseek-flash` returned HTTP 200 (key loaded from `~/.zshrc`);
  Brave CDP 9222, Burp proxy 8080, Burp MCP 9876 reachable; all 18 RPC tool names used by
  `BurpMCPClient` exist in the live 27-tool MCP catalog; subfinder, httpx, ffuf, katana,
  and waymore are executable. Telegram tokens are unset, so notifications are intentionally
  silent.

## 2. What currently works

- CLI dispatch: `hunt`, `resume`, `status`, `findings`, `skills` render; `hunt`/`resume` select
  small/wildcard/freeform runners correctly for normal target strings.
- Wildcard orchestration: enumerate → classify → group → per-host 11-phase state machine →
  global post-processing. Phase states, host state files, phase outputs, findings/evidence
  directories, observations, skill registry and metrics are produced.
- Budgeting infrastructure is now real: weighted per-host plan, per-phase ledger, global
  post-processing allocation, phase-scoped batch budgets, deadline-aware engine sleeps and
  API timeout, tool/command timeout clamping, and rejection of background commands in timed
  phases. Host runtime was observed advancing past RECON to all later phases in one-hour runs.
- Host-bound notes, per-host state, inventory merge from scanner output and management of
  subfinder→httpx as a runner-owned subprocess are implemented.
- Observations (`save_observation` / `list_observations`) provide a durable home for low/info
  exposures without weakening the finding gate.
- A full 11-phase stub run passes. Existing on-disk engagement has 23 target state files,
  420 inventory rows, 22 completion-passed hosts, 2 candidates, 2 findings, 1 rejected and
  1 observation.

## 3. Critical/high-severity gaps still present

### 3.1 Scope enforcement can be bypassed through shell control flow — live incident

`ScopeEnforcer._LOCAL_CMDS` treats commands beginning with `for`, `while`, `if`, `test`, or `[`
as local-safe and returns immediately without inspecting their bodies
(`tools/scope.py:107-112,160-166`). `_check_banned_http_cmd` only splits on `|` and sees the
first token (`tools/shell.py:47-60`).

Reproduction with the actual classes at this snapshot:

```
ScopeEnforcer("*.mtn.com").check_command(
  "for u in https://epg.newworldtv.com/services/program/json; do curl -s $u; done")
  -> ""                      # allowed
_check_banned_http_cmd(same command) -> None
direct `curl https://epg.newworldtv.com/x` -> correctly BLOCKED
```

[SCAN_MONITOR_NOTES_2026-12-19.md](SCAN_MONITOR_NOTES_2026-12-19.md) records this actually
happening while assigned to `ci.onetv3.mtn.com` (RECON CREATIVE ran `/tmp/probe1.sh`; an
out-of-scope target was first in its loop). The scan was stopped with Ctrl-C after the
violation. Root fix must be structural: enforce scope inside every network-capable adapter,
not via command-string heuristics; do not treat control-flow constructs/heredocs/scripts/
variables as local safe, and preferably remove general-purpose shell HTTP entirely.

### 3.2 Completion does not mean coverage — 8.2% coverage was declared complete

`_finish_completion_review` (added during this assessment, `wildcard_scope.py:1992-2019`) checks
only phase statuses. The completion block above it reads coverage into local variables and
prints it, but does not fail completion when cells are PENDING or when `cov_total == 0`.
The monitor notes record `cg.onetv3.mtn.com` finishing all 11 phases with **203/2465 cells
(8.2%) tested**, 2262 PENDING, and zero current-host endpoint keys in the legacy coverage file.
`appx.developers.mtn.com` likewise completed at **8.3%**. Completion must be derived from
resolved host-local coverage, unresolved leads, evidence disposition and pending human reviews,
not from phase booleans alone.

### 3.3 Coverage is still engagement-global at the agent-facing API

`CoverageMatrix.get_coverage_stats(hostname)` and `get_untested(..., hostname)` accept a
hostname but do not filter on it (`coverage.py:184-240`); `mark_na(hostname, ...)` skips
method-prefixed keys like `GET /x` when a hostname is supplied (`coverage.py:157-182`, probe
affected 0 rows). The live scan notes confirm the same symptom: one host's stats caused
`security_assessment` to think `dev.developers.mtn.com` had “no untested applicable vulns”.

We added a host-qualified check in `_is_vuln_tested` (`wildcard_scope.py:3868+`) so path-only
legacy rows no longer suppress a class for every host, and per-host validator/escalator now
match a finding's `endpoint` as well as optional host fields. Those are mitigations, not the
needed redesign: the canonical coverage must live at `work/targets/<host>/coverage.json` (or
every cell must be host-qualified), and all stats/untested/mark-N/A queries must be host-local.

### 3.4 Overseer gates are suggestions, not mechanical gates

`_parse_overseer_verdict` does substring matching on free text and defaults to `APPROVED` when
no keyword appears (`wildcard_scope.py:2073-2084`). There is no structured verdict field
required from the model, and the gate does not verify objective criteria (endpoint inventory
exists, required JS fetched, coverage actually recorded). Monitor notes record the recon
overseer saying endpoints/coverage/JS were missing and the pipeline still advancing; the
assessment overseer diagnosed 8.2% coverage and the pipeline still marked the host complete.
Verdicts must be typed, validated and visibly recorded in host state; absence/ambiguity must
block, not approve.

### 3.5 The budget scheduler runs, but allocates unusably small slices

The new fair-share model yields `360 s` per host for 222 remaining hosts, divided by weights
into roughly 1–2 minute phases and 17–18 second exploit batches (scan notes). Consequently
agents report being cut off mid-tool (`"Phase deadline reached before tool execution."`),
download zero JS artifacts, mark coverage-only bulk columns, and rush hosts. This meets the
mechanical “every phase got a slice” rule but fails the intent that a phase must be able to do
meaningful work. Prefer deferring a host explicitly when its slice is below a minimum viable
budget, count only genuinely untested relevant hosts, and reserve a local commit window.

### 3.6 Host classification and handling still contradict the methodology

`run()` filters Category C out before `_assess_subdomain` (`wildcard_scope.py:1152`); the
in-method C branch is unreachable. D/E receive only the shared ~120 s “404/5xx/blank” prompt.
This drops or flattens categories that the methodology requires to receive category-specific
recon. The intended model is in [SHOULD_MINDMAP.md](SHOULD_MINDMAP.md) §4.

### 3.7 Path and cwd isolation is weak; real runs drift into repository files

- `tools/files.py` accepts absolute paths and unnormalized `..` for read/write/list; probes read
  `/etc/hosts` and listed `/tmp` from inside an engagement. Model tools are not jailed.
- The monitor notes record agents using repository-relative `work/...` and creating
  `/Users/one33se7en/HackBot/work/...` instead of the engagement directory.
- `CommandCenter` eagerly creates `engagements/<raw target>/memory` (we observed a stray
  `engagements/*.mtn.com/memory`) while the wildcard runner uses `engagements/wildcard_mtn.com`.
- Shell `cwd` defaults to the process cwd; there is no canonical-engagement-root injection.

### 3.8 Authorization/policy is not a code-level gate; unsafe actions are not bounded

The CLI has no authorization/policy input; safety exists in prompt text. `VULN_CHECKLIST`
includes `denial_of_service` (line 161); monitor notes observed `admin/admin`, `test/test`,
`demo/demo`, `guest/guest` login guesses. Before any next live run: gate on explicit
authorization/program policy, disable availability testing by default, cap/forbid default
credential guessing unless policy explicitly permits it, and record CAPTCHA/missing
scope/human-review blockers. The saved [MTN_POLICY_REVIEW.md](MTN_POLICY_REVIEW.md) documents
a program-policy conflict (automated scanning prohibited; wildcard/asset eligibility mismatch).

## 4. Data-integrity debt left from earlier runs

At 13:56: of 23 target state files, **22 say `completion_review: PASSED`** while **7** have at
least one other phase not PASSED (for example, completion PASSED with `recon: IN_PROGRESS` or
`assessment_overseer: BLOCKED`). The earlier code paths copied those values into state. Our
new completion gate prevents new ones only when its code is actually loaded; it does not
repair existing state. Before resuming, reset inconsistent hosts to their true incomplete
state (or rebuild from artifacts) — otherwise the resume path skips them again.

## 5. Fixes applied during this assessment window

Earlier concurrent edits plus the patches in this assessment produced and are now covered by
tests:

- per-host phase budgets / global post-processing shares / batch sub-allocation / deadline-aware
  engine timeout & sleep / managed subfinder→httpx / inventory and observations;
- budget-exhausted phases write `SKIPPED`, and completion requires all phases to PASS
  (`_finish_completion_review`); static fast-path marks inapplicable phases `NOT_APPLICABLE`;
- `_is_vuln_tested` counts only host-qualified rows; per-host validator/escalator match
  finding endpoints;
- small scope: correct last-step prompt IDs, all skill names resolve, coverage tools use the
  34-class small-scope matrix;
- evidence promotion is one step at a time; `findings` CLI lists nested `*/finding.json`;
  metrics token totals use phase counters (observed old total was 0; phase sum ≈14.95 M).
- 24 tests pass after these changes (also ran the full stub-LLM 11-phase smoke test).

Not yet fixed: the scope-enforcement bypass (§3.1), completion-over-coverage (§3.2), host-global
coverage API redesign (§3.3), typed overseer gates (§3.4), slice adequacy (§3.5), category
handling (§3.6), path isolation (§3.7), authorization gating (§3.8), state cleanup (§4),
and the old documentation cleanup.

## 6. Code-level map of the main current flow

```text
main.py / hackbot/cli.py
  → HackBotConfig.load (YAML + ${ENV})
  → CommandCenter.run (command_center.py:81)
      ├─ small    → SmallScopeRunner.run (small_scope.py:514)
      ├─ wildcard → WildcardScopeRunner.run (wildcard_scope.py:1046+)
      ├─ freeform → FreeformRunner.run (freeform_scope.py:370)
      └─ other    → legacy P00–P11 path (not the supported path)
  → AgentEngine.run (agents/engine.py:812+)
      → DeepSeek chat.completions → tool calls → scope/profile guard → tool adapter
      → phase output / notes / coverage / evidence / state on disk
```

Key budget anchors in the current wildcard runner: `_HOST_PHASE_WEIGHTS` (:887),
`_HOST_PHASE_CAPS` (:897), `_GLOBAL_PHASE_*` (:908-926), `_PHASE_TOKEN_BUDGET = 0` (:983),
`_build_host_phase_budgets` (:999), `_current_phase_budget` (:1018+),
`_resolve_phase_duration` (:3963+), `_time_check` (:3984+), `_finish_completion_review` (:1992).
The full normative target is [SHOULD_MINDMAP.md](SHOULD_MINDMAP.md); compare future patches
against that document, not the stale descriptions in `AUDIT.md`/`CONTEXT.md`.

## 7. Recommended next actions, in order

1. **Stop the safety bleeding:** fix scope enforcement at every adapter, remove shell loops
   from “local-safe”, add regression tests that reject out-of-scope URLs in loops/heredocs/
   scripts/substitutions, and never launch another live scan while the saved policy conflict is
   unresolved.
2. **Make completion truthful:** require host-local coverage resolution, pending-review
   resolution, and explicit gate evidence; repair the 7 inconsistent state directories.
3. **Make coverage truly host-local in all APIs and tools**, not only in `_is_vuln_tested`.
4. **Turn overseers into typed gates** with verified criteria and default-deny behavior.
5. **Fix budget adequacy** (defer instead of running shallow hosts, commit window, count only
   genuinely untested relevant hosts) and category handling.
6. **Harden file/shell containment**; add authorization-gate checks and policy/DoS/default-cred
   constraints.
7. Re-run the 24 tests plus the stub smoke; only then consider an explicitly authorized,
   policy-compliant live run.
