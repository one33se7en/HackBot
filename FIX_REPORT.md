# Fix report — scope, completion gate, state repair, and MTN policy

**Snapshot: 2026-12-19 14:14 IST** · `/Users/one33se7en/HackBot`

This records the follow-up requested after [CODE_ASSESSMENT.md](CODE_ASSESSMENT.md):
fix the scope bypass and coverage/completion gate first, repair inconsistent host state, and
resolve the saved MTN policy conflict before another live scan. **No HackBot scan is running
and no live scan was launched as part of this work.**

## 1. Scope-enforcement bypass — fixed and regression-tested

The observed bypass was a `for` loop containing a `curl` to out-of-scope
`epg.newworldtv.com`. Two weak guards allowed it: `ScopeEnforcer._LOCAL_CMDS` classified
`for`/`while`/`if`/`test`/`[` as a local-only command and skipped inspecting the body;
`_check_banned_http_cmd` only looked at the first token of a pipe-segment.

Changed files: `hackbot/tools/scope.py`, `hackbot/tools/shell.py`,
`hackbot/tools/registry.py` (pass cwd into `check_command`), plus
`tests/test_scope_enforcement.py` (42 tests).

What changed:

- Removed the `_LOCAL_CMDS` early return and per-segment local-command exemption.
  `check_command()` now scans the **entire command** in de-obfuscated and raw forms for every
  URL and requires every normalized hostname to be in immutable scope / the recon allowlist /
  local infrastructure. It covers quotes, backslash escapes, URL-encoded and
  malformed-scheme spellings, scheme-relative URLs, userinfo/parser differentials, trailing
  dots, ports, and rejects unverifiable dynamic hosts (`https://$HOST/...`).
- Executed shell script files (`bash x.sh`, `sh`, `source`, `.`, `./x.sh`, `cd … && bash x.sh`)
  are scanned too (first level, up to 20 KB). Merely `cat`/`ls`/`rm` of a script does not
  trigger a scan, so cleanup is possible. `check_command(command, cwd="")` now accepts cwd;
  the registry shell wrapper passes the tool's `cwd` through.
- `_check_banned_http_cmd` no longer splits on `|`/first token: it detects curl/wget inside
  loops, heredocs, command substitutions/backticks, assignments, background jobs, and common
  wrappers (`sudo`, `env`, `timeout`, `xargs`, `nohup`, `eval`, `sh -c`), plus http/httpie at
  command-word positions. It also reads referenced `.sh/.bash/.zsh/.ksh` files.
- `_check_blocked_commands` detects blocked binaries nested in loops/heredocs.
- Direct regression result:
  - `ScopeEnforcer("*.mtn.com").check_command("for u in https://epg.newworldtv.com/...; do curl -s $u; done")`
    → `BLOCKED: Command targets out-of-scope host 'epg.newworldtv.com'`.
  - `_check_banned_http_cmd(same)` → `"curl"`.
  - `check_command("bash /tmp/probe1.sh")` (the actual incident script) → BLOCKED; reading or
    removing it is still allowed.
  - in-scope loop/heredoc commands and normal recon commands remain allowed.

Limits (documented, not silently assumed):

- This is a strict shell-level policy: out-of-scope URLs anywhere in a shell command are
  blocked, including header/data payload URLs and SSRF metadata host literals. Use
  `http_request` / Burp / browser tools for such payloads (their scope check is on the
  request target).
- It does not cover schemeless bare-host targets passed to non-curl tools (e.g.
  `nmap epg.example`), URLs assembled only at runtime from files/encoded blobs, or
  Python/JavaScript helper scripts executed via the shell. There is no OS-level egress
  firewall. This closes the recorded incident class and the covered shell/script routes,
  not every conceivable way a subprocess could make a network connection.

## 2. Host coverage and completion gate — fixed

Changed files: `hackbot/coverage.py`, `hackbot/wildcard_scope.py`,
`hackbot/tools/registry.py`, plus `tests/test_completion_gate.py` (10 tests).

### Coverage is now host-qualified

- New host context is bound in `_get_coverage_tools(..., hostname=...)` and flows from the
  phase `scope` via `get_phase_tools`. `add_coverage_endpoint`, `record_coverage_test`,
  `get_untested`, `get_coverage_stats`, `ensure_endpoint`, and `_is_vuln_tested` now store/filter
  endpoints with the normalized host (`https://host/path`) and use a real label-boundary
  match, so `a.test` no longer matches `nota.test`.
- `get_coverage_stats(hostname)` and `get_untested(..., hostname)` actually filter by hostname.
  `mark_na(hostname, ...)` only modifies that host's rows. Global stats remain available when
  no hostname is supplied.
- Exploit-phase endpoint registration now happens before applicability filtering (with the
  host-qualified keys), so `mark_na` marks the correct host rows and later phases see the
  right matrix. Path-only legacy rows never satisfy a host's coverage.

### Completion gate is now substantive

`WildcardScopeRunner._finish_completion_review()` now refuses to mark a host PASSED unless:

- all required phases are `PASSED` or explicitly `NOT_APPLICABLE` (initialization, recon,
  recon creative, recon overseer, security assessment, assessment creative, assessment
  overseer, validator, impact review, reporter);
- host-local coverage exists (`total_cells > 0`);
- no coverage cells are `PENDING`, `IN_PROGRESS`, `POTENTIAL_FINDING`, or
  `HUMAN_REVIEW_REQUIRED`; and
- there are no pending human reviews.

If any condition fails, state becomes `completion_review: INCOMPLETE`, so the resume path
does not skip that host. A static fast-path may explicitly call with
`require_coverage=False` after marking exploit phases `NOT_APPLICABLE`; this is the only
coverage-exempt completion path. Regression tests cover missing coverage, pending coverage,
another host's coverage, pending human review, full pass, and the explicit static exemption.

## 3. Inconsistent host state — repaired

[STATE_REPAIR_REPORT.md](STATE_REPAIR_REPORT.md) lists every change. Implementation:

- Backed up every modified state file as `state.json.bak-repair-20261219` beside the original.
- Re-evaluated all 23 `engagements/wildcard_mtn.com/work/targets/*/state.json` files against
  the new gate.
- **All 22 records that previously said `completion_review: PASSED` failed the new gate and
  were downgraded to `INCOMPLETE`** (some had non-PASSED phases, some had 0 host-local
  coverage, some had unresolved coverage cells). Reasons and previous completion object are
  preserved in each file under `completion_review_repair`.
- The one record already non-PASSED (`ci.onetv3.mtn.com`, security assessment IN_PROGRESS)
  was left untouched. No evidence/artifacts were deleted.
- After repair: completion status distribution is **22 INCOMPLETE, 1 PENDING, 0 PASSED**.
  A future scan will no longer skip any of the 22 invalid completions.

## 4. MTN policy conflict — decision recorded, HOLD stands

[MTN_POLICY_REVIEW.md](MTN_POLICY_REVIEW.md) was updated after a live public re-check
(19 Dec 2026). Summary:

- **Scope question resolved against `*.mtn.com`:** current HackerOne scope data, official CSV,
  anonymous GraphQL structured scopes/version history and a mirror contain **no `*.mtn.com`**
  asset. There are no wildcard entries covering `mtn.com`. `mtn.com` and `www.mtn.com` are
  separate in-scope (bounty-ineligible) domains, but there is no wildcard authorization.
- **Automation permission remains prohibited:** the live program policy still says
  “Make use of any kind of automated scanning software.” is prohibited; no exception or
  written permission was found.
- **Resolution: HOLD.** Do not run HackBot or send automated scanning traffic to MTN until the
  file's required evidence exists: a current in-scope target naming the exact host(s) plus
  explicit dated written permission from MTN/the program allowing automated scanning (or a
  live changed policy) and an operator approval record. The file includes the exact checklist
  and caveats. No traffic was sent during this re-check.

## 5. Verification

- `python3 -m unittest discover -s tests` → **Ran 76 tests in 1.23s — OK**
  (`test_harness_regressions.py` 14, `test_audit_regressions.py` 10,
  `test_completion_gate.py` 10, `test_scope_enforcement.py` 42; totals sum to 76).
- `python3 -m compileall -q hackbot` → OK.
- `pyflakes` on touched files → no undefined names; only legacy unused-import/style warnings.
- The recorded scope reproduction is blocked by both the scope and shell guards; in-scope
  commands still pass; full regression suite passes.
- `ps` confirms no `hackbot hunt/resume` controller or scan worker is running.

Remaining issues intentionally not covered by this requested pass: non-shell egress paths
need equivalent adapter-level enforcement; overseer gates are still free-text substring
decisions; completion gate does not inspect leads or structured report quality; D/E/C handling
and budget adequacy remain as described in [CODE_ASSESSMENT.md](CODE_ASSESSMENT.md). No new
live scan should occur without resolving the authorization HOLD.
