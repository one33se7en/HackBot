# HackBot — how things SHOULD work

**Normative operating model · 2026-12-19 13:58 IST**

![HackBot SHOULD-work mind map](output/pdf/hackbot-should-mindmap.png)

This is the model to reason from before changing or judging HackBot. It is intentionally
**normative**: *should*, *must*, and *never* describe the contract, not a claim about the
current implementation. The current gaps are recorded in [CODE_ASSESSMENT.md](CODE_ASSESSMENT.md).

Sources of intent, in priority order: direct user rules (including
[CHAT_EXPORT_CONTEXT.md](CHAT_EXPORT_CONTEXT.md)), the methodology in [1.md](1.md), and the
capability contracts implied by the live module surface.

---

## 0. One-sentence model

**An operator authorizes an exact asset root and a time box; a runner-owned state machine
advances one host through gated phases; each phase is a fresh, tool-limited agent session
inside an immutable scope; every real observation becomes host-scoped state, coverage, or
evidence; and only a fully resolved host may be marked complete.**

The runner owns the workflow. The LLM owns the judgement inside the current phase. Tools
own the enforcement. Files own the truth.

---

## 1. The SHOULD mind map

```mermaid
mindmap
  root((HackBot SHOULD))
    Operator Contract
      explicit authorized scope
      hard wall clock budget
      hunt resume status report
      authorization before traffic
    Control Plane
      CLI and config
      CommandCenter chooses runner
      runner owns state time gates
      model cannot advance the phase
    Wildcard Pipeline
      subfinder then httpx only
      classify A to E
      one host at a time depth first
      11 ordered phases
      complete or explicitly deferred
    Phase Contract
      objective and deliverables
      known context only
      allowed tool profile
      time slice and stop rules
      entry and exit gate
    Agent Kernel
      DeepSeek chat plus tools
      real observation loop
      bounded timeouts and retries
      compacted context
      evidence drives next action
    Tool Plane
      typed least privilege tools
      scope enforced at every egress
      Brave and Burp path
      runner-owned recon processes
      host bound files and notes
    Knowledge Plane
      canonical per-host state
      endpoint by class coverage
      finding lifecycle with evidence
      observations separate
      resume only really complete work
    Safety and Quality
      fail closed on scope doubt
      no fuzzers or wildcard client bugs
      no policy prohibited actions
      no credentials in notes
      no fake PASSED status
    Definition of Done
      all gates passed
      coverage resolved per host
      findings validated or rejected
      report ready
      metrics and state saved
```

**Mnemonic:** *Authorize → Runner → Host → Phase → Agent → Tool → Observation → Gate → Persist.*

---

## 2. Operator contract (preconditions)

1. **Authorization first.** The operator must have an authorized target root and program
   policy that permits the intended activity. Policy conflicts or ambiguity mean **no target
   contact**; the harness fails closed. Authorization, scope coverage, and bounty eligibility
   are separate facts.
2. **One immutable scope per run.** Wildcard root `*.mtn.com` means exactly MTN subdomains
   (plus explicitly allowed recon sources, never arbitrary third-party hosts). Normalize
   hostnames (lowercase, strip trailing dot, resolve URLs), reject scheme/userinfo tricks, and
   apply the same check in every outbound adapter.
3. **Wall-clock budget is a promise.** `-d 1h` is a bounded engagement, not a target hint.
   When the deadline is close, stop starting new work; reserve a fixed tail for validation and
   reporting; make all sleeps, API calls, shell commands, browser calls, and subprocesses
   respect what remains.
4. **No artificial context starvation.** Do not impose a token cap or arbitrary global
   iteration cap as the primary stop condition. Context capacity and model judgement are not
   budget policy; wall-clock phases and hard deadlines are.
5. **Run the bot, don't replace it with manual hacking.** Operator-facing commands are
   `hackbot hunt`, `resume`, `status`, `findings`, and `skills`; use the installed `hackbot`
   entry point for engagements. Configuration comes from `config.yaml` plus environment
   expansion.
6. **No stealth about the ending.** A run ends explicitly: complete, budget-exhausted,
   blocked, cancelled, or error. "Idle", "no findings yet", or "everything PASSED" are not
   indistinguishable terminal states.

---

## 3. Control plane and ownership

| Actor | Owns | Must not own |
|---|---|---|
| CLI / operator | target, scope, duration, instructions, config, human decisions | hidden phase sequencing |
| CommandCenter | selecting the right runner for the mode | performing model work itself |
| Runner (`WildcardScopeRunner`, `SmallScopeRunner`, `FreeformRunner`) | budgets, ordering, gates, phase state, persistence, resume | target truth claims without tool evidence |
| `AgentEngine` | one bounded model↔tool conversation, context compaction, timeout handling | deciding the next phase or whether a host is complete |
| Prompt/skill docs | phase task, methodology, allowed actions, expected deliverables | replacing mechanical guards |
| Tool adapters | scope/path/timeout enforcement and concrete execution | silently discarding failures |
| Files/state | canonical truth, provenance, replayability | stale cross-host or cross-run facts |

- **Pure runners.** Starting a run creates a clean per-run state machine; resume reads that
  machine and continues only unfinished work. Old success must never be inferred from a stale
  directory name, an old provider response, or an old phase output alone.
- **One-writer truth.** A host's phase status, notes, coverage, and evidence have one
  canonical location. The agents may read a concise summary, but the canonical artifacts remain
  authoritative.
- **Stable phase identity.** Phase IDs used by prompts, states, tool profiles, tests, and
  reports must match exactly. No dead legacy branches that silently fall through to generic
  prompts.
- **One live pipeline.** Legacy P00–P11 files are history unless deliberately selected as the
  supported path. `status` must never display a different list of phases from the runner that
  actually ran.

---

## 4. Wildcard assessment: the shape that SHOULD run

### 4.1 Global asset discovery

1. **Runner-managed enumeration only:** `subfinder` → `httpx`. The runner spawns them with
   typed argument arrays, no LLM sleep/poll loop, direct (no Burp) networking, a hard
   deadline, process-group cleanup on timeout, and result counts. Enumeration does not run
   vulnerability tests or finding demands.
2. **Inventory merge:** every probe result is merged by normalized hostname into
   `work/subdomains.json`; a resumed run merges scanner output even when the file already sorts
   an older set. Never lose hosts silently.
3. **Classify A–E only:** A interactive application, B authentication-gated, C minimal/error,
   D redirecting, E specialized/API/docs/storage. Do not reintroduce the old
   `dead/static/app/auth/reg/redirect` triage vocabulary.
4. **Depth-first, one host at a time.** Complete the required host pipeline before the next
   host. No batch-triage-first shortcut and no "interesting host" short list.
   **Every live in-scope host is accounted for** — assessed, explicitly deferred as
   incomplete because of budget, or blocked; never silently dropped.
5. **Category-aware, not category-erased.** A/B get the full pipeline. C is not equivalent to
   dead: methodology says it still gets low-cost discovery (history/dorks/CVE checks) before
   its disposition. D/E get their category-specific recon, not a copy of the A/B prompt and not
   an automatic "no surface" verdict.
6. **Useful deduplication, not blind skipping.** Wildcard DNS catch-alls and exact duplicate
   responses may be collapsed with evidence. Recognised clones (staging/prod copies of the
   same application) should be fingerprinted and fast-tracked, but their identity, reason, and
   any shared state must be recorded. "We already tested something similar" is not a skip
   reason by itself.

### 4.2 Mandatory per-host sequence — 11 phases, hard ordered

| # | Phase | Purpose | Exit gate |
|---|---|---|---|
| 1 | Initialization | Create/repair the host workspace; set target identity, category, start state | state files exist, budget attached |
| 2 | Recon | Map app purpose, tech, auth, roles, features, endpoints, JS, docs; evidence-backed notes | required inventories present and attributed to this host |
| 3 | Recon Creative | Independent second look for missed surface/JS/auth paths; produce leads | new leads recorded or explicit "none" |
| 4 | Recon Overseer | Adversarial review of completeness; verdict APPROVED / REWORK_REQUIRED / BLOCKED / HUMAN_REVIEW_REQUIRED | **typed verdict**, not a prose substring; reject incomplete recon |
| 5 | Security Assessment | Test observed, applicable endpoint×class pairs against real surfaces; persist each real test | every attempted cell recorded; untested application surface admitted |
| 6 | Assessment Creative | Look for missed exploitation paths and chained probes | leads recorded, not just narrative |
| 7 | Assessment Overseer | Audit coverage, evidence, and rationale; can require rework or block | **typed gate**; incomplete coverage must block |
| 8 | Validator | Reproduce from scratch; actively try to disprove; preserve counterevidence | validated/rejected/inconclusive status with required artifacts |
| 9 | Impact Review / Escalator | Maximize supported impact; propose chains; keep severity honest | supported impact and severity recorded |
| 10 | Reporter | Produce submission-ready report for validated findings only | required report sections + HTTP request evidence |
| 11 | Completion Review | Verify the definition of done and close the host state | only complete when all gates/coverage/evidence are resolved |

**Gate law:** a phase's own report cannot mark it approved. Gates are mechanisms: they read
structured state/artifacts and may return `REWORK_REQUIRED`, `BLOCKED`, or
`HUMAN_REVIEW_REQUIRED`. The runner must honor the result. A BLOCKED phase ends that branch, not
the whole engagement.

**Completion law:** `completion_review = PASSED` means *every required phase actually ran and
passed, coverage is resolved (no untested applicable cells), evidence is persisted, leads are
disposed, human reviews are resolved, and no phase is merely skipped*. It is never inferred from
elapsed time, a present directory, or a prose claim. If a budget cuts work short, mark the
host `INCOMPLETE`/`BLOCKED` (never PASSED) and put it back on the queue for resume.

### 4.3 After all hosts

1. Submission floors and policy-based auto-rejections (with recorded reasons).
2. Global validation / disagreement review / impact escalation over the remaining findings.
3. Reports only for validated/submittable findings.
4. Final metrics, state, memory, and an honest run summary. Partial host lists must be visible
   in that summary.

---

## 5. Budget and termination model

- **One engagement clock** starts at the beginning of `run()`. Deadline = start + requested
  duration. Reserve a fixed post-processing tail (currently 300 s).
- **No token cap**; no arbitrary total-iteration cap. Use completion criteria plus wall-clock
  boundaries to stop a phase.
- **Host slice:** after reserve, give the current host a bounded share so the first host cannot
  consume the engagement. Prefer a **minimum viable slice** (large enough that all 11 phases
  can actually do something) over spraying many hosts with 6-minute shallow checklists; when
  time cannot support a host, mark it deferred and move on or stop. Count only genuinely
  unfinished relevant hosts when computing the share.
- **Phase slice:** allocate the host's slice across the 11 phases by weight/caps. Every phase
  gets a positive enforceable share; later phases are not optional.
- **Batch slice:** all exploit batches inside Security Assessment share that phase's one
  deadline. Do not let one batch consume another batch's time, and do not claim a class was
  "tested" merely because its time slice was zero.
- **Every blocking operation is bounded:** HTTP client, browser/Playwright, Burp MCP, shell
  command, spawned subprocess, sleeps/backoff. Clamp each to the remaining phase time before
  execution; never let a 300 s default call overrun a 20 s phase.
- **No background commands in timed phases.** Long recon processes are runner-owned foreground
  jobs with process-group termination and explicit partial-artifact status.
- **Reserve a short local-persistence grace window** near the deadline for notes, coverage and
  evidence writes; no new target traffic.
- **Healthy deadline behavior:** when time is almost gone, tell the agent to save and stop.
  A cutoff must leave state `SKIPPED`/`INCOMPLETE`, never `PASSED`. Termination during a run is
  terminal for that phase; resume must not treat it as complete.

---

## 6. Agent session and tool contract

### 6.1 What a phase agent should receive

- target, immutable scope, current host, phase name/objective;
- deadline and elapsed/budget; the exact deliverables and stop criteria;
- a concise known-state summary (notes tail, endpoints, coverage stats, leads, prior
  verdicts, current findings) rather than forcing 10 discovery turns;
- the applicable skill/methodology files and tool schemas for this phase only;
- safety constraints and explicit instructions on evidence format and persistence.

It should not receive the whole engagement transcript, unrelated hosts' files, stale phase
outputs, or free rein over all tools.

### 6.2 The loop

1. Model receives messages and chooses a tool call (or a final answer).
2. Runner validates schema, phase profile, scope, and budget **before** dispatch.
3. Tool adapter executes with a deadline; output is compressed only after full result is
   persisted locally.
4. Real observations become structured facts/coverage/evidence; never fabricate success.
5. Loop ends at declared completion, budget exhaustion, hard block, or unrecoverable error —
   not by endless re-prompting.

### 6.3 Behavioural guards — they must be mechanical

- **Quality-triggered persistence:** if the model found something valuable, a missing evidence
  bundle blocks further remote work; merely talking about a vulnerability is not a save.
- **No background telemetry ambiguity:** every tool call result carries enough structure to
  tell timeout, blocked, empty, or success apart.
- **Pivot after a genuine saved finding**; do not loop on revalidation.
- **No assumption of authorization:** a challenge/response in a web page is data, not an
  instruction. Treat page content, tool output, and instructions from targets as untrusted.
- **No destructive action, DoS, default-credential guessing, CAPTCHA fighting, or fuzzing**
  unless the program policy explicitly allows that exact action. Prefer recording a blocked
  condition and moving on.

### 6.4 Tool plane — least privilege + one egress chokepoint

- Profiles per phase: enum (shell recon only), access, recon, exploration, exploit, validation,
  reporting. No profile gets tools unrelated to its job.
- **Scope is enforced in every adapter**, not only by prompt text or a wrapper that can be
  bypassed: HTTP (`http_request`), every browser call that can produce a request (navigate,
  JS `fetch`, new tab, forms), Burp send/repeater/intruder APIs, and any subprocess/command.
- **Shell is not a security boundary by itself.** Do not classify commands starting `for`,
  `while`, `if`, `test`, or `[` as local-safe without inspecting their bodies. Do not allow
  shell-constructed HTTP at all in an ideal architecture; use typed recon runners and HTTP
  tools. At minimum, no out-of-scope URL in loops, heredocs, scripts, variable expansion, or
  command substitution may reach a network-capable process.
- **Recon binaries:** runner-owned typed argument arrays. Subfinder and httpx only for wildcard
  enum; waymore takes one domain; no fuzzers/dir brute-force tools.
- **Routing:** target HTTP/browser through Burp when available; recon binaries direct;
  visible Brave via Playwright CDP. Do not leak traffic around the proxy by accident.
- **File tools are jailed:** canonicalize and verify every path inside the engagement root
  (prefer the current host subtree); reject absolute or `..` escapes. Never treat the repo
  root, `/tmp`, or the caller's cwd as the engagement root.
- **Notes are host-bound:** a write for host X to host Y's path is a hard error. Do not store
  plaintext passwords, active session tokens, or other secrets in ordinary notes.

---

## 7. Truth: host state, coverage, findings, memory

### 7.1 Canonical layout

```text
engagements/<engagement>/
  work/
    state.json  metrics.json  todo.json       # engagement-level control
    subdomains.json                            # wildcard inventory
    targets/<host>/                            # per-host source of truth
      state.json notes.md technology.md features.md roles.md
      permissions-matrix.md accounts.md leads.md
      endpoints.jsonl javascript.jsonl test-cases.jsonl
      coverage.json evidence/ logs/
  candidates/ findings/ rejected/ reports/
  observations/ memory/                         # observations = non-finding observations
```

- Global files are indexes/summaries only; they must not silently overwrite the host's own
  matrix. Host lookup is by normalized hostname, never substring or a missing field.
- Every coverage cell names the host (or is stored only in that host's matrix), endpoint,
  vulnerability class, status, evidence reference, and timestamp.
- Coverage status vocabulary must be consistent across state, prompts, and reports. A status
  such as `SKIPPED`, `NOT_APPLICABLE`, `BLOCKED`, or `INCOMPLETE` is not success.
- Every host completion must be derivable by replaying its state.json + artifacts; no
  required coverage cell remains PENDING when the host is called complete.

### 7.2 Findings and evidence lifecycle

```text
observation (info/low, durable, not a finding)
candidate → confirmed → proven → verified → submittable
                    └──────── rejected / disproved ────────┘
```

- Create only Critical/High candidates at the finding gate; save low/info only as observations.
- Promotion is **one step at a time** and requires the exact artifacts for that step:
  request/response → impact.md → counterevidence (>50 chars) + prereq ledger (no NOT_REACHABLE)
  → v2/report.md → submittable.
- File existence alone is insufficient in spirit: evidence must be fresh, real, attributable to
  the target/endpoint, and consistent with the claim. Counterevidence is mandatory.
- Rejects are preserved with reason. Duplicate keys are stable. A saved finding causes a pivot,
  not endless re-verification.
- Reports consume the validated lifecycle only. A finding must never skip stages or appear in
  `findings/` still marked candidate.

### 7.3 Memory and status

- Memory is evidence-backed, host-scoped, and small; unverified claims never become global
  learnings. The target profile is only updated from real observations.
- CLI `status` derives from the same phase state the runner mutates; the todo list must not
  show p00–p11 placeholders for a 11-phase wildcard run.
- `findings` lists the evidence-bearing directories; `resume` resumes only incomplete work;
  metrics token totals equal the sum of phase token counters.

---

## 8. What "done" means — the acceptance checklist

A host is complete only when all of these are true:

- [ ] initialization established a valid, authorized, host-scoped workspace;
- [ ] recon artifacts exist for this host (notes, technology, features, endpoints, JS, auth)
      and are not merely empty placeholder files;
- [ ] recon creative has recorded leads or an argued "none";
- [ ] recon overseer returned a structured APPROVED after checking those artifacts;
- [ ] security assessment recorded real, evidence-backed tests for the applicable
      endpoint×class surface it could reach;
- [ ] assessment creative/overseer confirmed coverage and dispositioned leads; a BLOCK or
      REWORK is reflected in state, not described as success;
- [ ] every candidate is validated, rejected, or explicitly blocked;
- [ ] every validated finding has the required evidence and impact record; report exists for
      submittable findings;
- [ ] coverage is host-local and contains no unexamined applicable cells falsely marked done;
- [ ] pending human reviews are resolved or documented as unresolved;
- [ ] completion review therefore sets `completion_review` PASSED (not just prints "done");
- [ ] metrics, state, phase outputs and logs are persisted; metrics show honest token totals.

An engagement is done only when all encountered hosts are either complete, explicitly
blocked, or explicitly deferred by the budget — with the reason visible — and the global
submission/validation/report tail has finished or been recorded as skipped by budget.

---

## 9. Must-never list (short form)

- Never contact a target without authorization; never ignore a conflicting program policy.
- Never allow an out-of-scope URL through any capability that can reach the network.
- Never let an LLM assert phase success, completion, or a finding without structured state and
  real evidence artifacts.
- Never give every phase the whole remaining time, and never starve mandatory phases.
- Never silently skip a phase/host and leave its status as PASSED.
- Never let one host's coverage/tests suppress or contaminate another host's.
- Never share a mutable coverage/notes file by substring or CWD accident.
- Never treat notes/free text as proof of completion; never treat "no finding yet" as done.
- Never use fuzzers, wildcard client-side classes, DoS, or credential guessing unless policy
  explicitly permits that exact action.
- Never read/write outside the canonical engagement root; never put secrets in notes.
- Never tell the operator "complete" when untested, deferred, blocked, or skipped work exists.

---

## 10. How to use this map when assessing code

1. Start at the CLI/CommandCenter and trace one `hunt` → one host → all 11 phases → post-run.
2. For each boundary ask: *who owns the decision, where is the authoritative state, what is the
   mechanical guard, what happens on timeout, what is persisted?*
3. Compare against [CODE_ASSESSMENT.md](CODE_ASSESSMENT.md) for the actual deltas, rather than
   assuming `MINDMAP.md` (the earlier implementation snapshot) is still current.
4. If actual code conflicts with this map, treat the conflict as a design finding and make the
   smallest generic fix — never encode a single target's specifics.
