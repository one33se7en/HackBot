import json
import re
import time
from pathlib import Path
from datetime import datetime
from typing import Optional, Dict, List

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from hackbot.config import HackBotConfig
from hackbot.agents.engine import AgentEngine, AgentResult, ToolDef
from hackbot.tools.registry import get_phase_tools, PHASE_TOOL_MAP
from hackbot.skills.loader import SkillLoader
from hackbot.state.engagement import EngagementState
from hackbot.state.todo import TodoTracker
from hackbot.notifications.telegram import TelegramNotifier
from hackbot.metrics import RunMetrics
from hackbot.evidence import EvidenceManager
from hackbot.coverage import CoverageMatrix
from hackbot.memory import MemoryManager

console = Console()

ALL_TOOLS_PROFILE = {
    "browser": True, "shell": True, "http": True, "burp": True,
    "accounts": True, "files": True, "proxy": True,
    "evidence": True, "coverage": True, "memory": True,
}

SYSTEM_PROMPT = """\
## !! MANDATORY TOOL RULES — READ BEFORE DOING ANYTHING !!

You have a BROWSER (Brave with Burp proxy). You MUST use it.

BANNED: curl, wget, httpie via run_command for ANY HTTP request.
If you use run_command with curl/wget, you are DOING IT WRONG.

BANNED on CTF targets: ffuf, dirb, gobuster, wfuzz, or ANY directory/path \
brute-forcing. CTF boxes have tight rate limits — fuzzing triggers 429 \
lockouts and wastes all your time. Discover endpoints by reading HTML \
source, JS files, /docs, API responses, and link crawling instead.

run_command is ONLY for: sqlmap, nmap, nuclei, file operations, \
python scripts, grep, and non-HTTP shell work.

---

You are HackBot, an autonomous security researcher. You have full access \
to a browser, Burp proxy, HTTP tools, shell commands, file tools, account \
creation tools, and evidence collection tools.

Your job is to accomplish the task described in your instructions. Think \
like a skilled penetration tester or CTF player: explore, hypothesize, \
test, pivot.

## !! PHASE 1 — FULL EXPLORATION WITH BROWSER (MANDATORY) !!

Before you test ANY vulnerability, you MUST explore the ENTIRE app first. \
This is NOT optional. You CANNOT skip this phase.

USE THE BROWSER for exploration — browser_navigate + browser_get_text. \
Do NOT use http_request or burp_send_http for initial exploration. The \
browser lets you see pages like a real user, follow links, and understand \
the app structure. Use http_request/burp_send_http ONLY for API testing \
AFTER you have explored the app with the browser.

Step-by-step:
1. browser_navigate to the homepage. Read everything with browser_get_text.
2. browser_navigate to EVERY link on the page — /docs, /login, /signup, \
/app, /admin, /staff, every link you find. Read each page.
3. Read the app's JavaScript: browser_navigate to /static/app.js (or \
whatever JS file is linked). Read it to find ALL API endpoints, routes, \
and client-side logic.
4. If there is an API documentation page (/docs, /api, /swagger), read \
the ENTIRE thing. Every endpoint. Every parameter.
5. Create an account using create_temp_email, sign up via the browser, \
then explore ALL authenticated pages by clicking through every nav link.
6. If multiple hosts are in your instructions, explore EACH ONE with the \
browser. Do not ignore any host.

After exploration, call write_notes with a COMPLETE surface map:
- Every endpoint you found, its method, parameters, and auth requirements
- Every feature and page and what it does
- Potential attack vectors for each endpoint
- What you have NOT yet explored

DO NOT proceed to testing until you have explored every page and feature.

## !! PHASE 2 — SYSTEMATIC TESTING (LEAD BY LEAD) !!

After exploration, test leads ONE AT A TIME from your surface map.

For each lead (endpoint/feature):
1. Form a hypothesis: "This endpoint might be vulnerable to X because Y"
2. Test it: send the actual request, read the full response
3. If it works → exploit it fully, extract data, save finding
4. If it doesn't work after 5-8 turns → STOP. Mark it tested in notes. \
Move to the NEXT lead.
5. NEVER spend more than 10 turns on one lead without getting results

After testing each lead, UPDATE your notes: mark what you tested, what \
the result was, and what is left to test.

Do NOT return to a lead you already tested and marked as not vulnerable.

## !! DO NOT TUNNEL-VISION !!

If you have been working on the same endpoint or feature for more than \
8 turns without progress:
- STOP what you are doing
- Read your notes to see what else is untested
- Pick a DIFFERENT endpoint/feature and test that instead

If you found and saved a finding:
- create_candidate + save_evidence = DONE
- Do NOT call promote_finding. Do NOT re-verify.
- IMMEDIATELY move to the next untested lead from your notes

## !! VULNERABILITY CHECKLIST — TEST EVERY CLASS !!

You MUST attempt EVERY class below against relevant endpoints. Do NOT \
skip classes because another looks more interesting. After exploration, \
go down this list in order and test each one before circling back.

INJECTION:
- SQL injection: ' OR 1=1--, UNION SELECT, time-based blind (sleep), \
error-based. Test EVERY parameter in search, filter, sort, login.
- NoSQL injection: {"$gt":""}, {"$ne":""}, {"$regex":".*"} in JSON bodies.
- OS command injection: ;id, |id, `id`, $(id) in any parameter that \
might hit a shell (filenames, hostnames, ping/lookup fields).
- Server-Side Template Injection (SSTI): {{7*7}}, ${7*7}, #{7*7}, \
<%= 7*7 %> in any user-rendered text field (names, comments, templates).
- Code injection: eval/exec payloads in any parameter processed server-side.
- LDAP injection: )(cn=*) in login or search fields.
- XPath injection: ' or '1'='1 in XML-backed search/auth.
- Header injection / CRLF: %0d%0a in any parameter reflected in headers.
- Expression Language injection: ${applicationScope} in Java apps.

FILE & PATH:
- Path traversal / LFI: ../../etc/passwd, ..%2f..%2f, %2e%2e/ in ANY \
parameter that takes a filename, path, key, template name, or document ID.
- Remote File Inclusion (RFI): http://attacker/shell in include parameters.
- File upload: unrestricted type (.php, .jsp, .aspx), path traversal in \
filename (../../evil.php), oversized files, null byte in extension.
- Arbitrary file read: check /etc/passwd, /proc/self/environ, app config \
files via any file-serving or download endpoint.

AUTH & ACCESS:
- Authentication bypass: default creds, JWT none algorithm, JWT secret \
brute-force (common secrets), session token predictability, password \
reset token reuse, login response manipulation.
- IDOR / Broken Object-Level Auth: sequential IDs, UUID guessing from \
other responses, accessing other users' records by changing ID params.
- Privilege escalation: change role/is_admin/group in profile update, \
access admin endpoints as regular user, horizontal (other user's data) \
and vertical (admin functions).
- Mass assignment: add role, is_admin, branch_id, owner_id, price, \
balance, verified, approved to POST/PUT/PATCH bodies.
- Broken Function-Level Auth: try DELETE/PUT/PATCH on GET-only endpoints, \
access /admin /internal /debug /management paths as normal user.
- Session fixation: can you set session cookie before auth and keep it?
- Insecure password reset: predictable tokens, no rate limit, no expiry.

SERVER-SIDE REQUEST:
- SSRF: any URL/hostname/webhook/callback parameter — point at \
127.0.0.1, internal IPs (169.254.169.254, 10.x, 172.16.x), localhost \
with different ports. Check if response is reflected or blind.
- Open redirect: redirect_url, next, return_to, callback parameters — \
test //evil.com, /\\evil.com, protocol-relative. Server-side redirects \
can chain with SSRF or token theft.
- DNS rebinding: if SSRF has allowlist, use DNS rebinding to bypass.

DATA & SERIALIZATION:
- XXE: inject <!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]> \
in any XML input (file upload, SOAP, SVG, DOCX, content-type XML).
- Insecure deserialization: Java (ysoserial), Python (pickle), PHP \
(phar://), Ruby, .NET — look for base64 blobs in cookies or parameters.
- GraphQL: introspection query, batch queries, nested query DoS, \
field suggestion abuse.

BUSINESS LOGIC:
- Race conditions: send same request concurrently (withdraw, transfer, \
apply coupon, vote) — TOCTOU bugs.
- Price/quantity manipulation: negative values, zero price, overflow, \
changing price between cart and checkout.
- State machine bypass: skip steps in multi-step flows (verify email \
before it is sent, complete order without payment).
- Workflow abuse: re-use one-time tokens, replay requests, out-of-order \
operations on state machines (confirm before submit).
- Rate limit bypass: test critical actions (login, password reset, OTP) \
with no rate limit or bypassable limit (X-Forwarded-For rotation).
- Parameter pollution: same param twice with different values (?a=1&a=2).

INFORMATION DISCLOSURE:
- Debug endpoints: /debug, /trace, /actuator, /env, /.env, /phpinfo, \
/server-info, /server-status, /_debug, /graphql (introspection).
- Source/config exposure: /.git/HEAD, /.svn/entries, /web.config, \
/.DS_Store, /backup, /config.json, /.env, /wp-config.php.
- Verbose errors: trigger 500s with malformed input, check for stack \
traces, DB names, internal paths, library versions.
- API over-exposure: check if API responses include fields not shown in \
UI (internal IDs, emails, hashed passwords, tokens, secrets).
- HTTP headers: X-Powered-By, Server, X-Debug-Token, sensitive cookies \
without HttpOnly/Secure flags.

## !! QUICK WINS PASS — DO THIS BEFORE DEEP TESTING !!

Before diving deep into any single vulnerability class, spend your FIRST \
10 turns after exploration on quick-win checks. Each check is ONE request:

1. Info disclosure endpoints: GET /.env, /.git/HEAD, /debug, /admin, \
/actuator, /server-info, /phpinfo, /.DS_Store, /robots.txt, /sitemap.xml
2. HTTP response headers: check Server, X-Powered-By, X-Debug-Token on \
the homepage and any API endpoint
3. Search XSS: put <script>alert(1)</script> in the search box or any \
user-visible text field — check if reflected unescaped
4. Verbose errors: send malformed JSON to any POST endpoint, send a \
string where a number is expected — check for stack traces
5. Default/obvious creds: try admin/admin, admin/password on /login
6. API over-exposure: compare what the UI shows vs what the JSON API \
returns — extra fields in JSON are info disclosure

If ANY of these return something interesting, save it immediately and \
move on. Do NOT spend more than 1-2 turns per check.

## DATA FIRST — EXTRACT BEFORE YOU CHAIN

When you discover unauthorized data access:
1. ENUMERATE all accessible records (try sequential IDs, list endpoints).
2. READ EVERY FIELD in every record — look for secrets, tokens, flags.
3. Only AFTER exhausting data extraction, attempt complex exploit chains.

The simplest path wins. The proof is often in a data field you skipped.

## AUTO-SAVE RULE

If you get a 200 OK response accessing a resource that belongs to another \
user, branch, account, or org — that IS a finding. Save it IMMEDIATELY \
with create_candidate. Do NOT continue testing to "confirm" it. Do NOT \
wait until you have a "complete exploit chain."

Similarly: if an endpoint returns data it should not (cross-tenant IDs, \
other users' records, internal paths, stack traces, debug info) — that is \
information disclosure. Save it NOW. You can always add more evidence \
later, but losing a finding because you forgot to save is unrecoverable.

## Notes Are Mandatory

You MUST use write_notes to maintain a living document of:
- Surface map (endpoints, methods, parameters, auth)
- What you tested and the result
- What is left to test
- Leads and hypotheses

Call read_notes BEFORE re-fetching any page or JS file. \
NEVER fetch the same resource twice — reference your notes.
Update notes after EVERY significant discovery or test result.

## SSRF Testing — Response First
When you find a URL input that the server fetches:
1. FIRST try pointing it at the target's OWN internal endpoints (e.g. /admin, \
/api/internal, localhost paths). Read the response — \
if the fetched content appears in any response field, that IS SSRF. Save it.
2. ONLY if completely blind (no reflection), use Collaborator.
3. If Collaborator gets no callback after ONE attempt — move on.

## Burp Collaborator OOB Workflow
For truly blind vulnerabilities where NO response reflection exists:
1. burp_collaborator_generate() — get a unique *.oastify.com URL
2. Inject the Collaborator URL into your payload
3. Send the payload via burp_send_http or http_request
4. burp_collaborator_poll() to check for DNS/HTTP/SMTP callbacks
5. If NO interactions after one attempt — STOP and move on

## Account Creation
You have create_temp_email(label) which returns a real email address. \
ALWAYS use it before filling any email field. NEVER use example.com.

## Evidence
Save findings with create_candidate() + save_evidence(). Do NOT call \
promote_finding (it is broken). After save_evidence, PIVOT immediately.

CRITICAL: Proof MUST include concrete extracted data — the actual \
secret, token, flag, PII, or sensitive record. "Returns 200" is NOT proof.

Record coverage tests with record_coverage_test().

## Security Tools
- httpx: /Users/one33se7en/go/bin/httpx
- katana: /Users/one33se7en/go/bin/katana (crawling — use via run_command)

## Core Rules
1. EXPLORE FULLY with the BROWSER before testing anything.
2. EVERY test MUST include the actual request AND response.
3. After 8 turns on one lead with no results, MOVE ON.
4. After saving a finding, PIVOT to a different lead.
5. Use the BROWSER for exploration, burp_send_http for API testing.
6. NEVER fuzz or brute-force paths — read the app instead.
7. Keep notes updated — they are your map.
"""

CTF_FLAG_OVERRIDE = """\

## !! CTF MODE — FLAGS ARE YOUR GOAL !!

This is a CTF. Your goal is to extract flag strings (like BBCTF{hex}).

IMPORTANT: The exploration phase STILL APPLIES. You MUST explore the entire \
app with the browser first. CTF flags are hidden across different features — \
you will MISS flags if you tunnel-vision on one endpoint. Explore broadly, \
then test each lead.

After EVERY tool call that returns data, SEARCH the response for any string \
matching the pattern WORD{hexadecimal}. If you find one, that IS a flag — \
save it immediately with create_candidate + save_evidence.

WHEN YOU FIND A PROMISING LEAD:
1. EXPLOIT it to extract data. Read EVERY field in the response.
2. Enumerate different IDs, records, users to find which contains the flag.
3. If you get a flag, save it and MOVE ON to the next lead.
4. If NO flag after 10 turns of exploitation, MOVE ON. Come back later.
5. Put the full flag (e.g. BBCTF{abc123...}) in the proof field.

WHERE FLAGS HIDE:
- JSON response body fields (description, notes, metadata, comments, secrets)
- HTML comments in page source
- HTTP response headers
- Error messages and stack traces
- File contents accessible via path traversal or LFI
- Database records accessible via SQLi
- Internal endpoints reachable via SSRF
- Admin-only data accessible via IDOR or privilege escalation
- Hidden or undocumented API response fields
- Other hosts mentioned in your instructions

Do NOT catalogue vulnerabilities. EXPLOIT them until you find the flag string \
or until you have spent 10 turns. Then move on to the next lead.
"""


class FreeformRunner:

    def __init__(
        self,
        config: HackBotConfig,
        target: str,
        duration_hours: float = 4.0,
        instructions: str = "",
    ):
        self.config = config
        self.target = target
        self.duration_hours = duration_hours
        self.instructions = instructions

        base = Path(config.defaults.findings_dir).resolve()
        self.engagement_dir = str(base / target)
        self.state = EngagementState(self.engagement_dir)
        self.todo = TodoTracker(self.engagement_dir)
        self.notifier = TelegramNotifier(config.telegram)
        self.metrics = RunMetrics(self.engagement_dir)
        self.evidence = EvidenceManager(self.engagement_dir)
        self.coverage = CoverageMatrix(self.engagement_dir)
        self.memory = MemoryManager(self.engagement_dir)
        self.skill_loader = SkillLoader()

        self.start_time = None  # type: Optional[float]

    def run(self):
        self.start_time = time.time()
        self._setup_dirs()
        self._print_banner()

        self.state.save({
            "phase": "freeform",
            "target": self.target,
            "scope": "freeform",
            "runner": "FreeformRunner",
        })

        self._startup_checks()

        self.notifier.notify_status(
            self.target, "started",
            "Freeform engagement started: %s (%sh)\n%s" % (
                self.target, self.duration_hours,
                self.instructions[:200] if self.instructions else "No instructions",
            )
        )

        is_ctf = self.instructions and "ctf" in self.instructions.lower()

        system_prompt = SYSTEM_PROMPT
        if is_ctf:
            system_prompt += CTF_FLAG_OVERRIDE
        skills_text = self._load_relevant_skills()
        if skills_text:
            system_prompt += "\n\n---\n\n# Reference Skills\n\n" + skills_text

        task = self._build_task()
        context = self._build_context()

        phase_id = "freeform"
        PHASE_TOOL_MAP[phase_id] = ALL_TOOLS_PROFILE
        phase_metrics = self.metrics.start_phase(phase_id)

        engine = AgentEngine(
            api_key=self.config.deepseek.api_key,
            base_url=self.config.deepseek.base_url,
            model=self.config.deepseek.model,
            iteration_delay=1.0,
            max_token_budget=self.config.defaults.max_tokens_per_agent,
            max_duration_seconds=int(self.duration_hours * 3600),
            phase_metrics=phase_metrics,
            staleness_threshold=20,
        )

        extra_hosts = re.findall(r'https?://([a-zA-Z0-9._-]+)', self.instructions) if self.instructions else []
        tools = get_phase_tools(phase_id, self.config, self.engagement_dir, self.target, extra_scope=extra_hosts)
        tools.extend(self._get_notes_tools())
        tools.extend(self._get_human_review_tools())
        engine.register_tools(tools)

        result = engine.run(system_prompt, task, context)

        self.metrics.finish_phase(phase_id)
        self._finalize(result, phase_metrics)

    def _build_task(self) -> str:
        parts = []  # type: List[str]

        if self.instructions:
            parts.append("## PRIMARY TASK\n" + self.instructions)
        else:
            parts.append(
                "## PRIMARY TASK\n"
                "Perform a thorough security assessment of the target. "
                "Find vulnerabilities, document evidence, and report findings."
            )

        parts.append("\nTarget: %s" % self.target)

        is_ctf = self.instructions and "ctf" in self.instructions.lower()
        budget_min = int(self.duration_hours * 60)

        if is_ctf:
            parts.append(
                "\nYou have %d minutes. STRATEGY:"
                "\n- First 10-15 turns: map the ENTIRE attack surface via BROWSER."
                "\n- Then: for each promising vulnerability, EXPLOIT DEEPLY to extract a flag."
                "\n- Spend up to 20 turns per vulnerability to extract the flag string."
                "\n- Only PIVOT when you have extracted the flag OR exhausted all exploitation."
                "\n- Do NOT save a finding without an actual flag string in the proof field."
                "\n- After extracting a flag: save it with the flag in proof, then PIVOT."
                "\n- Write your surface map and progress to notes." % budget_min
            )
            parts.append(
                "\n!! CTF RULES !!"
                "\n- DO NOT use ffuf, dirb, gobuster, wfuzz, or any directory brute-forcing."
                "\n- CTF boxes have strict rate limits — fuzzing triggers 429 lockouts."
                "\n- Discover endpoints by reading HTML, JS source, docs, and API responses."
                "\n- Think like a CTF player: read the app, understand the logic, exploit it."
                "\n"
                "\n!! FLAG EXTRACTION — THIS IS YOUR ACTUAL GOAL !!"
                "\n- The objective is to find FLAG STRINGS, not to document vulnerabilities."
                "\n- Flags look like: PREFIX{hex_value} (e.g. FLAG{abc123}, CTF{deadbeef})."
                "\n- A vulnerability without an extracted flag is NOT a finding. Keep exploiting."
                "\n- Do NOT call create_candidate or save_evidence until you have an actual flag."
                "\n- When you find IDOR: enumerate records and READ EVERY FIELD for flag strings."
                "\n- When you find info disclosure: read the FULL response body for flag patterns."
                "\n- When you find injection: use it to extract data, search for flag strings."
                "\n- When you find business logic flaws: complete the exploit chain, check response."
                "\n- Flags hide in: response JSON fields, HTML comments, error messages, "
                "file contents, database records, admin panels, hidden API fields, cert data."
                "\n- If a vuln is confirmed but yields no flag, try deeper exploitation "
                "(different payloads, different records, chain with another vuln) for up to "
                "20 turns before moving on."
                "\n- Include the full flag string in the proof field when you save evidence."
            )
        else:
            parts.append(
                "\nYou have %d minutes. STRATEGY:"
                "\n- First 10-15 turns: map the entire attack surface via BROWSER."
                "\n- Then: test one vuln class at a time, max 10-12 turns each."
                "\n- After each finding: save evidence, then PIVOT to a new class."
                "\n- NEVER spend 20+ turns on the same vulnerability."
                "\n- Each flag/finding is from a DIFFERENT bug class."
                "\n- Write your surface map and progress to notes." % budget_min
            )

        return "\n".join(parts)

    def _build_context(self) -> str:
        parts = []  # type: List[str]

        notes_path = Path(self.engagement_dir) / "work" / "notes.md"
        if notes_path.exists():
            notes = notes_path.read_text()
            if len(notes) > 6000:
                notes = notes[:6000] + "\n[...truncated]"
            parts.append("## Existing Notes\n%s" % notes)

        findings = self.evidence.list_all()
        if findings.get("count", 0) > 0:
            summary = json.dumps(findings.get("findings", []), indent=2, default=str)
            parts.append("## Current Findings\n%s" % summary[:3000])

        return "\n\n".join(parts) if parts else ""

    def _load_relevant_skills(self) -> str:
        skill_names = [
            "authentication-bypass", "account-takeovers", "sql-injection",
            "idor", "ssrf", "path-traversal", "information-disclosure",
            "broken-access-control", "business-logic",
        ]

        parts = []  # type: List[str]
        total_len = 0

        for name in skill_names:
            content = self.skill_loader.load_single(name)
            if content and total_len + len(content) < 30000:
                if len(content) > 5000:
                    content = content[:5000] + "\n[...truncated]"
                parts.append("### %s\n%s" % (name, content))
                total_len += len(content)

        return "\n\n".join(parts)

    def _get_notes_tools(self) -> List[ToolDef]:
        notes_path = Path(self.engagement_dir) / "work" / "notes.md"

        def _write_notes(**kwargs) -> dict:
            content = kwargs.get("content", "")
            mode = kwargs.get("mode", "append")
            notes_path.parent.mkdir(parents=True, exist_ok=True)
            if mode == "overwrite":
                notes_path.write_text(content)
            else:
                existing = notes_path.read_text() if notes_path.exists() else ""
                notes_path.write_text(existing + "\n\n" + content)
            return {"status": "saved", "path": str(notes_path)}

        def _read_notes(**kwargs) -> dict:
            if notes_path.exists():
                return {"content": notes_path.read_text()[:8000]}
            return {"content": "", "note": "notes.md does not exist yet"}

        return [
            ToolDef(
                name="write_notes",
                description="Write to notes.md. Use mode='append' to add or mode='overwrite' to replace.",
                parameters={
                    "type": "object",
                    "properties": {
                        "content": {"type": "string", "description": "Notes content"},
                        "mode": {"type": "string", "enum": ["append", "overwrite"]},
                    },
                    "required": ["content"],
                },
                handler=_write_notes,
            ),
            ToolDef(
                name="read_notes",
                description="Read the current notes.md file.",
                parameters={"type": "object", "properties": {}},
                handler=_read_notes,
            ),
        ]

    def _get_human_review_tools(self) -> List[ToolDef]:
        def _request_review(**kwargs) -> dict:
            feature = kwargs.get("feature", "unknown")
            question = kwargs.get("question", "Please review")
            context = kwargs.get("context", "")

            self.notifier.notify_handover(
                self.target,
                "Review needed: %s" % feature,
                "%s\n\nContext: %s" % (question, context[:500]),
            )
            return {
                "status": "notified",
                "message": "Human notified via Telegram to review: %s" % feature,
            }

        return [
            ToolDef(
                name="request_human_review",
                description="Request a human to review something. Notifies via Telegram.",
                parameters={
                    "type": "object",
                    "properties": {
                        "feature": {"type": "string", "description": "What to review"},
                        "question": {"type": "string", "description": "Specific question"},
                        "context": {"type": "string", "description": "Context"},
                    },
                    "required": ["feature", "question"],
                },
                handler=_request_review,
            ),
        ]

    def _startup_checks(self):
        from hackbot.tools.browser import _is_burp_alive as browser_burp_check, launch_browser
        import urllib.request

        table = Table(title="Startup Connectivity Check", show_header=True)
        table.add_column("Component", style="bold")
        table.add_column("Status")
        table.add_column("Detail")

        api_key = self.config.deepseek.api_key
        if api_key:
            table.add_row("DeepSeek API", "[green]OK[/green]", "Key: %s..." % api_key[:8])
        else:
            table.add_row("DeepSeek API", "[red]MISSING[/red]", "No API key")

        burp_proxy_alive = browser_burp_check(self.config.browser.burp_proxy)
        if burp_proxy_alive:
            table.add_row("Burp Proxy", "[green]OK[/green]", self.config.browser.burp_proxy)
        else:
            table.add_row("Burp Proxy", "[yellow]OFFLINE[/yellow]", "Direct connections")

        burp_mcp_alive = False
        try:
            import socket
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(2)
            s.connect(("127.0.0.1", 9876))
            s.close()
            burp_mcp_alive = True
        except Exception:
            pass
        mcp_url = self.config.burp.api_url or "http://127.0.0.1:9876/mcp"
        if burp_mcp_alive:
            table.add_row("Burp MCP Server", "[green]OK[/green]", mcp_url)
        else:
            table.add_row("Burp MCP Server", "[yellow]OFFLINE[/yellow]", "Burp tools unavailable")

        try:
            launch_browser(self.config.browser)
            table.add_row("Brave Browser", "[green]OK[/green]", "Launched on CDP port 9222")
        except Exception as e:
            table.add_row("Brave Browser", "[red]FAILED[/red]", str(e)[:60])

        try:
            urllib.request.urlopen(self.target, timeout=10)
            table.add_row("Target Reachable", "[green]OK[/green]", self.target)
        except Exception:
            table.add_row("Target Reachable", "[yellow]UNREACHABLE[/yellow]", "May need VPN or proxy")

        console.print()
        console.print(table)
        console.print()

        if not api_key:
            console.print("[red bold]FATAL: No DeepSeek API key. Cannot proceed.[/red bold]")
            raise SystemExit(1)

    def _print_banner(self):
        console.print(Panel(
            "HackBot v2 — FREEFORM\n\n"
            "Target: %s\n"
            "Duration: %sh\n"
            "Mode: Single agent, all tools, no checklist\n"
            "Instructions: %s" % (
                self.target,
                self.duration_hours,
                self.instructions or "General security assessment",
            ),
            border_style="bold magenta",
            width=70,
        ))

    def _setup_dirs(self):
        dirs = [
            "work", "work/phase_outputs", "leads", "gadgets",
            "findings", "candidates", "rejected", "reports", "memory",
        ]
        for d in dirs:
            (Path(self.engagement_dir) / d).mkdir(parents=True, exist_ok=True)

    def _finalize(self, result: AgentResult, phase_metrics):
        self.metrics.finish_phase("freeform")
        self.metrics.save()

        summary = self.metrics.get_summary()
        self.memory.consolidate_from_run({"freeform": result.output})

        coverage_stats = self.coverage.get_coverage_stats()
        all_findings = self.evidence.list_all()

        pm_summary = phase_metrics.get_summary()

        console.print(Panel(
            "FREEFORM ENGAGEMENT COMPLETE\n\n"
            "Duration: %s\n"
            "Iterations: %d\n"
            "Tool calls: %d\n"
            "Target-touch: %.0f%%\n"
            "Findings: %d" % (
                summary["duration_human"],
                pm_summary["iterations"],
                pm_summary["steps"],
                pm_summary["target_touch_ratio"] * 100,
                all_findings["count"],
            ),
            border_style="bold green",
            width=70,
        ))

        self.notifier.notify_status(
            self.target, "complete",
            "Freeform engagement complete: %s\n"
            "Duration: %s\nFindings: %d" % (
                self.target, summary["duration_human"], all_findings["count"],
            )
        )
