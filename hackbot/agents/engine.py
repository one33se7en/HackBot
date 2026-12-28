import json
import re
import time
import threading
import traceback
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Set

from openai import OpenAI
from rich.console import Console
from rich.panel import Panel
from rich.text import Text

console = Console()


@dataclass
class ToolDef:
    name: str
    description: str
    parameters: dict
    handler: Callable[..., Any]


@dataclass
class AgentResult:
    success: bool
    output: str
    findings: list = field(default_factory=list)
    leads: list = field(default_factory=list)
    notes: list = field(default_factory=list)
    tokens_in: int = 0
    tokens_out: int = 0
    iterations: int = 0
    steps: list = field(default_factory=list)
    task_status: str = ""
    files_updated: list = field(default_factory=list)
    evidence_refs: list = field(default_factory=list)
    blockers: list = field(default_factory=list)
    new_endpoints: list = field(default_factory=list)
    new_js_files: list = field(default_factory=list)
    recommended_next_phase: str = ""
    coverage_updates: list = field(default_factory=list)
    human_review_requests: list = field(default_factory=list)
    technologies_found: list = field(default_factory=list)
    rate_limited: bool = False


class AgentEngine:
    MAX_TOOL_RESULT_BYTES = 16384
    LARGE_RESULT_TOOLS = {"browser_get_text", "browser_execute_js", "read_file", "run_command", "http_request"}
    LOCAL_TOOLS = frozenset({
        "write_notes", "read_notes", "save_finding", "create_candidate",
        "promote_finding", "save_lead", "save_note", "save_evidence",
        "save_observation", "list_observations",
        "record_coverage_test", "request_human_review",
        "list_accounts", "save_account", "delete_account",
    })
    HTTP_TOOLS = frozenset({
        "burp_send_http", "browser_navigate", "browser_execute_js",
        "browser_get_text",
    })
    _INFRA_HOSTS = frozenset({
        "127.0.0.1", "localhost", "0.0.0.0", "::1",
    })
    TARGET_DOWN_THRESHOLD = 8
    _TARGET_DOWN_RE = re.compile(
        r'(?:410\s*Gone|502\s*Bad\s*Gateway|503\s*Service\s*Unavail'
        r'|504\s*Gateway\s*Time|"status":\s*(?:410|502|503|504)'
        r'|instance\s+has\s+stopped|instance\s+has\s+expired'
        r'|ECONNREFUSED|ERR_CONNECTION_REFUSED|connection\s+refused)',
        re.IGNORECASE,
    )
    _AUTH_FAILURE_RE = re.compile(
        r'(?:401\s*Unauthorized'
        r'|"status":\s*401|"statusCode":\s*401'
        r'|"error":\s*"(?:unauthorized|unauthenticated)"'
        r'|token[_ ]expired|session[_ ]expired'
        r'|WWW-Authenticate:\s*Bearer\s+.*error=)',
        re.IGNORECASE,
    )
    _AUTH_GATE_RE = re.compile(
        r'(?:HTTP/[12](?:\.\d)?\s+(?:401|403)|'
        r'"status(?:Code)?"\s*:\s*(?:401|403)|'
        r'\b(?:unauthorized|forbidden|login required|authentication required|access denied)\b)',
        re.IGNORECASE,
    )

    def __init__(
        self,
        api_key: str,
        base_url: str = "https://api.deepseek.com",
        model: str = "deepseek-chat",
        iteration_delay: float = 1.0,
        max_token_budget: int = 0,
        max_duration_seconds: int = 0,
        phase_metrics: Optional[Any] = None,
        staleness_threshold: int = 12,
        max_iterations: int = 0,
        min_iterations: int = 0,
        skip_quick_wins: bool = False,
        recon_mode: bool = False,
        single_host_mode: bool = False,
        disable_staleness: bool = False,
    ):
        import httpx as _httpx
        self.client = OpenAI(
            api_key=api_key,
            base_url=base_url,
            timeout=_httpx.Timeout(300.0, connect=30.0),
        )
        self.model = model
        self.iteration_delay = iteration_delay
        self.max_token_budget = max_token_budget
        self.max_duration_seconds = max_duration_seconds
        self.phase_metrics = phase_metrics
        self.recon_mode = recon_mode
        self._staleness_threshold = staleness_threshold
        self.single_host_mode = single_host_mode
        self.max_iterations = max_iterations
        self.min_iterations = min_iterations
        self.disable_staleness = disable_staleness
        self.tools = {}  # type: Dict[str, ToolDef]
        self.tokens_in = 0
        self.tokens_out = 0
        self._steps = []  # type: List[dict]
        self._rolling_summary = ""
        self._compacted = False
        self._seen_flags = set()  # type: Set[str]
        self._turns_since_new_finding = 0
        self._FLAG_RE = re.compile(r'[A-Za-z0-9_-]{2,30}\{[a-fA-F0-9]{8,64}\}')
        self._consecutive_target_down = 0
        self._duplicate_flag_counts = {}  # type: Dict[str, int]
        self._auth_nudged = False
        self._auth_nudge_turn = 0
        self._exhausted_endpoints = {}  # type: Dict[str, str]  # endpoint -> vuln_class that was found
        self._turns_on_exhausted = 0
        self._instruction_hosts = set()  # type: Set[str]
        self._visited_hosts = set()  # type: Set[str]
        self._blocked_hosts = set()  # type: Set[str]
        self._host_block_turns = 0
        self._failed_endpoints = {}  # type: Dict[str, int]
        self._vuln_classes_tested = set()  # type: Set[str]
        self._current_vuln_class = ""
        self._turns_since_notes_update = 0
        self._consecutive_same_status = 0
        self._last_http_status = 0
        self._VULN_CLASSES = [
            "injection", "path_traversal", "auth_bypass", "idor",
            "ssrf", "xss", "ssti", "command_injection", "info_disclosure",
            "business_logic", "mass_assignment", "race_condition",
            "xxe", "open_redirect", "file_upload", "deserialization",
        ]
        self._VULN_CLASS_KEYWORDS = {
            "injection": ["sql", "sqli", "union select", "' or", "1=1", "nosql", "$gt", "$ne"],
            "path_traversal": ["../", "..%2f", "%2e%2e", "etc/passwd", "traversal", "lfi"],
            "auth_bypass": ["jwt", "none algorithm", "session fixation", "password reset", "auth bypass"],
            "idor": ["idor", "other user", "other branch", "sequential id", "access other"],
            "ssrf": ["ssrf", "127.0.0.1", "localhost", "169.254", "oastify", "collaborator", "internal"],
            "xss": ["<script", "onerror", "onload", "alert(", "xss", "javascript:"],
            "ssti": ["{{7*7}}", "${7*7}", "#{7*7}", "<%=", "template injection"],
            "command_injection": [";id", "|id", "$(id)", "`id`", "command injection", ";whoami"],
            "info_disclosure": ["/debug", "/.env", "/.git", "/admin", "/actuator", "/phpinfo", "stack trace", "x-powered-by"],
            "business_logic": ["race condition", "negative", "zero price", "skip step", "workflow", "state machine"],
            "mass_assignment": ["mass assign", "is_admin", "role", "extra field"],
            "race_condition": ["concurrent", "toctou", "race"],
            "xxe": ["<!DOCTYPE", "<!ENTITY", "xxe", "xml external"],
            "open_redirect": ["redirect", "next=", "return_to", "callback=", "//evil"],
            "file_upload": ["upload", "file upload", "unrestricted", ".php", ".jsp"],
            "deserialization": ["deserializ", "pickle", "ysoserial", "phar://"],
        }
        # --- Fix #8: Force save demand ---
        self._turns_without_any_save = 0
        self._save_demand_ignored = False
        self._turns_since_save_demand = 0
        self._save_demand_count = 0
        self._quality_save_required = ""
        self._quality_evidence_parts = set()  # type: Set[str]
        # --- Fix #10: Same-error loop detection ---
        self._endpoint_error_streak = {}  # type: Dict[str, int]  # endpoint -> consecutive error count
        self._last_endpoint_error = {}  # type: Dict[str, str]  # endpoint -> last error body
        self._auth_gate_streak = {}  # type: Dict[str, int]
        self._blocked_auth_endpoints = set()  # type: Set[str]
        # --- Fix #11: Per-host turn depth ---
        self._host_turn_counts = {}  # type: Dict[str, int]  # hostname -> turns touching it
        self._SENSITIVE_RESPONSE_RE = re.compile(
            r'(?:"|\')?(?:container_credential|secret_key|api_key|private_key|'
            r'access_token|storage_auth|admin_token|master_key|'
            r'aws_secret|database_password|db_password|encryption_key|'
            r'client_secret|jwt_secret|signing_key|auth_token)'
            r'(?:"|\')?[\s:=]+(?:"|\')?[a-zA-Z0-9_/+=.\-]{16,}',
            re.IGNORECASE,
        )
        self._SENSITIVE_FALSE_POSITIVE_RE = re.compile(
            r'(?:NREUM|newrelic|nr_data|beacon.*bam|licenseKey.*NRJS|'
            r'google.*analytics|gtag|gtm|ga\(|_gaq|'
            r'pk_test_|sk_test_|REACT_APP_|NEXT_PUBLIC_|VITE_)',
            re.IGNORECASE,
        )
        # Match ONLY confirmed-finding phrasing — past-tense / "confirmed" / "successfully".
        # Avoid planning/hypothetical language ("might be vulnerable", "if exploitable",
        # "checking for sensitive data") — those fire during normal reasoning and
        # would cause the hard-save block to trigger on nothing.
        self._FINDING_LANGUAGE_RE = re.compile(
            r'(?:'
            # "<vuln> confirmed/successful/works/triggered" (positive past-tense)
            r'(?:sql|command|nosql|xpath|ldap)\s+injection\s+(?:confirm(?:ed)?|succe(?:ss|eded)|work(?:ing|s|ed)?|trigger(?:ed)?)|'
            r'traversal\s+(?:confirm(?:ed)?|succe(?:ss|eded)|work(?:ing|s|ed)?)|'
            r'ssrf\s+(?:confirm(?:ed)?|succe(?:ss|eded)|trigger(?:ed)?)|'
            r'idor\s+(?:confirm(?:ed)?|succe(?:ss|eded)|work(?:ing|s|ed)?)|'
            r'(?:auth|authentication|authorization)\s+bypass\s+(?:confirm(?:ed)?|succe(?:ss|eded)|work(?:ing|s|ed)?)|'
            r'xxe\s+(?:confirm(?:ed)?|trigger(?:ed)?|succe(?:ss|eded)|work(?:ing|s|ed)?)|'
            r'deserialization\s+(?:confirm(?:ed)?|trigger(?:ed)?|succe(?:ss|eded)|work(?:ing|s|ed)?)|'
            r'open\s+redirect\s+(?:confirm(?:ed)?|succe(?:ss|eded)|work(?:ing|s|ed)?)|'
            # Explicit "I/we confirmed/validated" language
            r'(?:i|we)\s+(?:successfully\s+)?(?:confirm(?:ed)?|validated|proved|reproduced|demonstrated)\s+(?:a|an|the)\s+(?:bug|vuln|vulnerability|exploit|bypass|leak|flaw|issue)|'
            r'confirmed\s+(?:vulnerability|exploit|bypass|rce|lfi|rfi)|'
            # Cross-tenant/user data access (concrete past-tense action)
            r'access(?:ed)\s+other\s+(?:user|branch|tenant|account)|'
            r'cross[\s-](?:branch|tenant|user|account)\s+(?:data\s+)?(?:access|leak(?:ed)?)|'
            r'(?:leaked|leaks)\s+(?:secret|token|api[_\s-]?key|private\s+key|credential|password)|'
            # Successful bypass actions (past-tense)
            r'bypass(?:ed)\s+(?:authentication|authorization|acl|rbac|permission|the\s+auth|the\s+rate\s+limit)'
            r')',
            re.IGNORECASE,
        )
        self._QUALITY_FINDING_RE = re.compile(
            r'(?:'
            r'oauth\s+(?:login\s+)?(?:bypass(?:ed)?|callback\s+accepted\s+without|'
            r'state\s+not\s+validated)|'
            r'(?:authenticated|logged\s+in)\s+without\s+(?:credentials|a\s+password|authorization)|'
            r'(?:open|unauthenticated|public)\s+(?:user\s+)?registration\s+(?:enabled|succeeded|works)|'
            r'(?:created|registered)\s+(?:an?\s+)?(?:admin|privileged|new)\s+(?:account|user)\s+without\s+authorization|'
            r'unauthorized\s+(?:account\s+creation|role\s+assignment|state\s+change)|'
            r'access(?:ed)?\s+(?:another|other)\s+(?:user|tenant|account)\s+(?:data|resource)'
            r')',
            re.IGNORECASE,
        )
        # --- Fix #9: Quick-wins demand ---
        self._quick_wins_done = skip_quick_wins
        self._quick_wins_demanded = skip_quick_wins
        self._QUICK_WIN_PATHS = [
            "/.env", "/.git", "/robots.txt", "/.DS_Store",
            "/admin", "/debug", "/swagger", "/api-docs",
            "/graphql", "/actuator", "/phpinfo", "/.svn",
            "/assets/configs/config.json", "/assets/configs/okta-config.json",
            "/assets/data/menu.json", "/config.json",
        ]
        # --- Fix #10: Burp proxy error detection ---
        self._BURP_PAGE_RE = re.compile(
            r'<title>Burp Suite</title>', re.IGNORECASE
        )
        # --- CDN/WAF block detection ---
        self._consecutive_waf_blocks = 0
        self._CDN_WAF_RE = re.compile(
            r'(?:403\s*Forbidden.*(?:Varnish|Cloudflare|Fastly|Akamai|openresty|nginx)'
            r'|(?:Varnish|Cloudflare|Fastly|Akamai|openresty|nginx).*403\s*Forbidden'
            r'|406\s*Not\s*Acceptable.*(?:Varnish|Cloudflare|Fastly|varnish)'
            r'|(?:Varnish|Cloudflare|Fastly|varnish).*406\s*Not\s*Acceptable'
            r'|Server:\s*(?:Varnish|cloudflare|AkamaiGHost).*(?:status_code|HTTP/\S+)\s*(?:403|406)'
            r'|(?:status_code|HTTP/\S+)\s*(?:403|406).*Server:\s*(?:Varnish|cloudflare|AkamaiGHost))',
            re.IGNORECASE | re.DOTALL,
        )
        self._RATE_LIMIT_RE = re.compile(
            r'(?:429\s*Too\s*Many|"status":\s*429|HTTP/[12](?:\.\d)?\s+429'
            r'|rate[_ ]limit|retry[_ ]after|too many requests)',
            re.IGNORECASE,
        )
        self._consecutive_rate_limits = 0
        self._rate_limit_backoff = 0

    def register_tool(self, tool: ToolDef):
        self.tools[tool.name] = tool

    def register_tools(self, tools: List[ToolDef]):
        for t in tools:
            self.register_tool(t)

    def _build_tool_schemas(self) -> List[dict]:
        schemas = []
        for t in self.tools.values():
            schemas.append({
                "type": "function",
                "function": {
                    "name": t.name,
                    "description": t.description,
                    "parameters": t.parameters,
                },
            })
        return schemas

    _TOOL_HARD_TIMEOUT = 120

    def _execute_tool(self, name: str, arguments: dict) -> str:
        if name not in self.tools:
            return json.dumps({"error": f"Unknown tool: {name}"})

        tool = self.tools[name]
        arguments = dict(arguments)

        remaining = self._remaining_seconds()
        if remaining <= 0:
            return json.dumps({"error": "Phase deadline reached before tool execution."})

        if name == "run_command_background" and self.max_duration_seconds > 0:
            return json.dumps({
                "error": (
                    "Background commands are disabled in timed phases because they can "
                    "outlive the phase deadline. Use run_command with a bounded timeout."
                )
            })

        timeout = self._TOOL_HARD_TIMEOUT
        if name == "run_command":
            requested = arguments.get("timeout", 120)
            try:
                requested = max(1, int(requested))
            except (TypeError, ValueError):
                requested = 120
            if remaining != float("inf"):
                requested = min(requested, max(1, int(remaining)))
            arguments["timeout"] = requested
            timeout = requested + 1
        elif name.startswith("browser_"):
            timeout = 90
            if name in {
                "browser_navigate", "browser_get_text", "browser_screenshot",
                "browser_click", "browser_fill", "browser_execute_js",
                "browser_new_tab",
            }:
                requested_ms = arguments.get("timeout_ms", 30000)
                try:
                    requested_ms = max(1, int(requested_ms))
                except (TypeError, ValueError):
                    requested_ms = 30000
                if remaining != float("inf"):
                    requested_ms = min(
                        requested_ms,
                        max(1, int(remaining * 1000)),
                    )
                arguments["timeout_ms"] = requested_ms
                timeout = min(timeout, max(1, requested_ms / 1000.0))

        if remaining != float("inf"):
            timeout = min(timeout, max(1, remaining))

        try:
            # Browser tools use playwright which binds greenlets to the
            # creating thread. Running them in throwaway daemon threads
            # causes "cannot switch to a different thread" errors.
            # Run browser tools directly — playwright has its own timeouts.
            if name.startswith("browser_"):
                result = tool.handler(**arguments)
                if self._remaining_seconds() <= 0:
                    console.print(
                        f"  [yellow]Phase deadline reached while '{name}' was running[/yellow]"
                    )
                if isinstance(result, dict) or isinstance(result, list):
                    return json.dumps(result, indent=2, default=str)
                return str(result)

            result_box = [None]
            error_box = [None]

            def _run():
                try:
                    result_box[0] = tool.handler(**arguments)
                except Exception as exc:
                    error_box[0] = exc

            t = threading.Thread(target=_run, daemon=True)
            t.start()
            t.join(timeout=timeout)

            if t.is_alive():
                console.print(f"  [red bold]Tool '{name}' timed out after {timeout:.0f}s — moving on[/red bold]")
                if self.phase_metrics:
                    self.phase_metrics.error_count += 1
                return json.dumps({
                    "error": f"Tool execution timed out after {timeout:.0f}s. "
                             f"The operation took too long. Try a simpler approach or move to a different target.",
                })

            if error_box[0] is not None:
                raise error_box[0]

            result = result_box[0]
            if isinstance(result, dict) or isinstance(result, list):
                return json.dumps(result, indent=2, default=str)
            return str(result)
        except Exception as e:
            if self.phase_metrics:
                self.phase_metrics.error_count += 1
            return json.dumps({
                "error": str(e),
                "traceback": traceback.format_exc(),
            })

    def _compress_tool_result(self, tool_name: str, result: str) -> str:
        if tool_name in self.LARGE_RESULT_TOOLS:
            cap = self.MAX_TOOL_RESULT_BYTES
        else:
            cap = 8192

        if len(result.encode("utf-8")) <= cap:
            return result

        try:
            parsed = json.loads(result)
            if isinstance(parsed, dict) and "error" in parsed:
                return result[:cap]
        except (json.JSONDecodeError, ValueError):
            pass

        head_budget = int(cap * 0.6)
        tail_budget = int(cap * 0.3)
        result_bytes = result.encode("utf-8")
        head = result_bytes[:head_budget].decode("utf-8", errors="ignore")
        tail = result_bytes[-tail_budget:].decode("utf-8", errors="ignore")
        omitted = len(result_bytes) - head_budget - tail_budget
        return f"{head}\n\n[...{omitted:,} bytes omitted...]\n\n{tail}"

    def _build_rolling_summary(self, dropped: List[dict]) -> str:
        tools_called = []  # type: List[str]
        key_outputs = []  # type: List[str]
        for msg in dropped:
            if msg.get("role") == "assistant":
                tc_list = msg.get("tool_calls", [])
                for tc in tc_list:
                    fn = tc.get("function", {})
                    tools_called.append(fn.get("name", "?"))
                content = msg.get("content", "")
                if content and len(content) > 20:
                    key_outputs.append(content[:300])
            elif msg.get("role") == "tool":
                content = msg.get("content", "")
                if "finding" in content.lower() or "vuln" in content.lower():
                    key_outputs.append(content[:200])

        summary_parts = []
        if tools_called:
            summary_parts.append(f"Tools used: {', '.join(tools_called[:20])}")
        if key_outputs:
            summary_parts.append("Key outputs:\n" + "\n".join(key_outputs[:5]))

        return "\n".join(summary_parts)[:2000]

    def _strip_orphan_tool_messages(self, messages: List[dict]) -> List[dict]:
        """Strip leading tool messages that have no preceding assistant with tool_calls."""
        if not messages:
            return messages
        start = 0
        while start < len(messages) and messages[start].get("role") == "tool":
            start += 1
        if start == 0:
            return messages
        console.print(f"  [yellow]Stripped {start} orphan tool message(s) from slice[/yellow]")
        return messages[start:]

    def _repair_message_ordering(self, messages: List[dict]) -> List[dict]:
        """Fix message ordering: every tool message must follow an assistant with matching tool_calls."""
        repaired = []  # type: List[dict]
        pending_tool_ids = set()  # type: Set[str]
        dropped = 0
        for msg in messages:
            role = msg.get("role", "")
            if role == "assistant":
                pending_tool_ids.clear()
                for tc in msg.get("tool_calls", []):
                    pending_tool_ids.add(tc.get("id", ""))
                repaired.append(msg)
            elif role == "tool":
                tc_id = msg.get("tool_call_id", "")
                if tc_id in pending_tool_ids:
                    repaired.append(msg)
                    pending_tool_ids.discard(tc_id)
                else:
                    dropped += 1
            else:
                pending_tool_ids.clear()
                repaired.append(msg)
        if dropped:
            console.print(f"  [yellow]Repaired message ordering: dropped {dropped} orphan tool msg(s)[/yellow]")
        return repaired

    def _build_checkpoint(self, findings: List[dict], leads: List[dict],
                          notes: List[dict]) -> str:
        """Build a checkpoint of everything discovered so far, to survive truncation."""
        parts = []  # type: List[str]
        if findings:
            parts.append("## Findings Saved (%d)" % len(findings))
            for i, f in enumerate(findings, 1):
                title = f.get("title", f.get("slug", "finding-%d" % i))
                sev = f.get("severity", "?")
                parts.append("  %d. [%s] %s" % (i, sev, title))
        if leads:
            parts.append("## Leads (%d)" % len(leads))
            for i, l in enumerate(leads, 1):
                parts.append("  %d. %s" % (i, l.get("title", l.get("note", ""))[:120]))
        if self._visited_hosts:
            parts.append("## Hosts Tested: %s" % ", ".join(sorted(self._visited_hosts)[:30]))
        if self._blocked_hosts:
            parts.append("## Hosts Blocked (CDN/WAF): %s" % ", ".join(sorted(self._blocked_hosts)[:20]))
        if self._exhausted_endpoints:
            parts.append("## Endpoints Already Exploited (DO NOT re-test):")
            for ep, vc in list(self._exhausted_endpoints.items())[:20]:
                parts.append("  - %s → %s" % (ep, vc))
        if self._vuln_classes_tested:
            parts.append("## Vuln Classes Tested: %s" % ", ".join(sorted(self._vuln_classes_tested)))
        if notes:
            parts.append("## Notes (%d)" % len(notes))
            for n in notes[-5:]:
                parts.append("  - %s" % str(n.get("content", n.get("note", "")))[:150])
        return "\n".join(parts)

    def _truncate_messages(self, messages: List[dict], max_messages: int = 40,
                           findings: Optional[List[dict]] = None,
                           leads: Optional[List[dict]] = None,
                           notes: Optional[List[dict]] = None) -> List[dict]:
        if len(messages) <= max_messages:
            return messages

        checkpoint = self._build_checkpoint(findings or [], leads or [], notes or [])

        if self._compacted:
            system = messages[0]
            sliced = messages[-max_messages:]
            sliced = self._strip_orphan_tool_messages(sliced)
            if not sliced:
                sliced = messages[-4:]
            if checkpoint:
                checkpoint_msg = {
                    "role": "user",
                    "content": (
                        "[CONTEXT RE-COMPACTED] Prior conversation truncated again.\n\n"
                        "## Checkpoint — Everything Discovered So Far\n"
                        "%s\n\n"
                        "DO NOT re-test endpoints listed above. Move to NEW endpoints or NEW vuln classes."
                    ) % checkpoint[:6000],
                }
                return [system, checkpoint_msg] + sliced
            return [system] + sliced

        system = messages[0]
        keep_count = max(max_messages - 2, 6)
        dropped = messages[1:-keep_count]
        tail = messages[-keep_count:]

        tail = self._strip_orphan_tool_messages(tail)
        if not tail:
            tail = messages[-4:]

        summary = self._build_rolling_summary(dropped)

        summary_msg = {
            "role": "user",
            "content": (
                "[CONTEXT COMPACTED] Earlier conversation was compacted to save tokens.\n\n"
                "## Summary of Prior Work\n"
                "%s\n\n"
                "## Checkpoint — Everything Discovered So Far\n"
                "%s\n\n"
                "DO NOT re-test endpoints listed above. Move to NEW endpoints or NEW vuln classes."
            ) % (summary[:3000], checkpoint[:5000]),
        }
        self._compacted = True
        return [system, summary_msg] + tail

    def _extract_flags(self, text: str) -> List[str]:
        """Extract flag/proof-like tokens from any tool result or response."""
        flags = self._FLAG_RE.findall(text)
        # Also grab JSON "proof" field values
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                for key in ("proof", "flag", "token", "secret"):
                    val = parsed.get(key)
                    if val and isinstance(val, str) and len(val) >= 8:
                        flags.append(val)
        except (json.JSONDecodeError, ValueError):
            pass
        return flags

    _INFRA_BLOCK_RE = re.compile(
        r'(?:incapsula|imperva|no Route matched'
        r'|X-Kong-Response-Latency|kong/\d'
        r'|Incapsula incident|X-Iinfo:\s*\d'
        r'|X-Cache:\s*Error from cloudfront'
        r'|Server:\s*CloudFront'
        r'|Server:\s*AmazonS3.*AccessDenied'
        r'|AccessDenied.*Server:\s*AmazonS3'
        r'|Www-Authenticate:\s*Key'
        r'|No API key found'
        r'|Invalid authentication credentials'
        r'|\"message\":\s*\"no Route matched'
        r'|\"message\":\s*\"No API key found'
        r'|X-Okta-Request-Id:'
        r'|X-Rate-Limit-Limit:'
        r'|WWW-Authenticate:\s*Bearer'
        r'|\"errorCode\":\s*\"E0'
        r'|Www-Authenticate:\s*SSWS)',
        re.IGNORECASE,
    )

    _CANARY_DOMAINS = frozenset({
        "evil.example", "example.com", "example.org", "example.net",
        "attacker.com", "evil.com", "test.com", "localhost",
    })
    _CANARY_SUFFIX_RE = re.compile(
        r'\.oastify\.com$|\.burpcollaborator\.net$|\.interact\.sh$'
        r'|\.canarytokens\.com$|schemas\.xmlsoap\.org$'
        r'|\.example$|\.example\.com$|\.test$|\.invalid$|\.localhost$',
        re.IGNORECASE,
    )
    _SSRF_PAYLOAD_IPS = frozenset({
        "127.0.0.1", "0.0.0.0", "localhost",
        "169.254.169.254", "169.254.170.2",
        "100.100.100.200",
        "[::1]", "0177.0.0.1", "2130706433",
    })

    _CANARY_LABEL_RE = re.compile(
        r'(?:attacker|cors.test|exploit-srv|payload-srv|hacker'
        r'|\.ngrok\.|webhook\.site|requestbin|pipedream)',
        re.IGNORECASE,
    )

    def _is_canary_host(self, host: str) -> bool:
        """Return True if host is a canary/test domain or SSRF payload IP, not a real target."""
        h = host.lower()
        if h in self._CANARY_DOMAINS:
            return True
        if h in self._SSRF_PAYLOAD_IPS:
            return True
        if self._CANARY_SUFFIX_RE.search(h):
            return True
        if h.startswith("evil.") or h.startswith("evil-"):
            return True
        if self._CANARY_LABEL_RE.search(h):
            return True
        if re.match(r'^(?:0x[0-9a-f]+|[0-9]+)$', h):
            return True
        return False

    _HEADER_STRIP_RE = re.compile(
        r'(?:-H|--header|--user-agent|-A)\s+(?:"[^"]*"|\'[^\']*\')'
    )

    def _extract_hosts_from_args(self, raw_args: str) -> Set[str]:
        hosts = set()  # type: Set[str]
        cleaned_args = self._HEADER_STRIP_RE.sub('', raw_args)
        for _h in re.findall(r'https?://([a-zA-Z0-9_-]+(?:\.[a-zA-Z0-9_-]+)+)', cleaned_args):
            h_low = _h.lower()
            if not self._is_canary_host(_h) and h_low not in self._INFRA_HOSTS:
                hosts.add(h_low)
        try:
            parsed = json.loads(raw_args)
            if isinstance(parsed, dict):
                for key in ("hostname", "host", "url"):
                    val = parsed.get(key, "")
                    if val:
                        m = re.search(r'(?:https?://)?([a-zA-Z0-9._-]+)', str(val))
                        if m and not self._is_canary_host(m.group(1)):
                            hosts.add(m.group(1).lower())
                cmd = parsed.get("command", "")
                if cmd:
                    for _h in re.findall(r'[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?){2,}', cmd):
                        if not self._is_canary_host(_h):
                            hosts.add(_h.lower())
        except (json.JSONDecodeError, ValueError):
            pass
        return hosts

    def _extract_endpoint_key(self, fn_name: str, raw_args: str) -> str:
        """Extract a stable endpoint key from tool arguments for failure tracking."""
        try:
            parsed = json.loads(raw_args)
            if isinstance(parsed, dict):
                url = parsed.get("url", "")
                path = parsed.get("path", "")
                if url:
                    m = re.search(r'https?://[^/]+(/.+?)(?:\?.*)?$', url)
                    return m.group(1) if m else ""
                if path:
                    return path.split("?")[0]
                code = parsed.get("code", "")
                if code:
                    m = re.search(r"fetch\(['\"]([^'\"]+)['\"]", code)
                    return m.group(1).split("?")[0] if m else ""
        except (json.JSONDecodeError, ValueError):
            pass
        return ""

    def _detect_vuln_class(self, text: str) -> str:
        """Detect which vuln class a tool call belongs to based on keyword matching."""
        text_lower = text.lower()
        best = ""
        best_count = 0
        for cls, keywords in self._VULN_CLASS_KEYWORDS.items():
            count = sum(1 for kw in keywords if kw.lower() in text_lower)
            if count > best_count:
                best_count = count
                best = cls
        return best if best_count >= 1 else ""

    def _should_block_tool(self, fn_name: str, raw_args: str) -> Optional[str]:
        if fn_name in self.LOCAL_TOOLS:
            return None

        if self._quality_save_required:
            missing = sorted(
                {"request", "response", "impact"} - self._quality_evidence_parts
            )
            return (
                "BLOCKED: A high-value result is waiting to be persisted (%s). "
                "Call create_candidate and save_evidence for the missing artifacts "
                "(%s) before making another remote request."
                % (self._quality_save_required, ", ".join(missing))
            )

        # Fix #8b: Hard save enforcement — block ALL remote tools after too many ignored demands
        save_tools = ("save_finding", "create_candidate", "promote_finding",
                      "save_evidence", "write_notes", "save_lead")
        if (self._save_demand_count >= 2
                and not self.recon_mode
                and fn_name not in save_tools):
            return (
                "BLOCKED: You have ignored %d save demands. You MUST call "
                "create_candidate or save_evidence before ANY other action. "
                "Review your notes and tool results — save what you found."
                % self._save_demand_count
            )

        # Block endpoints that have failed 2+ times (Fix #3)
        ep_key = self._extract_endpoint_key(fn_name, raw_args)
        if ep_key and ep_key in self._blocked_auth_endpoints:
            return (
                "BLOCKED: Endpoint '%s' repeatedly returned an authentication gate. "
                "The retry allowance is exhausted. Pivot to a different endpoint or phase."
                % ep_key
            )
        if ep_key and self._failed_endpoints.get(ep_key, 0) >= 2:
            return (
                "BLOCKED: Endpoint '%s' returned errors %d times already. "
                "Stop retrying dead endpoints — test something DIFFERENT."
                % (ep_key, self._failed_endpoints[ep_key])
            )

        # Fix #10: Same-error loop — block endpoint after 5 consecutive identical errors
        if ep_key and self._endpoint_error_streak.get(ep_key, 0) >= 5:
            return (
                "BLOCKED: Endpoint '%s' returned the same error %d times in a row. "
                "This endpoint is not vulnerable to your current approach. PIVOT."
                % (ep_key, self._endpoint_error_streak[ep_key])
            )

        # Exhausted endpoint check — EXACT path match, not substring (Fix #3b)
        if ep_key:
            found_class = self._exhausted_endpoints.get(ep_key)
            if found_class is not None:
                is_read_only = False
                try:
                    parsed = json.loads(raw_args)
                    if isinstance(parsed, dict):
                        method = parsed.get("method", "GET").upper()
                        is_read_only = method in ("GET", "HEAD", "OPTIONS")
                except (json.JSONDecodeError, ValueError):
                    pass
                if not is_read_only:
                    current_class = self._detect_vuln_class(raw_args)
                    if not current_class or current_class == found_class:
                        hint = ""
                        if not self.single_host_mode:
                            unvisited = self._instruction_hosts - self._visited_hosts
                            if unvisited:
                                hint = " Try: %s" % ", ".join("https://" + h for h in sorted(unvisited))
                        return (
                            "BLOCKED: Endpoint '%s' already has a saved finding (%s). "
                            "Test a DIFFERENT endpoint or vuln class.%s" % (ep_key, found_class or "unknown", hint)
                        )

        if self._host_block_turns > 0 and not self.recon_mode and not self.single_host_mode:
            tool_hosts = self._extract_hosts_from_args(raw_args)
            for host in self._blocked_hosts:
                if host in tool_hosts:
                    unvisited = self._instruction_hosts - self._visited_hosts
                    targets = ", ".join("https://" + h for h in sorted(unvisited)) if unvisited else "a different area"
                    return (
                        "BLOCKED: Host '%s' over-tested with no new findings. "
                        "Navigate to: %s" % (host, targets)
                    )
        return None

    def _remaining_seconds(self) -> float:
        if self.max_duration_seconds <= 0 or not hasattr(self, "_start_time"):
            return float("inf")
        return max(
            0.0,
            self.max_duration_seconds - (time.monotonic() - self._start_time),
        )

    def _record_quality_evidence_file(self, filename: str) -> bool:
        """Track the minimum evidence bundle for a quality-triggered finding."""
        normalized = str(filename).lower().replace("-", "_")
        for part in ("request", "response", "impact"):
            if part in normalized:
                self._quality_evidence_parts.add(part)
        return {"request", "response", "impact"}.issubset(
            self._quality_evidence_parts
        )

    def _sleep_with_budget(self, seconds: float) -> bool:
        """Sleep without crossing the phase deadline.

        Returns False when the phase has no time left, allowing callers to stop
        retrying immediately.
        """
        remaining = self._remaining_seconds()
        if remaining <= 0:
            return False
        time.sleep(min(max(seconds, 0.0), remaining))
        return self._remaining_seconds() > 0

    def _check_budget(self) -> bool:
        if self.max_token_budget <= 0:
            return True
        total = self.tokens_in + self.tokens_out
        if total >= self.max_token_budget:
            console.print(f"  [yellow]Token budget exhausted: {total}/{self.max_token_budget}[/yellow]")
            return False
        return True

    def _budget_warning_pct(self) -> float:
        if self.max_token_budget <= 0:
            return 0.0
        total = self.tokens_in + self.tokens_out
        return total / self.max_token_budget

    def _record_step(self, tool_name: str, tokens_in: int = 0, tokens_out: int = 0):
        step = {
            "tool": tool_name,
            "tokens_in": tokens_in,
            "tokens_out": tokens_out,
            "timestamp": time.time(),
        }
        self._steps.append(step)
        if self.phase_metrics:
            self.phase_metrics.record_step(tool_name, tokens_in, tokens_out)

    def run(
        self,
        system_prompt: str,
        task: str,
        context: str = "",
        vuln_class: str = "",
    ) -> AgentResult:
        if vuln_class:
            self._current_vuln_class = vuln_class
        messages = [{"role": "system", "content": system_prompt}]

        user_msg = task
        if context:
            user_msg = f"{context}\n\n---\n\nTASK: {task}"
        messages.append({"role": "user", "content": user_msg})

        tool_schemas = self._build_tool_schemas() if self.tools else None

        _host_pattern = re.compile(r'https?://([a-zA-Z0-9_-]+(?:\.[a-zA-Z0-9_-]+)+)')
        for _text in [task, context]:
            for _h in _host_pattern.findall(_text):
                self._instruction_hosts.add(_h.lower())

        iterations = 0
        consecutive_errors = 0
        consecutive_no_tool = 0
        budget_nearly_exhausted = False
        findings = []  # type: List[dict]
        leads = []  # type: List[dict]
        notes = []  # type: List[dict]
        last_text = ""
        run_start = time.time()
        self._start_time = time.monotonic()
        console.print(f"  [dim]Timer: budget={self.max_duration_seconds}s ({self.max_duration_seconds/60:.0f}m), start={run_start:.0f}[/dim]")

        while True:
            iterations += 1
            elapsed = time.time() - run_start
            if iterations % 10 == 0 or iterations <= 3:
                console.print(
                    f"  [dim]turn {iterations} ({elapsed:.0f}s/{self.max_duration_seconds}s)[/dim]",
                    highlight=False,
                )
            else:
                console.print(
                    f"  [dim]turn {iterations}[/dim]",
                    highlight=False,
                )

            if not self._check_budget():
                break

            if self.max_duration_seconds > 0:
                if elapsed >= self.max_duration_seconds:
                    console.print("  [yellow]Time budget exhausted: %.0fm/%.0fm[/yellow]" % (elapsed / 60, self.max_duration_seconds / 60))
                    break

            if self.max_iterations > 0 and iterations >= self.max_iterations:
                console.print(f"  [yellow]Iteration limit reached: {iterations}/{self.max_iterations}[/yellow]")
                break

            messages = self._truncate_messages(messages, findings=findings,
                                                leads=leads, notes=notes)

            try:
                api_timeout = 180.0
                remaining_for_api = self._remaining_seconds()
                if remaining_for_api != float("inf"):
                    if remaining_for_api <= 0:
                        break
                    api_timeout = max(1.0, min(api_timeout, remaining_for_api))
                kwargs = {
                    "model": self.model,
                    "messages": messages,
                    "timeout": api_timeout,
                }
                if tool_schemas:
                    kwargs["tools"] = tool_schemas

                response = self.client.chat.completions.create(**kwargs)
                consecutive_errors = 0
            except Exception as e:
                err_str = str(e).lower()
                is_timeout = "timeout" in err_str or "timed out" in err_str or "read timed out" in err_str
                is_msg_order = "role 'tool' must be a response" in err_str or "must follow" in err_str
                is_connection = "connection" in err_str or "connect" in err_str or "refused" in err_str or "unreachable" in err_str
                consecutive_errors += 1
                if is_msg_order:
                    console.print(f"  [yellow]Message ordering error — repairing ({consecutive_errors}/5)[/yellow]")
                    messages = self._repair_message_ordering(messages)
                elif is_timeout:
                    console.print(f"  [yellow]API stream timeout (180s) — retrying ({consecutive_errors}/5)[/yellow]")
                elif is_connection:
                    max_conn_retries = 15
                    backoff = min(10 * (2 ** (consecutive_errors - 1)), 120)
                    console.print(f"  [red]API connection error — waiting {backoff}s before retry ({consecutive_errors}/{max_conn_retries})[/red]")
                    if consecutive_errors >= max_conn_retries:
                        return AgentResult(
                            success=False,
                            output=f"API unreachable after {consecutive_errors} retries over ~{sum(min(10 * (2**i), 120) for i in range(consecutive_errors))}s: {e}",
                            findings=findings,
                            leads=leads,
                            notes=notes,
                            tokens_in=self.tokens_in,
                            tokens_out=self.tokens_out,
                            iterations=iterations,
                            steps=self._steps,
                        )
                    if not self._sleep_with_budget(backoff):
                        break
                    continue
                else:
                    console.print(f"  [red]API error: {e}[/red]")
                if self.phase_metrics:
                    self.phase_metrics.error_count += 1
                if consecutive_errors >= 5:
                    return AgentResult(
                        success=False,
                        output=f"API error after {consecutive_errors} retries: {e}",
                        findings=findings,
                        leads=leads,
                        notes=notes,
                        tokens_in=self.tokens_in,
                        tokens_out=self.tokens_out,
                        iterations=iterations,
                        steps=self._steps,
                    )
                if not self._sleep_with_budget(1 if is_msg_order else (3 if is_timeout else 5)):
                    break
                continue

            choice = response.choices[0]
            msg = choice.message

            if response.usage:
                iter_in = response.usage.prompt_tokens or 0
                iter_out = response.usage.completion_tokens or 0
                self.tokens_in += iter_in
                self.tokens_out += iter_out
                if self.phase_metrics:
                    self.phase_metrics.record_iteration(iter_in, iter_out)
                if self.max_token_budget > 0:
                    total = self.tokens_in + self.tokens_out
                    if total >= self.max_token_budget * 0.95:
                        console.print(
                            f"  [yellow]Token budget at 95%+: {total}/{self.max_token_budget} — will finish this turn then stop[/yellow]"
                        )
                        budget_nearly_exhausted = True

            if msg.content:
                last_text = msg.content
                console.print(Panel(
                    Text(msg.content[:2000], style="green"),
                    title="Agent Thinking",
                    border_style="green",
                    width=100,
                ))

            if not msg.tool_calls:
                if self.max_duration_seconds <= 0 and self.max_iterations <= 0:
                    break

                consecutive_no_tool += 1
                elapsed = time.time() - run_start
                remaining = self.max_duration_seconds - elapsed

                below_minimum = self.min_iterations > 0 and iterations < self.min_iterations
                if below_minimum:
                    consecutive_no_tool = 0
                elif consecutive_no_tool >= 3 or remaining <= 60 or not self._check_budget():
                    break

                if self.recon_mode:
                    nudge = (
                        "[SYSTEM] You stopped making tool calls but recon is NOT done. "
                        "You have %d minutes remaining. Continue reconnaissance — "
                        "look for more endpoints, hidden paths, technologies, auth mechanisms, "
                        "and functionality you haven't mapped yet. Make a tool call NOW."
                        % int(remaining / 60)
                    )
                else:
                    found_titles = []  # type: List[str]
                    for f in findings:
                        t = f.get("title", f.get("slug", ""))
                        if t:
                            found_titles.append(t[:60])
                    found_str = ", ".join(found_titles) if found_titles else "none yet"
                    nudge = (
                        "[SYSTEM] You stopped making tool calls but the engagement is NOT over. "
                        "You have %d minutes remaining and %d finding(s) so far (%s). "
                        "You MUST continue testing. PIVOT to a completely different vulnerability class "
                        "you haven't tried yet. Review the vuln classes list in your instructions. "
                        "Pick one you haven't tested and start testing it NOW with a tool call."
                        % (int(remaining / 60), len(findings), found_str)
                    )
                messages.append({"role": "assistant", "content": msg.content or ""})
                messages.append({"role": "user", "content": nudge})
                console.print("  [yellow]Nudge: %dm remaining, %d findings — agent must continue[/yellow]" % (int(remaining / 60), len(findings)))
                continue

            consecutive_no_tool = 0

            assistant_msg = {"role": "assistant", "content": msg.content or ""}
            assistant_msg["tool_calls"] = [
                {
                    "id": tc.id,
                    "type": "function",
                    "function": {
                        "name": tc.function.name,
                        "arguments": tc.function.arguments,
                    },
                }
                for tc in msg.tool_calls
            ]
            messages.append(assistant_msg)

            finding_saved_this_turn = False
            evidence_saved_this_turn = False
            turn_tool_results = []  # type: List[tuple]
            for tc in msg.tool_calls:
                fn_name = tc.function.name
                try:
                    fn_args = json.loads(tc.function.arguments)
                except json.JSONDecodeError:
                    fn_args = {}

                from rich.markup import escape as _esc
                console.print(f"  [cyan]tool:[/cyan] {_esc(fn_name)}({_esc(json.dumps(fn_args)[:300])})")

                block_reason = self._should_block_tool(fn_name, tc.function.arguments)
                if block_reason:
                    result = json.dumps({"error": block_reason})
                    console.print(f"  [red bold]HARD BLOCK:[/red bold] {_esc(block_reason[:200])}")
                else:
                    result = self._execute_tool(fn_name, fn_args)
                turn_tool_results.append((fn_name, result))
                console.print(f"  [dim]result:[/dim] {_esc(result[:400])}")
                self._record_step(fn_name)

                # --- Track failed endpoints (Fix #3) — skip Burp error pages ---
                if fn_name not in self.LOCAL_TOOLS and not block_reason:
                    ep_key = self._extract_endpoint_key(fn_name, tc.function.arguments)
                    if ep_key and re.search(r'"(?:error|status)":\s*"?(?:not_found|404|403)', result) and not self._BURP_PAGE_RE.search(result):
                        self._failed_endpoints[ep_key] = self._failed_endpoints.get(ep_key, 0) + 1
                        if self._failed_endpoints[ep_key] >= 2:
                            console.print(f"  [red]Endpoint failed {self._failed_endpoints[ep_key]}x: {_esc(ep_key[:80])}[/red]")

                    if ep_key and self._AUTH_GATE_RE.search(result) and not self._CDN_WAF_RE.search(result):
                        self._auth_gate_streak[ep_key] = self._auth_gate_streak.get(ep_key, 0) + 1
                        if self._auth_gate_streak[ep_key] >= 3:
                            self._blocked_auth_endpoints.add(ep_key)
                            console.print(
                                f"  [red bold]Auth gate exhausted on {_esc(ep_key[:80])} — future retries blocked[/red bold]"
                            )
                    elif ep_key and re.search(r'HTTP/[12](?:\.\d)?\s+2\d\d', result):
                        self._auth_gate_streak.pop(ep_key, None)
                        self._blocked_auth_endpoints.discard(ep_key)

                # --- Fix #10: Same-error loop detection ---
                if fn_name not in self.LOCAL_TOOLS and not block_reason and ep_key:
                    error_match = re.search(r'"error":\s*"([^"]{5,60})"', result)
                    if error_match:
                        error_body = error_match.group(1)
                        if self._last_endpoint_error.get(ep_key) == error_body:
                            self._endpoint_error_streak[ep_key] = self._endpoint_error_streak.get(ep_key, 1) + 1
                            if self._endpoint_error_streak[ep_key] >= 4:
                                console.print(f"  [red]Same error {self._endpoint_error_streak[ep_key]}x on {_esc(ep_key[:60])}: {_esc(error_body[:40])}[/red]")
                        else:
                            self._endpoint_error_streak[ep_key] = 1
                        self._last_endpoint_error[ep_key] = error_body
                    elif ep_key in self._endpoint_error_streak:
                        del self._endpoint_error_streak[ep_key]
                        if ep_key in self._last_endpoint_error:
                            del self._last_endpoint_error[ep_key]

                # --- Track vuln class from tool arguments (Fix #2) ---
                if fn_name not in self.LOCAL_TOOLS:
                    detected_class = self._detect_vuln_class(tc.function.arguments + " " + result[:500])
                    if detected_class:
                        self._current_vuln_class = detected_class

                # --- Track write_notes calls (Fix #4) ---
                if fn_name == "write_notes":
                    self._turns_since_notes_update = 0

                # --- Track quick-wins (Fix #9) ---
                if not self._quick_wins_done and fn_name not in self.LOCAL_TOOLS:
                    args_lower = tc.function.arguments.lower()
                    if any(qw in args_lower for qw in self._QUICK_WIN_PATHS):
                        self._quick_wins_done = True

                save_succeeded = (
                    "REJECTED" not in result
                    and not re.search(r'"error"\s*:', result, re.IGNORECASE)
                )
                if fn_name in ("save_finding", "create_candidate", "promote_finding"):
                    if save_succeeded:
                        finding_saved_this_turn = True
                        if fn_name == "save_finding":
                            evidence_saved_this_turn = True
                            self._quality_save_required = ""
                            self._quality_evidence_parts.clear()
                        elif fn_name == "promote_finding" and fn_args.get("evidence"):
                            for evidence_name in fn_args["evidence"]:
                                self._record_quality_evidence_file(evidence_name)
                            if self._record_quality_evidence_file(""):
                                evidence_saved_this_turn = True
                                self._quality_save_required = ""
                                self._quality_evidence_parts.clear()
                        findings.append(fn_args)
                        if self.phase_metrics:
                            self.phase_metrics.findings_count += 1
                elif fn_name == "save_evidence":
                    if save_succeeded:
                        finding_saved_this_turn = True
                        if not self._quality_save_required or self._record_quality_evidence_file(
                            fn_args.get("filename", "")
                        ):
                            evidence_saved_this_turn = True
                            self._quality_save_required = ""
                            self._quality_evidence_parts.clear()
                elif fn_name == "save_observation":
                    if save_succeeded:
                        notes.append(fn_args)
                elif fn_name == "save_lead":
                    leads.append(fn_args)
                    if self.phase_metrics:
                        self.phase_metrics.leads_count += 1
                elif fn_name in ("save_note", "write_notes"):
                    notes.append(fn_args)

                compressed = self._compress_tool_result(fn_name, result)
                messages.append({
                    "role": "tool",
                    "tool_call_id": tc.id,
                    "content": compressed,
                })

            # --- Track visited hosts from tool arguments ---
            dns_failed_hosts = set()  # type: set
            for _tn, _tr in turn_tool_results:
                if 'UnknownHostException' in _tr or 'Could not resolve host' in _tr:
                    for _fh in re.findall(r'(?:UnknownHostException|Could not resolve host)[:\s]+([a-zA-Z0-9_.-]+)', _tr):
                        dns_failed_hosts.add(_fh.lower().rstrip('.'))
            old_visited_count = len(self._visited_hosts)
            turn_hosts = set()  # type: set
            for tc in msg.tool_calls:
                for _h in re.findall(r'https?://([a-zA-Z0-9_-]+(?:\.[a-zA-Z0-9_-]+)+)', tc.function.arguments):
                    h_lower = _h.lower()
                    if h_lower and h_lower not in dns_failed_hosts and not self._is_canary_host(h_lower) and h_lower not in self._INFRA_HOSTS:
                        self._visited_hosts.add(h_lower)
                        turn_hosts.add(h_lower)
                for _h in self._extract_hosts_from_args(tc.function.arguments):
                    if _h and '.' in _h and _h not in dns_failed_hosts and _h not in self._INFRA_HOSTS:
                        self._visited_hosts.add(_h)
                        turn_hosts.add(_h)
            # Fix #11: Track per-host turn depth
            for h in turn_hosts:
                if h in self._instruction_hosts:
                    self._host_turn_counts[h] = self._host_turn_counts.get(h, 0) + 1
            if len(self._visited_hosts) > old_visited_count:
                self._blocked_hosts.clear()
                self._host_block_turns = 0

            # A concrete high-value signal requires immediate persistence. This
            # is independent of the periodic turn counter so short-lived proof
            # cannot be lost while the agent continues exploring.
            if (not evidence_saved_this_turn
                    and not self._quality_save_required):
                quality_text = "\n".join(
                    [msg.content or ""]
                    + [result for name, result in turn_tool_results if name not in self.LOCAL_TOOLS]
                )
                quality_match = self._QUALITY_FINDING_RE.search(quality_text)
                if quality_match:
                    self._quality_save_required = quality_match.group(0)[:120]
                    self._quality_evidence_parts.clear()
                    messages.append({
                        "role": "user",
                        "content": (
                            "[SYSTEM] HIGH-VALUE RESULT DETECTED: %s. Stop remote testing. "
                            "Create a candidate and save the request, response, and impact evidence now. "
                            "Remote tools remain blocked until persistence succeeds."
                            % self._quality_save_required
                        ),
                    })
                    console.print(
                        "  [magenta bold]High-value result detected — evidence save required[/magenta bold]"
                    )

            # --- Target-down tracking ---
            if self.max_duration_seconds > 0:
                down_hits = 0
                remote_calls = 0
                for _tn, _tr in turn_tool_results:
                    if _tn not in self.LOCAL_TOOLS:
                        remote_calls += 1
                        if self._TARGET_DOWN_RE.search(_tr):
                            down_hits += 1
                if remote_calls > 0:
                    if down_hits == remote_calls:
                        self._consecutive_target_down += 1
                    else:
                        self._consecutive_target_down = 0

                # --- Auth failure detection ---
                _http_results = [
                    (_tn, _tr) for _tn, _tr in turn_tool_results
                    if _tn in self.HTTP_TOOLS or (
                        _tn == "run_command"
                        and re.search(r'HTTP/[12](?:\.\d)?\s+[1-5]\d\d', _tr)
                    )
                ]
                auth_fails = sum(
                    1 for _tn, _tr in _http_results
                    if self._AUTH_FAILURE_RE.search(_tr)
                    and not self._INFRA_BLOCK_RE.search(_tr)
                )
                if auth_fails > 0 and not self._auth_nudged:
                    messages.append({
                        "role": "user",
                        "content": (
                            "[SYSTEM] AUTH CHECK: You are getting 401/403 responses. "
                            "FIRST: check if these are WAF/CDN blocks (Imperva, CloudFront "
                            "'X-Cache: Error from cloudfront', Kong 'no Route matched', "
                            "Okta API rejections) OR an API-key gate ('missing key', "
                            "'Unauthorized' from istio-envoy/API gateway). "
                            "If it's an API-key gate with no way to obtain a key, "
                            "mark all vulns as NOT_APPLICABLE and move on — "
                            "re-auth is impossible. "
                            "ONLY if the 401/403 is from an actual application auth gate "
                            "(login page, session cookie, JWT), then re-authenticate with "
                            "saved credentials. Spend at most 2 turns on this check."
                        ),
                    })
                    console.print("  [yellow]Auth failure detected — nudging re-login[/yellow]")
                    self._auth_nudged = True
                    self._auth_nudge_turn = iterations
                elif self._auth_nudged and len(_http_results) > 0:
                    if iterations - self._auth_nudge_turn >= 8:
                        success_responses = sum(
                            1 for _tn, _tr in _http_results
                            if re.search(r'HTTP/[12](?:\.\d)?\s+2\d\d', _tr)
                        )
                        if success_responses > 0:
                            self._auth_nudged = False

                # --- Uniform-response detection (all-403 early warning) ---
                if _http_results and not self.recon_mode:
                    _status_codes = []
                    for _tn, _tr in _http_results:
                        _sm = re.search(r'HTTP/[12](?:\.\d)?\s+(\d{3})', _tr)
                        if _sm:
                            _status_codes.append(int(_sm.group(1)))
                    if _status_codes:
                        _dominant = _status_codes[0]
                        if all(s == _dominant for s in _status_codes):
                            if _dominant == self._last_http_status:
                                self._consecutive_same_status += len(_status_codes)
                            else:
                                self._consecutive_same_status = len(_status_codes)
                                self._last_http_status = _dominant
                        else:
                            self._consecutive_same_status = 0
                            self._last_http_status = 0
                    if self._consecutive_same_status >= 4 and self._last_http_status in (403, 404):
                        messages.append({
                            "role": "user",
                            "content": (
                                "[SYSTEM] DEAD HOST: Last %d HTTP responses ALL returned %d. "
                                "This host has no exploitable surface. STOP testing it. "
                                "Record coverage as dead and move to a DIFFERENT host immediately."
                                % (self._consecutive_same_status, self._last_http_status)
                            ),
                        })
                        console.print(
                            "  [red]UNIFORM %d × %d — dead host nudge[/red]"
                            % (self._consecutive_same_status, self._last_http_status)
                        )
                        self._consecutive_same_status = 0

            if finding_saved_this_turn and self.max_duration_seconds > 0:
                latest = findings[-1] if findings else {}
                ep = latest.get("endpoint", "")
                ep_path = ep.split(" ", 1)[-1] if " " in ep else ep
                if ep_path:
                    self._exhausted_endpoints[ep_path] = self._current_vuln_class or "unknown"
                self._turns_on_exhausted = 0

                unvisited_hint = ""
                if not self.single_host_mode:
                    unvisited = self._instruction_hosts - self._visited_hosts
                    if unvisited:
                        unvisited_hint = (
                            " Unvisited hosts from your instructions: %s — explore those FIRST."
                            % ", ".join("https://" + h for h in sorted(unvisited))
                        )

                messages.append({
                    "role": "user",
                    "content": (
                        "[SYSTEM] Finding saved. You are DONE with this endpoint (%s). "
                        "Do NOT re-verify, re-capture evidence, or call promote_finding. "
                        "Do NOT make any more requests to this endpoint. "
                        "PIVOT NOW to a completely different vulnerability class or target.%s "
                        "You have %d finding(s) so far. Keep hunting."
                        % (ep or "unknown", unvisited_hint, len(findings))
                    ),
                })
                console.print("  [yellow]Pivot nudge: %d finding(s), endpoint %s exhausted[/yellow]" % (len(findings), ep or "?"))
                self._turns_since_new_finding = 0

            # --- Flag/proof detection ---
            if self.max_duration_seconds > 0:
                turn_flags = []  # type: List[str]
                for tc in msg.tool_calls:
                    for m in messages[-len(msg.tool_calls):]:
                        if m.get("role") == "tool":
                            turn_flags.extend(self._extract_flags(m.get("content", "")))
                if msg.content:
                    turn_flags.extend(self._extract_flags(msg.content))

                duplicates = [f for f in turn_flags if f in self._seen_flags]
                new_flags = [f for f in turn_flags if f not in self._seen_flags]

                for f in new_flags:
                    self._seen_flags.add(f)
                    self._turns_since_new_finding = 0
                    console.print("  [green]New flag/proof seen: %s[/green]" % f[:40])

                # Proof-pattern alert: demand immediate save (exploit phases only;
                # recon shouldn't be hunting for proofs/flags).
                if new_flags and not finding_saved_this_turn and not self.recon_mode:
                    flag_str = new_flags[0][:60]
                    messages.append({
                        "role": "user",
                        "content": (
                            "[SYSTEM] PROOF PATTERN DETECTED in tool response: '%s'. "
                            "This matches a proof/secret/flag pattern. SAVE IT NOW: "
                            "create_candidate + save_evidence with the EXACT string "
                            "in the proof field. Do NOT continue until saved."
                            % flag_str
                        ),
                    })
                    console.print("  [magenta]Proof alert: '%s' — demanding save[/magenta]" % flag_str)

                # Escalating duplicate detection — exploit phases only (vuln-class pivot
                # advice doesn't apply to recon).
                if (duplicates and not new_flags and not finding_saved_this_turn
                        and not self.recon_mode):
                    dup_flag = duplicates[0]
                    count = self._duplicate_flag_counts.get(dup_flag, 0) + 1
                    self._duplicate_flag_counts[dup_flag] = count
                    dup_display = dup_flag[:40]

                    if count >= 3:
                        messages.append({
                            "role": "user",
                            "content": (
                                "[SYSTEM] TECHNIQUE EXHAUSTED: '%s' triggered %d times. "
                                "This exploit path is fully mined — STOP using it on "
                                "ANY target. Switch to a COMPLETELY DIFFERENT vulnerability "
                                "class NOW." % (dup_display, count)
                            ),
                        })
                        console.print(
                            "  [red bold]TECHNIQUE EXHAUSTED: '%s' x%d[/red bold]"
                            % (dup_display, count)
                        )
                    else:
                        messages.append({
                            "role": "user",
                            "content": (
                                "[SYSTEM] DUPLICATE: '%s' is a proof you already found. "
                                "Same exploit on different targets gives the SAME proof. "
                                "STOP this approach and PIVOT to a different vulnerability "
                                "class." % dup_display
                            ),
                        })
                        console.print(
                            "  [red]DUPLICATE: %s (x%d) — forcing pivot[/red]"
                            % (dup_display, count)
                        )

                # --- Staleness detection (exploit phases only) ---
                if self.recon_mode or self.disable_staleness:
                    pass  # recon / single-vuln exploit — no staleness rotation
                else:
                    if not finding_saved_this_turn and not new_flags:
                        self._turns_since_new_finding += 1
                    if self._host_block_turns > 0:
                        self._host_block_turns -= 1

                    if self._turns_since_new_finding >= self._staleness_threshold:
                        elapsed = time.time() - run_start
                        remaining = self.max_duration_seconds - elapsed

                        unvisited = self._instruction_hosts - self._visited_hosts
                        if unvisited and self._host_block_turns == 0 and not self.single_host_mode:
                            self._blocked_hosts = self._visited_hosts.copy()
                            self._host_block_turns = 8
                            console.print(
                                "  [red bold]HOST BLOCKED: %s — forcing move to %s[/red bold]"
                                % (", ".join(sorted(self._blocked_hosts)),
                                   ", ".join(sorted(unvisited)))
                            )

                        # Track current vuln class as tested (Fix #2)
                        if self._current_vuln_class:
                            self._vuln_classes_tested.add(self._current_vuln_class)
                        untested = [c for c in self._VULN_CLASSES if c not in self._vuln_classes_tested]
                        if untested:
                            untested_str = ", ".join(untested[:6])
                            stale_msg = (
                                "[SYSTEM] STALE: %d turns without finding anything new. "
                                "Your current approach (%s) is EXHAUSTED. "
                                "ABANDON it completely. UNTESTED classes you MUST try: %s. "
                                "Pick the FIRST one and start testing it NOW. "
                                "%d minutes remaining."
                                % (self._turns_since_new_finding,
                                   self._current_vuln_class or "unknown",
                                   untested_str, int(remaining / 60))
                            )
                        else:
                            stale_msg = (
                                "[SYSTEM] STALE: %d turns without finding anything new. "
                                "ABANDON your current approach completely. Try a DIFFERENT "
                                "endpoint, parameter, or technique within any class. "
                                "%d minutes remaining."
                                % (self._turns_since_new_finding, int(remaining / 60))
                            )

                        messages.append({"role": "user", "content": stale_msg})
                        console.print(
                            "  [red]Stale: %d turns — forcing approach change (tested: %s)[/red]"
                            % (self._turns_since_new_finding,
                               ", ".join(sorted(self._vuln_classes_tested)) or "none")
                        )
                        self._turns_since_new_finding = 0

                # --- Exhausted endpoint detection ---
                if self._exhausted_endpoints and not finding_saved_this_turn:
                    hitting_exhausted = False
                    for tc in msg.tool_calls:
                        for ep in self._exhausted_endpoints:
                            if ep in tc.function.arguments:
                                try:
                                    parsed_args = json.loads(tc.function.arguments)
                                    method = parsed_args.get("method", "GET").upper() if isinstance(parsed_args, dict) else "GET"
                                except (json.JSONDecodeError, ValueError):
                                    method = "GET"
                                if method not in ("GET", "HEAD", "OPTIONS"):
                                    hitting_exhausted = True
                                    break
                        if hitting_exhausted:
                            break
                    if hitting_exhausted:
                        self._turns_on_exhausted += 1
                    else:
                        self._turns_on_exhausted = 0

                    if self._turns_on_exhausted >= 3:
                        unvisited = self._instruction_hosts - self._visited_hosts
                        unvisited_str = (
                            ", ".join("https://" + h for h in sorted(unvisited))
                            if unvisited else "none identified"
                        )
                        messages.append({
                            "role": "user",
                            "content": (
                                "[SYSTEM] ENDPOINT EXHAUSTED: You spent %d turns hitting "
                                "endpoint(s) you already saved findings for: %s. "
                                "STOP. These are DONE. Move to: %s."
                                % (self._turns_on_exhausted,
                                   ", ".join(sorted(self._exhausted_endpoints.keys())),
                                   unvisited_str)
                            ),
                        })
                        console.print(
                            "  [red bold]ENDPOINT EXHAUSTED: %d turns post-save[/red bold]"
                            % self._turns_on_exhausted
                        )
                        self._turns_on_exhausted = 0

                # --- Forced notes update (Fix #4) ---
                notes_called = any(
                    tc.function.name == "write_notes" for tc in msg.tool_calls
                )
                if not notes_called:
                    self._turns_since_notes_update += 1
                if self._turns_since_notes_update >= 10:
                    messages.append({
                        "role": "user",
                        "content": (
                            "[SYSTEM] NOTES OVERDUE: You have not updated your notes in %d turns. "
                            "Call write_notes NOW with what you've tested and found so far. "
                            "This prevents losing progress when context is trimmed."
                            % self._turns_since_notes_update
                        ),
                    })
                    console.print(
                        "  [yellow]Notes overdue: %d turns since last write_notes[/yellow]"
                        % self._turns_since_notes_update
                    )

                # --- Fix #10: Burp proxy error detection ---
                burp_in_results = any(
                    self._BURP_PAGE_RE.search(tr)
                    for _tn, tr in turn_tool_results
                    if _tn not in self.LOCAL_TOOLS
                )
                if burp_in_results:
                    messages.append({
                        "role": "user",
                        "content": (
                            "[SYSTEM] PROXY ERROR: Some responses were Burp Suite "
                            "HTTP/2 error pages, NOT real application responses. "
                            "IGNORE those entries. RETRY any request that got a "
                            "Burp error page — it usually works on the second try."
                        ),
                    })
                    console.print("  [yellow]Burp proxy errors detected in results[/yellow]")

                # --- CDN/WAF block fast-pivot ---
                waf_hits = sum(
                    1 for _tn, _tr in turn_tool_results
                    if _tn not in self.LOCAL_TOOLS and self._CDN_WAF_RE.search(_tr)
                )
                remote_count = sum(1 for _tn, _ in turn_tool_results if _tn not in self.LOCAL_TOOLS)
                if remote_count > 0 and waf_hits == remote_count:
                    self._consecutive_waf_blocks += 1
                elif remote_count > 0:
                    self._consecutive_waf_blocks = 0
                if self._consecutive_waf_blocks >= 3:
                    messages.append({
                        "role": "user",
                        "content": (
                            "[SYSTEM] CDN/WAF DEAD END: %d consecutive turns returned "
                            "403/406 from the CDN (Varnish/Cloudflare/Fastly/nginx). "
                            "The CDN is blocking ALL your payloads before they reach "
                            "the application. Continuing to send variants is POINTLESS. "
                            "STOP this vuln class on this host and move to a DIFFERENT "
                            "vulnerability class or a DIFFERENT endpoint that bypasses "
                            "the CDN (e.g. API endpoints, authenticated paths)."
                            % self._consecutive_waf_blocks
                        ),
                    })
                    console.print(
                        "  [red bold]CDN/WAF dead end: %d turns of 403/406 — forcing pivot[/red bold]"
                        % self._consecutive_waf_blocks
                    )
                    self._consecutive_waf_blocks = 0

                # --- Rate limit (429) detection and backoff ---
                rate_limit_hits = sum(
                    1 for _tn, _tr in turn_tool_results
                    if _tn not in self.LOCAL_TOOLS and self._RATE_LIMIT_RE.search(_tr)
                )
                if rate_limit_hits > 0:
                    self._consecutive_rate_limits += 1
                    backoff = min(5 * (2 ** (self._consecutive_rate_limits - 1)), 60)
                    self._rate_limit_backoff = backoff
                    messages.append({
                        "role": "user",
                        "content": (
                            "[SYSTEM] RATE LIMITED (429): The target is rate-limiting "
                            "your requests (%d consecutive turns). SLOW DOWN. Wait %d "
                            "seconds before your next request. Switch to a DIFFERENT "
                            "endpoint or host. Do NOT hammer the same endpoint."
                            % (self._consecutive_rate_limits, backoff)
                        ),
                    })
                    console.print(
                        "  [red]Rate limited: %d turns — backoff %ds[/red]"
                        % (self._consecutive_rate_limits, backoff)
                    )
                    if not self._sleep_with_budget(backoff):
                        break
                elif self._consecutive_rate_limits > 0:
                    self._consecutive_rate_limits = max(0, self._consecutive_rate_limits - 1)
                    self._rate_limit_backoff = 0

                # --- Fix #9: Quick-wins demand (one-time, turns 3-7) ---
                if (not self._quick_wins_done
                        and not self._quick_wins_demanded
                        and 3 <= iterations <= 7):
                    self._quick_wins_demanded = True
                    messages.append({
                        "role": "user",
                        "content": (
                            "[SYSTEM] QUICK WINS REQUIRED: Before deep testing, check "
                            "these paths NOW using browser_execute_js with this snippet:\n"
                            "var paths=['/.env','/.git/config','/robots.txt','/.DS_Store',"
                            "'/admin','/debug','/swagger.json','/api-docs','/graphql',"
                            "'/actuator/env','/phpinfo.php','/.svn/entries',"
                            "'/assets/configs/config.json','/assets/configs/okta-config.json',"
                            "'/assets/data/menu.json','/config.json'];"
                            "Promise.all(paths.map(function(p){return fetch(p)"
                            ".then(function(r){return p+' '+r.status})"
                            ".catch(function(){return p+' ERR'})})).then(function(a){"
                            "document.title=a.join('\\n')})\n"
                            "Then read the page title for all results at once."
                        ),
                    })
                    console.print(
                        "  [yellow]Quick wins demanded with JS snippet (turn %d)[/yellow]"
                        % iterations
                    )

                # --- Fix #8: Force save demand ---
                if finding_saved_this_turn:
                    self._turns_without_any_save = 0
                    self._save_demand_ignored = False
                    self._turns_since_save_demand = 0
                    self._save_demand_count = 0
                else:
                    self._turns_without_any_save += 1
                    self._turns_since_save_demand += 1

                # A) Bot's thinking mentions finding-language but didn't save
                # Skip for recon_mode (enum shouldn't be saving findings anyway)
                _has_finding_lang = (
                    msg.content
                    and not finding_saved_this_turn
                    and not self.recon_mode
                    and self._FINDING_LANGUAGE_RE.search(msg.content)
                )
                if _has_finding_lang:
                    messages.append({
                        "role": "user",
                        "content": (
                            "[SYSTEM] SAVE REQUIRED: Your analysis mentions a "
                            "vulnerability or data leak. STOP exploring and "
                            "SAVE IT NOW. Call create_candidate with: title, "
                            "endpoint, description of what you found, and "
                            "the response data as evidence. A finding not "
                            "saved is a finding LOST."
                        ),
                    })
                    console.print(
                        "  [magenta]Finding language in thinking — "
                        "demanding save[/magenta]"
                    )

                # B) Sensitive data detected in tool results
                if not finding_saved_this_turn:
                    sensitive_hit = any(
                        _tn not in self.LOCAL_TOOLS
                        and self._SENSITIVE_RESPONSE_RE.search(_tr)
                        and not self._SENSITIVE_FALSE_POSITIVE_RE.search(_tr)
                        for _tn, _tr in turn_tool_results
                    )
                    if sensitive_hit:
                        messages.append({
                            "role": "user",
                            "content": (
                                "[SYSTEM] SENSITIVE DATA DETECTED: A response "
                                "contains exposed credentials or secrets. This "
                                "IS a finding — information disclosure. SAVE IT "
                                "NOW with create_candidate. Include the endpoint "
                                "and the sensitive data as evidence."
                            ),
                        })
                        console.print(
                            "  [magenta]Sensitive data in response — "
                            "demanding save[/magenta]"
                        )

                # B2) Token budget warning at 80% — soft note, NOT "wrap up"
                budget_pct = self._budget_warning_pct()
                if budget_pct >= 0.70 and not getattr(self, '_budget_warned', False):
                    self._budget_warned = True
                    tokens_left = self.max_token_budget - (self.tokens_in + self.tokens_out)
                    wrap_msg = (
                        "[SYSTEM NOTE] Token budget at %.0f%%. "
                        "~%d tokens remaining. Keep testing — all tools are still available. "
                        "Save your progress (notes, coverage verdicts, candidates) as you go."
                        % (budget_pct * 100, tokens_left)
                    )
                    messages.append({
                        "role": "user",
                        "content": wrap_msg,
                    })
                    console.print(
                        "  [yellow]Budget at %.0f%% — noted (no wrap-up)[/yellow]"
                        % (budget_pct * 100)
                    )

                # C) Periodic save demand — escalates if ignored, then HARD BLOCKS
                # Skip for recon_mode: enum/recon agents aren't supposed to save findings
                save_cadence = 4 if self._save_demand_ignored else 10
                if (not self.recon_mode
                        and self._turns_without_any_save >= 10
                        and self._turns_since_save_demand >= save_cadence):
                    self._turns_since_save_demand = 0
                    if not self._save_demand_ignored:
                        self._save_demand_ignored = True
                    self._save_demand_count += 1
                    if self._save_demand_count >= 2:
                        messages.append({
                            "role": "user",
                            "content": (
                                "[SYSTEM] HARD BLOCK ACTIVE: %d save demands ignored. "
                                "ALL tool calls except create_candidate / save_evidence "
                                "/ write_notes are BLOCKED until you save a finding. "
                                "Review your notes — you MUST have found something in "
                                "%d turns of testing."
                                % (self._save_demand_count, self._turns_without_any_save)
                            ),
                        })
                        console.print(
                            "  [red bold]SAVE HARD BLOCK active (%d demands ignored, "
                            "%d turns)[/red bold]"
                            % (self._save_demand_count, self._turns_without_any_save)
                        )
                    else:
                        messages.append({
                            "role": "user",
                            "content": (
                                "[SYSTEM] NO FINDINGS SAVED in %d turns. STOP and "
                                "REVIEW what you discovered. Saveable findings:\n"
                                "- 200 on another user/branch resource (IDOR)\n"
                                "- Credentials/secrets in responses (info disclosure)\n"
                                "- Unauthorized state change (business logic)\n"
                                "- Internal paths or stack traces in errors\n"
                                "Call create_candidate NOW for anything that matches. "
                                "WARNING: %d more ignored demands will BLOCK all tools."
                                % (self._turns_without_any_save, 2 - self._save_demand_count)
                            ),
                        })
                    console.print(
                        "  [red bold]No save in %d turns — demanding "
                        "review (cadence: %d, demand #%d)[/red bold]"
                        % (self._turns_without_any_save, save_cadence, self._save_demand_count)
                    )

                # --- Unvisited host demand (escalating, exploit only) ---
                if (self._instruction_hosts and len(self._instruction_hosts) > 1
                        and not self.recon_mode and not self.single_host_mode):
                    unvisited = self._instruction_hosts - self._visited_hosts
                    if unvisited:
                        targets = ", ".join("https://" + h for h in sorted(unvisited))
                        if iterations >= 30 and self._host_block_turns == 0:
                            self._blocked_hosts = self._visited_hosts.copy()
                            self._host_block_turns = 10
                            messages.append({
                                "role": "user",
                                "content": (
                                    "[SYSTEM] HOST COVERAGE BLOCK: You have NEVER visited "
                                    "%s despite being told to explore them. Requests to "
                                    "already-visited hosts are BLOCKED until you visit "
                                    "the missing host(s). Navigate to: %s NOW."
                                    % (targets, targets)
                                ),
                            })
                            console.print(
                                "  [red bold]Host coverage block: forcing visit to %s[/red bold]"
                                % targets
                            )
                        elif iterations % 15 == 0:
                            messages.append({
                                "role": "user",
                                "content": (
                                    "[SYSTEM] COVERAGE GAP: Your instructions mention hosts "
                                    "you have NOT explored yet: %s. Navigate to these NOW."
                                    % targets
                                ),
                            })
                            console.print(
                                "  [yellow]Coverage gap: unvisited hosts: %s[/yellow]"
                                % ", ".join(sorted(unvisited))
                            )

                # --- Fix #11: Host depth imbalance demand (exploit only) ---
                if (self._instruction_hosts and len(self._instruction_hosts) > 1
                        and iterations >= 50 and iterations % 25 == 0
                        and self._host_block_turns == 0
                        and not self.recon_mode and not self.single_host_mode):
                    total_host_turns = sum(self._host_turn_counts.values()) or 1
                    under_tested = []  # type: List[str]
                    for ih in self._instruction_hosts:
                        host_turns = self._host_turn_counts.get(ih, 0)
                        share = host_turns / total_host_turns
                        if share < 0.15 and ih in self._visited_hosts:
                            under_tested.append(ih)
                    if under_tested:
                        targets = ", ".join("https://" + h for h in sorted(under_tested))
                        self._blocked_hosts = self._visited_hosts - set(under_tested)
                        self._host_block_turns = 8
                        messages.append({
                            "role": "user",
                            "content": (
                                "[SYSTEM] HOST DEPTH IMBALANCE: %s has had less than "
                                "15%% of your testing turns. Navigate there NOW and "
                                "explore it thoroughly — test endpoints, read responses, "
                                "look for vulns. Requests to over-tested hosts are "
                                "BLOCKED for 8 turns." % targets
                            ),
                        })
                        console.print(
                            "  [red bold]Host depth block: under-tested %s[/red bold]"
                            % targets
                        )

                # --- Target-down auto-stop ---
                if self._consecutive_target_down >= self.TARGET_DOWN_THRESHOLD:
                    messages.append({
                        "role": "user",
                        "content": (
                            "[SYSTEM] TARGET OFFLINE: All requests have failed for "
                            "%d consecutive turns (HTTP 410/502/503 or connection "
                            "refused). Engagement terminated."
                            % self._consecutive_target_down
                        ),
                    })
                    console.print(
                        "  [red bold]TARGET DOWN %d turns — auto-stopping[/red bold]"
                        % self._consecutive_target_down
                    )
                    break

            if budget_nearly_exhausted:
                console.print(
                    "  [yellow]Token budget exhausted: %d/%d[/yellow]"
                    % (self.tokens_in + self.tokens_out, self.max_token_budget)
                )
                break

            if self.iteration_delay > 0:
                if not self._sleep_with_budget(self.iteration_delay):
                    break

        structured = self._parse_structured_output(last_text, findings, leads)

        return AgentResult(
            success=True,
            output=last_text,
            findings=findings,
            leads=leads,
            notes=notes,
            tokens_in=self.tokens_in,
            tokens_out=self.tokens_out,
            iterations=iterations,
            steps=self._steps,
            task_status=structured.get("task_status", ""),
            files_updated=structured.get("files_updated", []),
            evidence_refs=structured.get("evidence_refs", []),
            blockers=structured.get("blockers", []),
            new_endpoints=structured.get("new_endpoints", []),
            new_js_files=structured.get("new_js_files", []),
            recommended_next_phase=structured.get("recommended_next_phase", ""),
            coverage_updates=structured.get("coverage_updates", []),
            human_review_requests=structured.get("human_review_requests", []),
            technologies_found=structured.get("technologies_found", []),
            rate_limited=self._consecutive_rate_limits > 0,
        )

    def _parse_structured_output(self, last_text: str, findings: list, leads: list) -> dict:
        result = {
            "task_status": "",
            "files_updated": [],
            "evidence_refs": [],
            "blockers": [],
            "new_endpoints": [],
            "new_js_files": [],
            "recommended_next_phase": "",
            "coverage_updates": [],
            "human_review_requests": [],
            "technologies_found": [],
        }  # type: Dict[str, Any]

        if not last_text:
            return result

        json_match = re.search(r'```json\s*(\{.*?\})\s*```', last_text, re.DOTALL)
        if json_match:
            try:
                parsed = json.loads(json_match.group(1))
                if isinstance(parsed, dict):
                    for key in result:
                        if key in parsed:
                            result[key] = parsed[key]
                    return result
            except (json.JSONDecodeError, ValueError):
                pass

        if findings:
            result["task_status"] = "POTENTIAL_FINDING"
        elif leads:
            result["task_status"] = "IN_PROGRESS"

        tech_re = re.compile(
            r'(?:tech(?:nolog(?:y|ies))?|stack|framework|server|powered[\s-]by)'
            r'[\s:]+([A-Za-z0-9_./ ]+)',
            re.IGNORECASE,
        )
        for m in tech_re.finditer(last_text):
            tech = m.group(1).strip()
            if len(tech) > 2 and tech not in result["technologies_found"]:
                result["technologies_found"].append(tech)

        endpoint_re = re.compile(r'(?:endpoint|path|route)[\s:]+(/[a-zA-Z0-9/_.-]+)')
        for m in endpoint_re.finditer(last_text):
            ep = m.group(1)
            if ep not in result["new_endpoints"]:
                result["new_endpoints"].append(ep)

        blocker_re = re.compile(r'(?:blocked|blocker|cannot|unable)[\s:]+(.{10,80})', re.IGNORECASE)
        for m in blocker_re.finditer(last_text):
            result["blockers"].append(m.group(1).strip())

        return result
