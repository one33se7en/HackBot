from typing import List, Optional

from hackbot.agents.engine import ToolDef
from hackbot.tools.shell import get_shell_tools
from hackbot.tools.browser import get_browser_tools
from hackbot.tools.burp import get_burp_tools
from hackbot.tools.proxy import get_proxy_tools
from hackbot.tools.files import get_file_tools
from hackbot.tools.http import get_http_tools
from hackbot.tools.scope import ScopeEnforcer


PHASE_TOOL_MAP = {
    "p00_recon":        {"browser": True,  "shell": True,  "http": True,  "burp": False, "accounts": False, "files": True,  "proxy": False, "evidence": False, "coverage": True,  "memory": True},
    "p01_access":       {"browser": True,  "shell": True,  "http": False, "burp": False, "accounts": True,  "files": True,  "proxy": False, "evidence": False, "coverage": False, "memory": False},
    "p02_sweep":        {"browser": True,  "shell": True,  "http": True,  "burp": True,  "accounts": False, "files": True,  "proxy": True,  "evidence": True,  "coverage": True,  "memory": True},
    "p03_critical_hunt":{"browser": True,  "shell": True,  "http": True,  "burp": True,  "accounts": False, "files": True,  "proxy": True,  "evidence": True,  "coverage": True,  "memory": True},
    "p04_triage":       {"browser": False, "shell": False, "http": False, "burp": False, "accounts": False, "files": "read","proxy": False, "evidence": True,  "coverage": True,  "memory": False},
    "p05_validate":     {"browser": True,  "shell": True,  "http": True,  "burp": True,  "accounts": False, "files": True,  "proxy": False, "evidence": True,  "coverage": False, "memory": False},
    "p06_escalate":     {"browser": True,  "shell": True,  "http": True,  "burp": True,  "accounts": False, "files": True,  "proxy": False, "evidence": True,  "coverage": False, "memory": True},
    "p07_verify":       {"browser": True,  "shell": True,  "http": True,  "burp": False, "accounts": False, "files": True,  "proxy": False, "evidence": True,  "coverage": False, "memory": False},
    "p08_triage_gate":  {"browser": False, "shell": False, "http": False, "burp": False, "accounts": False, "files": "read","proxy": False, "evidence": True,  "coverage": True,  "memory": False},
    "p09_dupe_check":   {"browser": False, "shell": False, "http": False, "burp": False, "accounts": False, "files": "read","proxy": False, "evidence": True,  "coverage": False, "memory": False},
    "p10_report":       {"browser": False, "shell": False, "http": False, "burp": False, "accounts": False, "files": True,  "proxy": False, "evidence": True,  "coverage": True,  "memory": False},
    "p11_post_run":     {"browser": False, "shell": False, "http": False, "burp": False, "accounts": False, "files": True,  "proxy": False, "evidence": False, "coverage": True,  "memory": True},
}


def _wrap_shell_with_scope(tools: List[ToolDef], enforcer: ScopeEnforcer) -> List[ToolDef]:
    wrapped = []
    for tool in tools:
        if tool.name in ("run_command", "run_command_background"):
            original = tool.handler

            def _make_scoped(orig):
                def scoped_handler(**kw):
                    command = kw.get("command", "")
                    warning = enforcer.check_command(command, cwd=kw.get("cwd", "") or "")
                    if warning:
                        return {"error": warning}
                    return orig(**kw)
                return scoped_handler

            wrapped.append(ToolDef(
                name=tool.name,
                description=tool.description,
                parameters=tool.parameters,
                handler=_make_scoped(original),
            ))
        else:
            wrapped.append(tool)
    return wrapped


def _wrap_http_with_scope(tools: List[ToolDef], enforcer: ScopeEnforcer) -> List[ToolDef]:
    wrapped = []
    for tool in tools:
        if tool.name == "http_request":
            original = tool.handler

            def _make_scoped(orig):
                def scoped_handler(**kw):
                    url = kw.get("url", "")
                    if not enforcer.is_in_scope(url):
                        return {"error": "BLOCKED: URL '%s' is out of scope. Target: %s" % (url, enforcer.target)}
                    return orig(**kw)
                return scoped_handler

            wrapped.append(ToolDef(
                name=tool.name,
                description=tool.description,
                parameters=tool.parameters,
                handler=_make_scoped(original),
            ))
        else:
            wrapped.append(tool)
    return wrapped


def _wrap_browser_with_scope(tools: List[ToolDef], enforcer: ScopeEnforcer) -> List[ToolDef]:
    wrapped = []
    for tool in tools:
        if tool.name == "browser_navigate":
            original = tool.handler

            def _make_scoped(orig):
                def scoped_handler(**kw):
                    url = kw.get("url", "")
                    if url and not url.startswith("about:") and not enforcer.is_in_scope(url):
                        return {"error": "BLOCKED: URL '%s' is out of scope. Target: %s" % (url, enforcer.target)}
                    return orig(**kw)
                return scoped_handler

            wrapped.append(ToolDef(
                name=tool.name,
                description=tool.description,
                parameters=tool.parameters,
                handler=_make_scoped(original),
            ))
        else:
            wrapped.append(tool)
    return wrapped


def _wrap_burp_with_scope(tools: List[ToolDef], enforcer: ScopeEnforcer) -> List[ToolDef]:
    wrapped = []
    for tool in tools:
        if tool.name in ("burp_send_http", "burp_send_http2"):
            original = tool.handler

            def _make_scoped(orig):
                def scoped_handler(**kw):
                    hostname = kw.get("hostname", "")
                    if hostname and not enforcer.is_in_scope(hostname):
                        return {"error": "BLOCKED: burp request to '%s' is out of scope. Target: %s" % (hostname, enforcer.target)}
                    return orig(**kw)
                return scoped_handler

            wrapped.append(ToolDef(
                name=tool.name,
                description=tool.description,
                parameters=tool.parameters,
                handler=_make_scoped(original),
            ))
        else:
            wrapped.append(tool)
    return wrapped


def _get_evidence_tools(engagement_dir: str) -> List[ToolDef]:
    from hackbot.evidence import EvidenceManager
    em = EvidenceManager(engagement_dir)

    return [
        ToolDef(
            name="create_candidate",
            description="Create a CANDIDATE finding. ONLY for Critical/High severity vulns with real exploit impact. Info disclosures, config.json leaks, version exposures, and public S3 files are NOT findings. Will REJECT info/low severity.",
            parameters={
                "type": "object",
                "properties": {
                    "title": {"type": "string", "description": "Finding title"},
                    "description": {"type": "string", "description": "What you found"},
                    "endpoint": {"type": "string", "description": "Affected endpoint"},
                    "category": {"type": "string", "description": "Vuln category: idor, xss, ssrf, sqli, auth_bypass, etc."},
                    "severity": {"type": "string", "description": "Estimated severity: critical, high, medium, low, info"},
                },
                "required": ["title", "description"],
            },
            handler=lambda **kw: em.create_candidate(**kw),
        ),
        ToolDef(
            name="promote_finding",
            description="Promote a finding to the next status. Requires evidence files in the finding's evidence/ directory. Status flow: candidate→confirmed→proven→verified→submittable",
            parameters={
                "type": "object",
                "properties": {
                    "slug": {"type": "string", "description": "Finding slug"},
                    "to_status": {"type": "string", "description": "Target status: confirmed, proven, verified, submittable"},
                    "evidence": {"type": "object", "description": "Dict of {filename: content} to save as evidence"},
                },
                "required": ["slug", "to_status"],
            },
            handler=lambda **kw: em.promote(kw["slug"], kw["to_status"], kw.get("evidence")),
        ),
        ToolDef(
            name="reject_finding",
            description="Reject/disprove a finding. Moves it to rejected/ with reason.",
            parameters={
                "type": "object",
                "properties": {
                    "slug": {"type": "string", "description": "Finding slug"},
                    "reason": {"type": "string", "description": "Why this finding is rejected"},
                },
                "required": ["slug", "reason"],
            },
            handler=lambda **kw: em.reject(kw["slug"], kw["reason"]),
        ),
        ToolDef(
            name="save_evidence",
            description="Save an evidence file for a finding (request.txt, response.txt, impact.md, etc).",
            parameters={
                "type": "object",
                "properties": {
                    "slug": {"type": "string", "description": "Finding slug"},
                    "filename": {"type": "string", "description": "Evidence filename"},
                    "content": {"type": "string", "description": "Evidence content"},
                },
                "required": ["slug", "filename", "content"],
            },
            handler=lambda **kw: em.save_evidence(kw["slug"], kw["filename"], kw["content"]),
        ),
        ToolDef(
            name="save_observation",
            description=(
                "Save an informational exposure or follow-up lead that is useful "
                "but does not meet the Critical/High finding threshold."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "title": {"type": "string", "description": "Observation title"},
                    "description": {"type": "string", "description": "What was observed"},
                    "endpoint": {"type": "string", "description": "Affected host or URL"},
                    "category": {"type": "string", "description": "Observation category"},
                    "severity": {"type": "string", "description": "Usually info or low"},
                    "metadata": {"type": "object", "description": "Structured supporting context"},
                },
                "required": ["title", "description"],
            },
            handler=lambda **kw: em.save_observation(**kw),
        ),
        ToolDef(
            name="save_counterevidence",
            description="Save counterevidence for a finding — your attempt to DISPROVE it. Required before promoting to PROVEN.",
            parameters={
                "type": "object",
                "properties": {
                    "slug": {"type": "string", "description": "Finding slug"},
                    "content": {"type": "string", "description": "Counterevidence content — what you tried and why it didn't disprove the finding"},
                },
                "required": ["slug", "content"],
            },
            handler=lambda **kw: em.save_counterevidence(kw["slug"], kw["content"]),
        ),
        ToolDef(
            name="set_prereq_ledger",
            description="Set the prerequisite ledger for a finding. Each prerequisite value the attacker needs must be marked REACHABLE, NOT_REACHABLE, or BLOCKED.",
            parameters={
                "type": "object",
                "properties": {
                    "slug": {"type": "string", "description": "Finding slug"},
                    "ledger": {"type": "object", "description": "Dict of {prerequisite: REACHABLE|NOT_REACHABLE|BLOCKED}"},
                },
                "required": ["slug", "ledger"],
            },
            handler=lambda **kw: em.set_prereq_ledger(kw["slug"], kw["ledger"]),
        ),
        ToolDef(
            name="list_findings_v2",
            description="List all findings with their status and colour. Optionally filter by status.",
            parameters={
                "type": "object",
                "properties": {
                    "status_filter": {"type": "string", "description": "Filter: candidate, confirmed, proven, verified, submittable, rejected"},
                },
            },
            handler=lambda **kw: em.list_all(kw.get("status_filter")),
        ),
        ToolDef(
            name="list_observations",
            description="List saved informational observations and follow-up leads.",
            parameters={"type": "object", "properties": {}},
            handler=lambda **kw: em.list_observations(),
        ),
        ToolDef(
            name="get_finding",
            description="Get detailed info about a specific finding including evidence files and prereq ledger.",
            parameters={
                "type": "object",
                "properties": {
                    "slug": {"type": "string", "description": "Finding slug"},
                },
                "required": ["slug"],
            },
            handler=lambda **kw: em.get(kw["slug"]),
        ),
    ]


def _get_coverage_tools(
    engagement_dir: str, scope_type: str = "wildcard", hostname: str = ""
) -> List[ToolDef]:
    from hackbot.coverage import CoverageMatrix
    cm = CoverageMatrix(engagement_dir, scope_type=scope_type)
    bound_host = (hostname or "").strip().lower().rstrip(".")

    def _host_or_requested(requested: "Optional[str]" = None) -> "Optional[str]":
        return bound_host or requested

    return [
        ToolDef(
            name="add_coverage_endpoint",
            description=(
                "Add an endpoint to the coverage matrix for tracking which vuln classes "
                "have been tested. The endpoint is bound to this phase's host."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "endpoint": {"type": "string", "description": "Endpoint path, e.g. /api/users/:id"},
                    "method": {"type": "string", "description": "HTTP method (default GET)"},
                    "params": {"type": "array", "items": {"type": "string"}, "description": "Parameter names"},
                },
                "required": ["endpoint"],
            },
            handler=lambda **kw: cm.add_endpoint(
                kw["endpoint"], kw.get("method", "GET"), kw.get("params"),
                hostname=bound_host or None,
            ),
        ),
        ToolDef(
            name="record_coverage_test",
            description="Record the result of testing an endpoint for a vulnerability class. Verdict: confirmed, dead, partial, skipped.",
            parameters={
                "type": "object",
                "properties": {
                    "endpoint": {"type": "string", "description": "Endpoint tested"},
                    "vuln_class": {"type": "string", "description": "Vuln class: idor, xss, ssrf, sqli, auth_bypass, race_condition, csrf, etc."},
                    "verdict": {"type": "string", "description": "Test result: confirmed, dead, partial, skipped"},
                    "notes": {"type": "string", "description": "Test notes"},
                    "evidence_ref": {"type": "string", "description": "Reference to evidence file if confirmed"},
                },
                "required": ["endpoint", "vuln_class", "verdict"],
            },
            handler=lambda **kw: cm.record_test(
                kw["endpoint"], kw["vuln_class"], kw["verdict"],
                kw.get("notes", ""), kw.get("evidence_ref", ""),
                hostname=bound_host or None,
            ),
        ),
        ToolDef(
            name="get_untested",
            description="Get untested endpoint×vuln_class combinations. ALWAYS pass hostname to filter to the current target.",
            parameters={
                "type": "object",
                "properties": {
                    "vuln_class": {"type": "string", "description": "Filter to specific vuln class (optional)"},
                    "hostname": {"type": "string", "description": "Filter to endpoints on this hostname (strongly recommended)"},
                },
            },
            handler=lambda **kw: cm.get_untested(
                kw.get("vuln_class"), _host_or_requested(kw.get("hostname"))
            ),
        ),
        ToolDef(
            name="get_coverage_stats",
            description="Get coverage statistics. Pass hostname to get stats for one target only.",
            parameters={
                "type": "object",
                "properties": {
                    "hostname": {"type": "string", "description": "Filter to this hostname (optional)"},
                },
            },
            handler=lambda **kw: cm.get_coverage_stats(
                _host_or_requested(kw.get("hostname"))
            ),
        ),
    ]


def get_phase_tools(phase: str, config, engagement_dir: str = "", scope: str = "", extra_scope: "Optional[List[str]]" = None) -> List[ToolDef]:
    phase_map = PHASE_TOOL_MAP.get(phase, PHASE_TOOL_MAP.get("p02_sweep"))
    enforcer = ScopeEnforcer(scope) if scope else None
    if enforcer and extra_scope:
        enforcer.add_domains(set(extra_scope))
    burp_proxy = "http://" + config.browser.burp_proxy

    tools = []  # type: List[ToolDef]

    if phase_map.get("shell"):
        readonly = False
        blocked_cmds = phase_map.get("blocked_commands")
        shell_tools = get_shell_tools(scope=scope, readonly=readonly, burp_proxy=burp_proxy, blocked_commands=blocked_cmds)
        if enforcer:
            shell_tools = _wrap_shell_with_scope(shell_tools, enforcer)
        tools.extend(shell_tools)

    if phase_map.get("browser"):
        browser_tools = get_browser_tools(config.browser)
        if enforcer:
            browser_tools = _wrap_browser_with_scope(browser_tools, enforcer)
        tools.extend(browser_tools)

    if phase_map.get("http"):
        http_tools = get_http_tools(config.proxy, burp_proxy=burp_proxy)
        if enforcer:
            http_tools = _wrap_http_with_scope(http_tools, enforcer)
        tools.extend(http_tools)

    if phase_map.get("burp"):
        history_only = phase_map.get("burp_history_only", False)
        burp_tools = get_burp_tools(config.burp, history_only=history_only)
        if enforcer:
            burp_tools = _wrap_burp_with_scope(burp_tools, enforcer)
        tools.extend(burp_tools)

    if phase_map.get("accounts"):
        from hackbot.accounts import get_account_tools
        tools.extend(get_account_tools(engagement_dir))

    files_mode = phase_map.get("files")
    if files_mode:
        if files_mode == "read":
            file_tools = get_file_tools(engagement_dir)
            tools.extend([t for t in file_tools if t.name in (
                "read_file", "list_directory", "list_findings", "list_leads"
            )])
        else:
            tools.extend(get_file_tools(engagement_dir))

    if phase_map.get("proxy"):
        tools.extend(get_proxy_tools(config.proxy))

    if phase_map.get("evidence"):
        tools.extend(_get_evidence_tools(engagement_dir))

    if phase_map.get("coverage"):
        coverage_scope = (
            "small_scope"
            if phase.startswith("s") and phase[1:2].isdigit()
            else "wildcard"
        )
        scope_token = (scope or "").strip().lower().rstrip(".")
        coverage_host = (
            scope_token
            if scope_token and not scope_token.startswith("*.")
            and "/" not in scope_token and " " not in scope_token
            else ""
        )
        tools.extend(_get_coverage_tools(
            engagement_dir, scope_type=coverage_scope, hostname=coverage_host,
        ))

    if phase_map.get("memory") and engagement_dir:
        from hackbot.memory import MemoryManager, get_memory_tools
        mm = MemoryManager(engagement_dir)
        tools.extend(get_memory_tools(mm))

    return tools


def get_all_tools(config, engagement_dir: str = "", scope: str = "") -> List[ToolDef]:
    return get_phase_tools("p02_sweep", config, engagement_dir, scope)


def get_readonly_tools(config, engagement_dir: str = "", scope: str = "") -> List[ToolDef]:
    return get_phase_tools("p04_triage", config, engagement_dir, scope)
