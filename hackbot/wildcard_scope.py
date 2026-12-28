"""Wildcard-scope target runner for HackBot v2.

Multi-phase methodology — each subdomain completes ALL phases before moving on:

GLOBAL:
  1. Recon-1: subfinder + httpx

PER-SUBDOMAIN (all 6 phases, sequentially):
  2. Recon-2 + Auth: deep recon, auth check, tech detect, CVEs, browser crawl,
     JS extraction, waymore, katana, endpoint discovery
  3. Recon Oversee: review notes/logs, generate leads for missed recon
  4. Recon Creative: interactive browser crawl, auth katana, CRUD ops, JS file list
  5. Exploit: test every endpoint for every vuln class (25 types)
  6. Exploit Creative: look for missed exploitation leads
  7. Exploit Oversee: audit exploitation thoroughness

GLOBAL (after all subdomains):
  8. Validator: check CIA impact, only Critical/High
  9. Escalator: push finding impact to max severity
 10. Report: generate reports + Telegram notify
"""

import json
import os
import re
import shutil
import signal
import subprocess
import time
from pathlib import Path
from typing import Optional, List, Dict, Set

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
from hackbot.coverage import CoverageMatrix, VULN_CLASSES_WILDCARD
from hackbot.memory import MemoryManager
from hackbot.target_state import TargetState, PHASE_NAMES, OVERSEER_VERDICTS
from hackbot.skill_registry import SkillRegistry

console = Console()

# ---------------------------------------------------------------------------
# Tool profiles — which tool categories each step type can access
# ---------------------------------------------------------------------------

_FUZZ_BLOCKED = ["ffuf", "gobuster", "dirb", "dirsearch"]

TOOL_PROFILES = {
    "enum": {
        "browser": False, "shell": True, "http": False, "burp": False,
        "accounts": False, "files": True, "proxy": False,
        "evidence": False, "coverage": False, "memory": True,
        "blocked_commands": ["curl", "wget", "nikto", "nmap", "nuclei", "katana"] + _FUZZ_BLOCKED,
    },
    "access": {
        "browser": True, "shell": True, "http": False, "burp": False,
        "accounts": True, "files": True, "proxy": False,
        "evidence": False, "coverage": False, "memory": False,
        "blocked_commands": _FUZZ_BLOCKED,
    },
    "recon2": {
        "browser": True, "shell": True, "http": True, "burp": True,
        "accounts": True, "files": True, "proxy": True,
        "evidence": True, "coverage": True, "memory": True,
        "blocked_commands": ["subfinder", "httpx", "nmap", "nuclei", "sqlmap"] + _FUZZ_BLOCKED,
    },
    "oversee": {
        "browser": False, "shell": True, "http": True, "burp": True,
        "accounts": False, "files": True, "proxy": True,
        "evidence": True, "coverage": True, "memory": True,
        "blocked_commands": _FUZZ_BLOCKED,
    },
    "recon_creative": {
        "browser": True, "shell": True, "http": False, "burp": True,
        "burp_history_only": True,
        "accounts": True, "files": True, "proxy": False,
        "evidence": True, "coverage": True, "memory": True,
        "blocked_commands": ["subfinder", "httpx", "nmap", "nuclei", "sqlmap"] + _FUZZ_BLOCKED,
    },
    "exploit_creative": {
        "browser": True, "shell": True, "http": True, "burp": True,
        "accounts": True, "files": True, "proxy": True,
        "evidence": True, "coverage": True, "memory": True,
        "blocked_commands": _FUZZ_BLOCKED,
    },
    "exploit": {
        "browser": True, "shell": True, "http": True, "burp": True,
        "accounts": True, "files": True, "proxy": True,
        "evidence": True, "coverage": True, "memory": True,
        "blocked_commands": _FUZZ_BLOCKED,
    },
    "exploit_gated": {
        "browser": False, "shell": True, "http": True, "burp": True,
        "accounts": False, "files": True, "proxy": True,
        "evidence": True, "coverage": True, "memory": True,
        "blocked_commands": ["katana", "nuclei", "waymore"] + _FUZZ_BLOCKED,
    },
    "escalator": {
        "browser": True, "shell": True, "http": True, "burp": True,
        "accounts": True, "files": True, "proxy": True,
        "evidence": True, "coverage": True, "memory": True,
        "blocked_commands": _FUZZ_BLOCKED,
    },
    "validate": {
        "browser": True, "shell": True, "http": True, "burp": True,
        "accounts": False, "files": True, "proxy": False,
        "evidence": True, "coverage": False, "memory": False,
        "blocked_commands": _FUZZ_BLOCKED,
    },
    "report": {
        "browser": False, "shell": False, "http": False, "burp": False,
        "accounts": False, "files": True, "proxy": False,
        "evidence": True, "coverage": True, "memory": False,
    },
}

# ---------------------------------------------------------------------------
# Full vuln checklist — applied to every interesting subdomain
# ---------------------------------------------------------------------------

VULN_CHECKLIST = [
    {"id": "auth_bypass",        "name": "AUTH BYPASS",           "skill": "authentication-bypass",       "unauth": True,  "oob": False},
    {"id": "sqli",               "name": "SQL INJECTION",         "skill": "sql-injection",               "unauth": False, "oob": True},
    {"id": "xxe",                "name": "XXE",                   "skill": "xxe-injection",               "unauth": False, "oob": True},
    {"id": "path_traversal",     "name": "PATH TRAVERSAL",        "skill": "path-traversal",              "unauth": True,  "oob": False},
    {"id": "ssrf",               "name": "SSRF",                  "skill": "ssrf",                        "unauth": False, "oob": True},
    {"id": "info_disclosure",    "name": "INFO DISCLOSURE",       "skill": "information-disclosure",      "unauth": True,  "oob": False},
    {"id": "deserialization",    "name": "INSECURE DESEIRAL",     "skill": "insecure-deserialization",    "unauth": False, "oob": True},
    {"id": "idor",               "name": "IDOR",                  "skill": "idor",                        "unauth": False, "oob": False},
    {"id": "ssti",               "name": "SSTI",                  "skill": "server-side-template-injection", "unauth": False, "oob": True},
    {"id": "nosqli",             "name": "NoSQL INJECTION",       "skill": "nosql-injection",             "unauth": False, "oob": False},
    {"id": "cache_poison",       "name": "WEB CACHE POISONING",   "skill": "web-cache-poisoning",         "unauth": True,  "oob": False},
    {"id": "cache_deception",    "name": "WEB CACHE DECEPTION",   "skill": "web-cache-deception",         "unauth": True,  "oob": False},
    {"id": "cmdi",               "name": "OS COMMAND INJECTION",  "skill": "os-command-injection",        "unauth": False, "oob": True},
    {"id": "forbidden_bypass",   "name": "403 BYPASS",            "skill": "403-bypass",                  "unauth": True,  "oob": False},
    {"id": "bac",                "name": "BROKEN ACCESS CTRL",    "skill": "broken-access-control",       "unauth": False, "oob": False},
    {"id": "privesc",            "name": "PRIVILEGE ESCALATION",   "skill": "privilege-escalation",        "unauth": False, "oob": False},
    {"id": "file_upload",        "name": "FILE UPLOAD",           "skill": "file-upload-vulnerabilities", "unauth": False, "oob": False},
    {"id": "smuggling",          "name": "HTTP SMUGGLING",        "skill": "http-request-smuggling",      "unauth": True,  "oob": True},
    {"id": "crlf",               "name": "CRLF INJECTION",        "skill": "crlf-injection",              "unauth": True,  "oob": False},
    {"id": "business_logic",     "name": "BUSINESS LOGIC",        "skill": "business-logic",              "unauth": False, "oob": False},
    {"id": "broken_function_auth", "name": "BROKEN FUNC AUTH",    "skill": "broken-function-level-auth",  "unauth": False, "oob": False},
    {"id": "tenant_isolation",   "name": "TENANT ISOLATION",      "skill": "tenant-isolation",            "unauth": False, "oob": False},
    {"id": "account_takeover",   "name": "ACCOUNT TAKEOVER",      "skill": "account-takeovers",           "unauth": False, "oob": False},
    {"id": "mfa_bypass",         "name": "MFA/2FA BYPASS",        "skill": "2fa-bypass",                  "unauth": False, "oob": False},
    {"id": "jwt",                "name": "JWT SECURITY",           "skill": "jwt",                         "unauth": False, "oob": False},
    {"id": "oauth",              "name": "OAUTH SECURITY",         "skill": "oauth-authentication",        "unauth": False, "oob": False},
    {"id": "api_security",       "name": "API SECURITY",           "skill": "api-security",                "unauth": False, "oob": False},
    {"id": "websocket",          "name": "WEBSOCKET SECURITY",     "skill": "websocket",                   "unauth": False, "oob": False},
    {"id": "denial_of_service",  "name": "AVAILABILITY/DoS",       "skill": "denial-of-service",           "unauth": True,  "oob": False},
]

# ---------------------------------------------------------------------------
# Not-hunted list — auto-rejected in discovery, escalation, and submit gates
# ---------------------------------------------------------------------------

NOT_HUNTED = frozenset({
    "subdomain_takeover",
    "pre_account_takeover",
    "dos",
    "rate_limiting",
    "self_xss",
    "xss",
    "open_redirect",
    "cors",
    "endpoint_enumeration",
    "host_header",
    "logout_csrf",
    "clickjacking",
    "social_engineering",
    "physical_access",
    "prototype_pollution_client",
    "missing_security_headers",
})

# ---------------------------------------------------------------------------
# Decoy key patterns — secrets matching these are likely honeypots
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Subdomain classification constants
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Asset categories from methodology Phase B2
# ---------------------------------------------------------------------------
CATEGORY_A = "A"  # Interactive Application — pages, features, forms, APIs, auth functionality
CATEGORY_B = "B"  # Authentication-Gated — requires auth, potentially no public registration
CATEGORY_C = "C"  # Minimal or Error Response — blank, minimal text, 4XX, 5XX
CATEGORY_D = "D"  # Redirecting Application — primarily 3XX
CATEGORY_E = "E"  # Specialized Service — API, docs portal, storage, infrastructure


RESPONSE_TYPE_AUTH = "auth_present"
RESPONSE_TYPE_4XX_5XX = "4xx_5xx_blank"
RESPONSE_TYPE_3XX = "3xx_redirect"


def _classify_response_type(sub_info: dict, category: str) -> str:
    """Classify host into one of 3 response types for recon template selection."""
    if category == CATEGORY_D:
        return RESPONSE_TYPE_3XX
    sc = sub_info.get("status_code", 0)
    if isinstance(sc, str):
        try:
            sc = int(sc)
        except (ValueError, TypeError):
            sc = 0
    if 400 <= sc <= 599:
        return RESPONSE_TYPE_4XX_5XX
    if category == CATEGORY_C:
        return RESPONSE_TYPE_4XX_5XX
    return RESPONSE_TYPE_AUTH


def _classify_from_httpx(sub_info: dict) -> str:
    """Phase B2 — classify asset from httpx data. Returns CATEGORY_A through CATEGORY_E."""
    sc = sub_info.get("status_code", 0)
    failed = sub_info.get("failed", False)
    tech = [t.lower() for t in sub_info.get("tech", sub_info.get("tech_stack", []))]
    tech_str = " ".join(tech)
    host = sub_info.get("host", "")
    url = sub_info.get("url", "")
    title = str(sub_info.get("title", "")).lower()

    if isinstance(sc, str):
        try:
            sc = int(sc)
        except (ValueError, TypeError):
            sc = 0

    # Dead / unreachable → Category C
    if failed or sc == 0 or (not url and not sc):
        return CATEGORY_C

    # Wildcard catch-all UUID/hex garbage hosts
    _UUID_RE = re.compile(
        r'^[0-9a-f]{8}[-_]?[0-9a-f]{4}[-_]?[0-9a-f]{4}[-_]?[0-9a-f]{4}[-_]?[0-9a-f]{12}\.',
        re.IGNORECASE,
    )
    _HEX_RE = re.compile(r'^[0-9a-f]{16,}\.')
    if host and (_UUID_RE.match(host) or _HEX_RE.match(host)):
        if sc in (404, 503, 502, 0):
            return CATEGORY_C
        if not title or title in ("404", "not found", "page not found", ""):
            return CATEGORY_C

    # Primarily redirects → Category D
    if sc in (301, 302, 307, 308):
        return CATEGORY_D

    # 4xx/5xx/blank → Category C
    if sc == 404:
        return CATEGORY_C
    if sc in (502, 503) and not tech:
        return CATEGORY_C
    if sc == 403 and "cloudfront" in tech_str:
        has_app = any(w in tech_str for w in ("angular", "react", "vue", "next.js"))
        if not has_app:
            return CATEGORY_C

    # API-key-gated (uniform error on every path) → Category E (gated service)
    body = str(sub_info.get("body", sub_info.get("response_body", ""))).lower()
    api_gate_phrases = ("missing key", "api key required", "unauthorized", "invalid api key",
                        "access denied", "token required", "authentication required",
                        "api-key", "apikey", "x-api-key")
    if sc in (400, 401) and any(p in body or p in title for p in api_gate_phrases):
        if not tech or not any(w in tech_str for w in ("angular", "react", "vue", "next.js", "wordpress", "php")):
            return CATEGORY_E

    # 410 Gone / archived / suspended → Category C
    if sc == 410:
        return CATEGORY_C

    # Auth-gated → Category B
    if sc in (401, 403):
        return CATEGORY_B

    # Specialized services → Category E
    api_indicators = ("swagger", "openapi", "graphql", "graphiql", "api-docs", "redoc")
    if any(ind in tech_str or ind in title for ind in api_indicators):
        return CATEGORY_E
    storage_indicators = ("minio", "s3", "nexus", "artifactory", "registry")
    if any(ind in tech_str or ind in title for ind in storage_indicators):
        return CATEGORY_E

    # Everything else with a 2xx → Category A (interactive application)
    if 200 <= sc < 300:
        return CATEGORY_A

    # Fallback
    return CATEGORY_A


# ---------------------------------------------------------------------------
# System prompt shared across all wildcard steps
# ---------------------------------------------------------------------------

SYSTEM_PROMPT_HEADER = """\
You are HackBot, an autonomous bug bounty hunter. You work ONE subdomain at a time.

## Working Directory
Engagement directory: {engagement_dir}
ALL files MUST be inside this directory.

## Tool Rules
- HTTP requests to targets: burp_send_http (PRIMARY) or browser_navigate
- BANNED: curl, wget via run_command for HTTP requests
- run_command: ONLY for katana, sqlmap, file operations
- Recon tools MUST run WITHOUT proxy: prefix with http_proxy='' https_proxy=''
- OOB testing: burp_collaborator_generate → inject URL → burp_collaborator_poll

## Tool Paths
- katana: http_proxy='' https_proxy='' /Users/one33se7en/go/bin/katana
- waymore: http_proxy='' https_proxy='' /Users/one33se7en/Library/Python/3.9/bin/waymore -i DOMAIN -mode U
  (takes a SINGLE domain name, NOT a file)
- Wordlist: /Users/one33se7en/HackBot/wordlists/merged.txt

## !! NO FUZZING — EVER !!
- Do NOT run ffuf, gobuster, dirb, dirsearch, or ANY directory/endpoint fuzzer
- Discover endpoints through: browser crawling, Burp proxy history, katana, JS analysis, waymore
- Fuzzing wastes time, triggers rate limits, and produces garbage on most targets

## Core Rules
1. EVERY test MUST send a real request and show the real response.
2. Record every test in the coverage matrix.
3. Findings ONLY with concrete evidence (request + response + impact).
4. After saving a finding, STOP. The runner moves you to the next vuln class.
5. WAF blocks payload? Try 3 bypass techniques (encoding, case, chunked).
6. WAF blocks ALL requests (403 on homepage)? Switch to use_proxy=true on burp_send_http.
7. Use burp_send_http and browser — not curl.

## NOT HUNTED (auto-rejected)
Subdomain takeover, DoS, self-XSS, missing headers, logout CSRF, clickjacking,
social engineering, physical access, prototype pollution without server impact.

## State Files
- notes.md — running notes per subdomain
- endpoints.json — discovered endpoints per subdomain
- coverage.json — endpoint × vuln class test matrix
"""


# ===================================================================
# Task builders
# ===================================================================

def _task_enumerate(target: str, instructions: str, engagement_dir: str = "") -> str:
    scope = f"Target: *.{target}"
    if instructions:
        scope += f"\nInstructions: {instructions}"
    eng_dir = engagement_dir or f"engagements/{target}"
    return (
        f"Enumerate subdomains of {target}.\n"
        f"\n## Working Directory: {eng_dir}\n"
        f"ALL files MUST be saved inside {eng_dir}/ — always cd there first.\n"
        "\n## FIRST: Check for existing data\n"
        f"- run_command: ls {eng_dir}/subdomains_*.txt {eng_dir}/work/subdomains.json 2>/dev/null\n"
        "- If subdomains_subfinder.txt exists, SKIP subfinder\n"
        "- If subdomains_live.txt exists, SKIP httpx probing\n"
        "- If work/subdomains.json exists with data, SKIP to counting and report done\n"
        "\n## Enumeration Steps (skip what's already done)\n"
        f"1. cd {eng_dir} && /Users/one33se7en/go/bin/subfinder -d {target} -o subdomains_subfinder.txt\n"
        f"2. cd {eng_dir} && http_proxy='' https_proxy='' /Users/one33se7en/go/bin/httpx -l subdomains_subfinder.txt -sc -td -title -json -o subdomains_live.json 2>/dev/null\n"
        "   IMPORTANT: httpx MUST run WITHOUT any proxy (http_proxy='' https_proxy=''). "
        "Do NOT let it go through Burp — Burp intercepts and corrupts the results.\n"
        "3. Save the structured list to work/subdomains.json from httpx JSON output with fields:\n"
        "   host (from 'input'), status_code, tech (from 'tech'), title\n"
        "4. Count: total found, live (2xx/3xx), dead (4xx/5xx/timeout)\n"
        "\n## !! ABSOLUTELY FORBIDDEN — INSTANT FAILURE IF YOU DO ANY OF THESE !!\n"
        "- Do NOT test ANY vulnerabilities on ANY host (no XSS, SQLi, SSRF, SSTI, auth bypass, path traversal, NOTHING)\n"
        "- Do NOT send HTTP requests to individual subdomains (httpx does bulk probing)\n"
        "- Do NOT browse to any subdomain\n"
        f"- After httpx, run waymore ONCE at domain level: http_proxy='' https_proxy='' /Users/one33se7en/Library/Python/3.9/bin/waymore -i {target} -mode U -oU {eng_dir}/waymore_domain.txt -n\n"
        "- Do NOT run katana — it runs later per-subdomain during crawl\n"
        "- Do NOT classify or triage subdomains — that happens in a separate phase\n"
        "- Do NOT pick 'interesting' or 'high-value' targets — ALL live hosts get tested\n"
        "- Do NOT probe individual subdomains manually — httpx does it all at once\n"
        "This phase is ONLY subfinder + httpx + domain-level waymore. Nothing else. When done, write notes and STOP.\n"
        f"{scope}"
    )



def _task_test_vuln(subdomain: str, vuln: dict) -> str:
    extra = ""
    if vuln.get("oob"):
        extra += (
            "\nOOB: Use burp_collaborator_generate → inject URL → burp_collaborator_poll.\n"
        )
    if vuln["id"] in ("idor", "bac", "privesc"):
        extra += (
            "\nA/B: Check auth-a.json and auth-b.json. A=attacker, B=victim.\n"
            "IDOR: A's session to access B's resources. BAC: A does B's privileged actions.\n"
        )

    return (
        f"## Test {vuln['name']} on {subdomain}\n\n"
        "Endpoints and notes are in your context. START TESTING IMMEDIATELY.\n\n"
        "## Rules\n"
        "1. Check tech stack in notes — look for known Crit/High CVEs for that tech\n"
        "2. Test EVERY endpoint for this vuln class via burp_send_http\n"
        "3. MINIMUM 20 iterations per bug — different payloads, encodings, positions\n"
        "4. Record each result in coverage matrix (vuln_class=\"{vuln_id}\")\n"
        "5. Finding discovered? create_candidate with request+response+impact evidence\n"
        "6. ONLY save Critical/High findings. Info/Low = auto-rejected.\n"
        "7. WAF blocks? Try 3+ bypass techniques before marking blocked\n"
        "8. Skip endpoints already marked 'dead' in coverage matrix\n"
        f"{extra}"
        f"Target: {subdomain}"
    ).format(subdomain=subdomain, vuln_id=vuln["id"])


def _task_test_vuln_batch(subdomain: str, vulns: list) -> str:
    vuln_lines = []
    for i, vuln in enumerate(vulns, 1):
        extra = ""
        if vuln.get("oob"):
            extra = " [OOB: burp_collaborator_generate → inject → poll]"
        if vuln["id"] in ("idor", "bac", "privesc"):
            extra = " [A/B accounts: auth-a.json=attacker, auth-b.json=victim]"
        vuln_lines.append(
            f"{i}. **{vuln['name']}** (vuln_class=\"{vuln['id']}\"){extra}"
        )

    return (
        f"## Security Assessment: {len(vulns)} vuln classes on {subdomain}\n\n"
        "Endpoints and notes are ALREADY in your context. DO NOT re-read notes or "
        "run get_coverage_stats — start testing IMMEDIATELY.\n\n"
        "## Vuln classes to test (in order):\n"
        + "\n".join(vuln_lines) + "\n\n"
        "## Rules\n"
        "1. Test EVERY endpoint against EACH vuln class — use burp_send_http\n"
        "2. MINIMUM 10 iterations per vuln class — different payloads, encodings, "
        "bypass techniques, parameter positions\n"
        "3. Record each test in coverage matrix: record_coverage_test(vuln_class=...)\n"
        "4. Finding discovered? create_candidate with full request+response+impact\n"
        "5. ONLY save Critical/High findings. Info/Low = auto-rejected.\n"
        "6. WAF blocks? Try 3+ bypass techniques before marking blocked\n"
        "7. After testing one vuln class, IMMEDIATELY move to the next — no re-reading state\n"
        "8. The skill guidance for each vuln is in your system prompt — USE IT for payloads\n"
        "9. If you find a PROMISING LEAD but cannot fully confirm it, IMMEDIATELY call "
        "create_candidate with the evidence so far + planned next steps. A partial candidate "
        "saved is infinitely better than a lead lost to budget exhaustion.\n"
        f"\nTarget: {subdomain}"
    )


def _task_recon2_auth(subdomain: str, target: str) -> str:
    return (
        f"## RECON-2: Deep reconnaissance of {subdomain}\n\n"
        f"You are doing recon on {subdomain}. ONLY {subdomain}. Do NOT touch any other host.\n\n"
        "Complete these steps IN ORDER. When all steps are done, write notes and STOP.\n\n"
        "## Step 1: Authenticate\n"
        f"a. browser_navigate to https://{subdomain}/\n"
        "b. Check if cookies are scoped to main domain ({target}) — if so, login from main domain first\n"
        "c. Click login/sign-in if present. Follow SSO/OAuth wherever it goes.\n"
        "d. If registration available: create an account (use create_temp_email)\n"
        "   After submitting signup, IMMEDIATELY call check_inbox(label='attacker') to get the\n"
        "   verification email. Open the verification link in the browser to activate the account.\n"
        "   Do NOT proceed until the account is verified and you can log in.\n"
        "e. If no registration: try admin/admin, test/test, demo/demo, guest/guest\n"
        "f. Crawl the app: click every button, every link, fill every form, do CRUD operations\n\n"
        "## Step 2: Katana with authentication\n"
        "a. Get cookies from browser_get_cookies\n"
        "b. Run: http_proxy='' https_proxy='' /Users/one33se7en/go/bin/katana -u https://{subdomain} -d 2 -jc -timeout 120 -H 'Cookie: <session_cookie>' -ef css,png,jpg,gif,svg,woff,woff2,ttf -o work/subdomains/{subdomain}/katana_urls.txt\n"
        "   If no auth cookies, run without -H. Do NOT use the `timeout` command.\n\n"
        "## Step 3: Waymore (domain-level results ONLY — do NOT re-run waymore)\n"
        "a. waymore was ALREADY run at domain level during enum. The results are in waymore_domain.txt\n"
        "b. Filter for this subdomain: grep '{subdomain}' ../waymore_domain.txt > work/subdomains/{subdomain}/waymore_urls.txt\n"
        "c. !! ABSOLUTELY FORBIDDEN: Do NOT run waymore again. It was already run. Just grep the existing results. !!\n\n"
        "## Step 4: JS files — collect and analyze\n"
        "a. Run burp_proxy_history_search with regex '{subdomain}' — get ALL proxy traffic\n"
        "b. Run burp_proxy_history_search with regex '\\.js' — find ALL JS files\n"
        "c. Collect JS files from: proxy history + katana output + waymore output + page source\n"
        f"d. Download EACH JS file to work/subdomains/{subdomain}/js/\n"
        "e. Grep each JS file for: API endpoints, paths, secrets (API keys, tokens, passwords)\n"
        "f. **If secrets found — create_candidate immediately. Secrets in JS = finding.**\n\n"
        "## Step 5: Build endpoints file\n"
        "a. Merge ALL endpoints from: browser crawling, burp proxy history, katana, waymore, JS analysis\n"
        "b. Deduplicate and save to work/subdomains/{subdomain}/endpoints.json\n"
        "c. Add all endpoints to coverage matrix\n\n"
        "## Step 6: Notes\n"
        "Write notes to work/subdomains/{subdomain}/notes.md:\n"
        "- Auth status, tech stack, endpoint count, interesting patterns, leads for exploit phase\n\n"
        "## !! ABSOLUTELY FORBIDDEN — INSTANT FAILURE IF YOU DO ANY OF THESE !!\n"
        "- Do NOT test ANY vulnerabilities (no XSS, SQLi, SSRF, SSTI, OIDC, path traversal, CORS, host header, auth bypass, redirect_uri, NOTHING)\n"
        "- Do NOT send attack payloads of ANY kind\n"
        "- Do NOT fuzz parameters or endpoints\n"
        "- Do NOT run subfinder or httpx (subdomain enumeration was already done)\n"
        "- Do NOT enumerate or scan other subdomains\n"
        "- Do NOT search for CVEs (that happens in exploit phase)\n"
        "This is RECON. Discover, map, document. ALL testing happens in EXPLOIT phase.\n"
        f"Target: {subdomain}"
    ).format(subdomain=subdomain, target=target)


def _task_recon2_error_page(subdomain: str, target: str) -> str:
    """Recon task for 4XX/5XX blank/error pages."""
    return (
        f"## RECON-2: Reconnaissance of {subdomain} (error/blank page)\n\n"
        f"This host returns a 4XX or 5XX. You MUST stay on {subdomain} only.\n\n"
        "Complete these steps IN ORDER. When all steps are done, write notes and STOP.\n\n"
        "## Step 1: Check the tech and analyze the page\n"
        f"a. burp_send_http to GET https://{subdomain}/ — check response headers for tech stack\n"
        f"b. browser_navigate to https://{subdomain}/ — read what's on the page\n"
        "c. Identify the tech (IIS, Apache, Nginx, Kong, etc.) from headers, error page, server signature\n"
        "d. Check how the page content can be leveraged for exploitation later\n\n"
        "## Step 2: Waymore (domain-level) + Dorks\n"
        "a. Filter domain-level waymore results: grep '{subdomain}' waymore_domain.txt > work/subdomains/{subdomain}/waymore_urls.txt\n"
        "b. Google dorks: site:{subdomain}\n"
        "c. DuckDuckGo dorks: site:{subdomain}\n\n"
        "## Step 3: Common Path Probing (via burp_send_http, NOT fuzzers)\n"
        "a. Use burp_send_http to test common paths:\n"
        "   /api, /admin, /login, /health, /status, /v1, /v2, /swagger, /docs,\n"
        "   /graphql, /.well-known, /robots.txt, /sitemap.xml, /.env, /.git/HEAD\n"
        "b. For each path that returns a DIFFERENT response than the default error:\n"
        "   explore further, try sub-paths, check what it reveals\n"
        "c. Save all discovered paths to work/subdomains/{subdomain}/endpoints.json\n"
        "d. Do NOT use ffuf, gobuster, dirb or any directory fuzzer\n\n"
        "## Step 4: Notes\n"
        "Write notes to work/subdomains/{subdomain}/notes.md:\n"
        "- What the page shows, tech stack, paths found, leads for exploit phase\n\n"
        "## !! ABSOLUTELY FORBIDDEN — INSTANT FAILURE IF YOU DO ANY OF THESE !!\n"
        "- Do NOT test ANY vulnerabilities (no XSS, SQLi, SSRF, SSTI, OIDC, path traversal, CORS, host header, NOTHING)\n"
        "- Do NOT send attack payloads of ANY kind\n"
        "- Do NOT run subfinder or httpx (subdomain enumeration was already done)\n"
        "- Do NOT enumerate or scan other subdomains\n"
        "- Do NOT search for CVEs (that happens in exploit phase)\n"
        "This is RECON. Discover, map, document. ALL testing happens in EXPLOIT phase.\n"
        f"Target: {subdomain}"
    ).format(subdomain=subdomain, target=target)


def _task_recon2_redirect(subdomain: str, target: str) -> str:
    """Recon task for 3XX redirect hosts."""
    return (
        f"## RECON-2: Reconnaissance of {subdomain} (redirect host)\n\n"
        f"This host returns a 3XX redirect. You MUST stay on {subdomain} only.\n\n"
        "Complete these steps IN ORDER. When all steps are done, write notes and STOP.\n\n"
        "## Step 1: Check JS loading during redirect\n"
        f"a. browser_navigate to https://{subdomain}/ — browser will follow the redirect\n"
        "b. Run burp_proxy_history_search for ANY JS files loaded during the redirect chain\n"
        f"c. If JS files found: download to work/subdomains/{subdomain}/js/\n"
        "d. Analyze JS files for paths, endpoints, and secrets\n"
        "e. **If secrets found — create_candidate immediately. Secrets in JS = finding.**\n\n"
        "## Step 2: Check pages and log endpoints\n"
        f"a. Run burp_proxy_history_search with regex '{subdomain}' — get ALL proxy traffic\n"
        "b. Check all pages that loaded, log any additional endpoints\n\n"
        "## Step 3: Waymore (domain-level results)\n"
        "a. Filter domain-level waymore results: grep '{subdomain}' waymore_domain.txt > work/subdomains/{subdomain}/waymore_urls.txt\n"
        "b. Check waymore output for more endpoints and JS files\n"
        "c. Download and analyze any new JS files found\n"
        "d. Save all endpoints to work/subdomains/{subdomain}/endpoints.json\n\n"
        "## Step 4: Notes\n"
        "Write notes to work/subdomains/{subdomain}/notes.md:\n"
        "- Redirect destination, JS files found, endpoints, leads for exploit phase\n\n"
        "## !! ABSOLUTELY FORBIDDEN — INSTANT FAILURE IF YOU DO ANY OF THESE !!\n"
        "- Do NOT test ANY vulnerabilities (no XSS, SQLi, SSRF, SSTI, OIDC, path traversal, CORS, host header, NOTHING)\n"
        "- Do NOT send attack payloads of ANY kind\n"
        "- Do NOT run subfinder or httpx (subdomain enumeration was already done)\n"
        "- Do NOT enumerate or scan other subdomains\n"
        "- Do NOT search for CVEs (that happens in exploit phase)\n"
        "This is RECON. Discover, map, document. ALL testing happens in EXPLOIT phase.\n"
        f"Target: {subdomain}"
    ).format(subdomain=subdomain, target=target)


def _task_recon_oversee(subdomain: str) -> str:
    return (
        f"## RECON OVERSEE: Verify recon was done correctly on {subdomain}\n\n"
        "Check that EVERY recon step was completed correctly. If steps were missed, note them.\n\n"
        "## Checklist — was each step done?\n"
        "1. Auth attempted (login, registration, default creds)?\n"
        "2. App crawled (every link, button, form clicked)?\n"
        "3. Katana run with auth cookies?\n"
        "4. Waymore run?\n"
        "5. JS files collected from proxy history + katana + waymore + page source?\n"
        "6. JS files analyzed for paths, endpoints, secrets?\n"
        "7. Endpoints file built (merged + deduped from all sources)?\n"
        "8. Burp proxy history checked for missed URLs?\n"
        "9. Notes written?\n\n"
        "## If gaps found\n"
        "Write missing items to notes.md under '## Recon Oversee — Gaps Found'\n\n"
        "## !! FORBIDDEN !!\n"
        "Do NOT test vulnerabilities. Do NOT send attack payloads. Review only.\n"
        f"Target: {subdomain}"
    ).format(subdomain=subdomain)


def _task_recon_creative(subdomain: str) -> str:
    return (
        f"## RECON CREATIVE: Check notes for further leads on {subdomain}\n\n"
        "Read the notes. Find leads that can be further explored. Follow each one.\n\n"
        "## What to look for in notes\n"
        "- Endpoints mentioned but not visited\n"
        "- Parameters mentioned but not explored\n"
        "- Internal hostnames or APIs found in JS\n"
        "- Interesting patterns noted but not followed up\n"
        "- URLs in Burp proxy history not in endpoints.json\n\n"
        "## For each lead\n"
        "- Visit it, explore it, add to endpoints.json\n"
        "- If secrets found — create_candidate immediately\n"
        "- Update notes with what you found\n\n"
        "## !! FORBIDDEN !!\n"
        "Do NOT test vulnerabilities. Do NOT send attack payloads. Recon only.\n"
        f"Target: {subdomain}"
    ).format(subdomain=subdomain)


def _task_exploit_creative(subdomain: str) -> str:
    return (
        f"## EXPLOIT CREATIVE: Check notes for further exploitation leads on {subdomain}\n\n"
        "Read the notes. Find leads that can be further explored or exploited.\n\n"
        "## What to look for\n"
        "- Vuln classes with partial results worth retrying\n"
        "- Chained vulns (combine low findings for higher impact)\n"
        "- Business logic flaws, race conditions\n"
        "- Endpoints that showed interesting behavior during testing\n"
        "- Coverage gaps (untested endpoint×vuln pairs)\n\n"
        "## For each lead\n"
        "- Test it properly with real requests\n"
        "- If finding discovered — create_candidate with evidence\n"
        "- Update notes with results\n"
        f"Target: {subdomain}"
    ).format(subdomain=subdomain)


def _task_exploit_oversee(subdomain: str) -> str:
    return (
        f"## EXPLOIT OVERSEE: Verify exploitation was done correctly on {subdomain}\n\n"
        "Check that EVERY exploit step was completed correctly.\n\n"
        "## Checklist\n"
        "1. Did it check EVERY endpoint from burp proxy, katana, waymore?\n"
        "2. Did it check EVERY endpoint for EVERY vuln class?\n"
        "3. Was each vuln tested with at least 20 iterations?\n"
        "4. Did it do JS assessment correctly?\n"
        "5. Did it extract and test EVERY endpoint found in JS files?\n"
        "6. Were WAF bypasses attempted when blocked?\n"
        "7. Were findings created with proper evidence?\n\n"
        "## If gaps found\n"
        "Write missing items to notes.md under '## Exploit Oversee — Gaps Found'\n"
        f"Target: {subdomain}"
    ).format(subdomain=subdomain)


def _task_validate_subdomain(subdomain: str) -> str:
    return (
        f"## VALIDATOR: Verify findings on {subdomain}\n\n"
        "For EACH finding on this subdomain:\n"
        "1. Can you REPRODUCE it right now? Try it.\n"
        "2. Does it have real-world Critical or High impact?\n"
        "3. Does an external attacker with NO prior access trigger it?\n"
        "4. Does it affect OTHER users, not just the attacker?\n\n"
        "If a finding cannot be reproduced or is not Crit/High — ELIMINATE it.\n"
        "If no findings exist, STOP.\n"
        f"Target: {subdomain}"
    ).format(subdomain=subdomain)


def _task_escalate_subdomain(subdomain: str) -> str:
    return (
        f"## ESCALATOR: Escalate impact and produce report for {subdomain}\n\n"
        "For each confirmed finding:\n"
        "1. Try to escalate impact (chain vulns, account takeover, mass data access)\n"
        "2. Build a PoC demonstrating maximum impact\n"
        "3. Capture the vulnerable HTTP request\n\n"
        f"Write report to work/subdomains/{subdomain}/escalation_report.md:\n"
        "For each finding: title, severity, one-paragraph impact, vulnerable HTTP request,\n"
        "steps to reproduce.\n\n"
        "If no confirmed findings, STOP.\n"
        f"Target: {subdomain}"
    ).format(subdomain=subdomain)


def _task_escalator(target: str) -> str:
    return (
        f"## ESCALATOR: Escalate all findings across *.{target}\n\n"
        "For each confirmed finding: escalate impact, build PoC, capture vuln HTTP request.\n"
        "Only keep Critical/High. Write reports to reports/ directory.\n"
        f"Target: *.{target}"
    )


def _task_validate(target: str) -> str:
    return (
        f"Validate every finding across all subdomains of {target}.\n"
        "1. List all candidate and confirmed findings\n"
        "2. For each: reproduce it from scratch, capture fresh evidence\n"
        "3. Try to DISPROVE each finding — save counterevidence\n"
        "4. Check prerequisite reachability — set prereq ledger\n"
        "5. Promote valid findings: candidate → confirmed → proven\n"
        "6. Reject findings you cannot reproduce or that have no real impact\n"
        f"Target: *.{target}"
    )



def _task_report(target: str) -> str:
    return (
        f"Generate submission-ready reports for all findings on *.{target}.\n"
        "1. List all proven/verified findings\n"
        "2. For each, write a clear report with:\n"
        "   - Title, severity, affected subdomain + endpoint\n"
        "   - Step-by-step reproduction instructions\n"
        "   - Request/response evidence\n"
        "   - Impact assessment\n"
        "   - Suggested fix\n"
        "3. Save reports to reports/ directory\n"
        f"Target: *.{target}"
    )


def _extract_recon_summary(notes_text: str) -> str:
    """Pull WAF, tech stack, auth, and key intel out of notes into a brief summary."""
    import re as _re
    lines = notes_text.split("\n")
    waf_lines = []  # type: List[str]
    tech_lines = []  # type: List[str]
    auth_lines = []  # type: List[str]
    key_findings = []  # type: List[str]
    waf_keywords = ("waf", "imperva", "incapsula", "cloudflare", "akamai", "403", "blocked")
    tech_keywords = ("server:", "x-powered-by", "asp.net", "express", "nginx", "apache",
                     "iis", "django", "rails", "spring", "php", "node", "react", "angular",
                     "mapbox", "jquery", "cdn", "tech stack")
    auth_keywords = ("cookie", "session", "token", "sso", "login", "auth", "oauth",
                     "saml", "redirect", "hdnloggedin")
    finding_keywords = ("private", "gate", "bypass", "leak", "exposed", "api key",
                        "internal", "localhost:", "admin", "debug")
    for line in lines:
        lower = line.lower().strip()
        if not lower:
            continue
        if any(k in lower for k in waf_keywords) and len(line) < 300:
            waf_lines.append(line.strip())
        if any(k in lower for k in tech_keywords) and len(line) < 300:
            tech_lines.append(line.strip())
        if any(k in lower for k in auth_keywords) and len(line) < 300:
            auth_lines.append(line.strip())
        if any(k in lower for k in finding_keywords) and len(line) < 300:
            key_findings.append(line.strip())
    summary_parts = []  # type: List[str]
    if waf_lines:
        summary_parts.append("**WAF/Defenses:**\n" + "\n".join(waf_lines[:10]))
    if tech_lines:
        summary_parts.append("**Tech Stack:**\n" + "\n".join(tech_lines[:10]))
    if auth_lines:
        summary_parts.append("**Auth/Session:**\n" + "\n".join(auth_lines[:10]))
    if key_findings:
        summary_parts.append("**Key Leads:**\n" + "\n".join(key_findings[:10]))
    return "\n\n".join(summary_parts)


# ===================================================================
# Context builder
# ===================================================================

def _build_context(
    engagement_dir: str,
    subdomain: Optional[str],
    phase_outputs: Dict[str, str],
    findings_summary: str,
) -> str:
    parts = []  # type: List[str]

    if subdomain:
        sub_notes = Path(engagement_dir) / "work" / "subdomains" / subdomain / "notes.md"
        if sub_notes.exists():
            notes = sub_notes.read_text()
            recon_summary = _extract_recon_summary(notes)
            if recon_summary:
                parts.append(f"## Recon Intelligence Summary ({subdomain})\n{recon_summary}")
            # Trimmed from 30k to 10k — agent can `read_notes` for more if needed
            if len(notes) > 10000:
                notes = notes[:10000] + "\n[...truncated — call read_notes for full content]"
            parts.append(f"## Subdomain Notes ({subdomain})\n{notes}")

        sub_endpoints = Path(engagement_dir) / "work" / "subdomains" / subdomain / "endpoints.json"
        if sub_endpoints.exists():
            ep_text = sub_endpoints.read_text()
            # Trimmed from 20k to 8k — endpoints list is often verbose with redundant metadata
            if len(ep_text) > 8000:
                ep_text = ep_text[:8000] + "\n[...truncated]"
            parts.append(f"## Endpoints ({subdomain})\n{ep_text}")

        # Single pass over coverage.json — build both DEAD and CONFIRMED summaries at once
        cov_path = Path(engagement_dir) / "work" / "coverage.json"
        if cov_path.exists():
            try:
                cov = json.loads(cov_path.read_text())
                dead_classes = set()  # type: Set[str]
                tested_classes = set()  # type: Set[str]
                confirmed_entries = []  # type: List[str]
                for key, classes in cov.items():
                    if key.startswith("_") or not isinstance(classes, dict):
                        continue
                    host_match = subdomain in key
                    for vc, data in classes.items():
                        if vc.startswith("_") or not isinstance(data, dict):
                            continue
                        status = data.get("status", data.get("verdict", "PENDING"))
                        if status in ("VALIDATED", "confirmed") and host_match:
                            confirmed_entries.append(f"{vc} on {key}")
                        if host_match and status in ("NOT_APPLICABLE", "dead"):
                            dead_classes.add(vc)
                        if host_match and status in ("PASSED", "REJECTED", "partial", "skipped"):
                            tested_classes.add(vc)
                summary_lines = []  # type: List[str]
                if confirmed_entries:
                    summary_lines.append(f"CONFIRMED: {', '.join(confirmed_entries)}")
                if dead_classes:
                    summary_lines.append(
                        f"DEAD (do NOT re-test): {', '.join(sorted(dead_classes))}"
                    )
                if tested_classes:
                    summary_lines.append(
                        f"Already tested: {', '.join(sorted(tested_classes))}"
                    )
                if summary_lines:
                    parts.append(
                        f"## Prior Testing on {subdomain}\n" + "\n".join(summary_lines)
                    )
            except (json.JSONDecodeError, OSError):
                pass

    # Subdomain inventory only when working at the engagement level (no subdomain context).
    # Per-subdomain phases don't need the full inventory dump every turn.
    if not subdomain:
        subs_path = Path(engagement_dir) / "work" / "subdomains.json"
        if subs_path.exists():
            subs_text = subs_path.read_text()
            if len(subs_text) > 3000:
                subs_text = subs_text[:3000] + "\n[...truncated]"
            parts.append(f"## Subdomain Inventory\n{subs_text}")

    # Enum output only for engagement-level phases — per-subdomain already has its own notes
    if not subdomain:
        enum_output = phase_outputs.get("enum", "")
        if enum_output:
            parts.append(f"## Enumeration Output\n{enum_output[:2000]}")

    if findings_summary:
        parts.append(f"## Current Findings\n{findings_summary[:2000]}")

    tool_status_path = Path(engagement_dir) / "work" / "tool_status.json"
    if tool_status_path.exists():
        try:
            ts = json.loads(tool_status_path.read_text())
            broken = []  # type: List[str]
            for tool_name, info in ts.items():
                if isinstance(info, dict) and info.get("failures", 0) >= 3:
                    broken.append(
                        f"- **{tool_name}**: failed {info['failures']} times. "
                        f"Reason: {info.get('reason', 'unknown')}. "
                        f"SKIP this tool — do NOT waste turns on it."
                    )
            if broken:
                parts.append(
                    "## Broken Tools (engagement-level)\n"
                    "The following tools have failed consistently across multiple "
                    "subdomains. Do NOT attempt to use them:\n"
                    + "\n".join(broken)
                )
        except (json.JSONDecodeError, OSError):
            pass

    return "\n\n".join(parts)


# ===================================================================
# WildcardScopeRunner
# ===================================================================

class WildcardScopeRunner:

    _HOST_PHASE_WEIGHTS = {
        "recon": 0.24,
        "recon_creative": 0.08,
        "recon_overseer": 0.08,
        "security_assessment": 0.35,
        "assessment_creative": 0.08,
        "assessment_overseer": 0.05,
        "validator": 0.06,
        "impact_review": 0.06,
    }
    _HOST_PHASE_CAPS = {
        "recon": 900,
        "recon_creative": 300,
        "recon_overseer": 240,
        "security_assessment": 1800,
        "assessment_creative": 300,
        "assessment_overseer": 240,
        "validator": 300,
        "impact_review": 300,
    }
    _MAX_HOST_BUDGET = sum(_HOST_PHASE_CAPS.values())
    _GLOBAL_PHASE_ORDER = (
        "validation", "disagreement", "escalation", "reporting",
    )
    _GLOBAL_PHASE_WEIGHTS = {
        "validation": 0.40,
        "disagreement": 0.15,
        "escalation": 0.30,
        "reporting": 0.15,
    }
    _GLOBAL_PHASE_CAPS = {
        "validation": 600,
        "disagreement": 300,
        "escalation": 600,
        "reporting": 300,
    }

    def __init__(
        self,
        config: HackBotConfig,
        target: str,
        duration_hours: float = 8.0,
        instructions: str = "",
        skip_enum: bool = False,
    ):
        self.config = config
        self.duration_hours = duration_hours
        self.instructions = instructions
        self.skip_enum = skip_enum

        base = Path(config.defaults.findings_dir).resolve()
        if skip_enum:
            parts = target.split(".")
            parent_domain = ".".join(parts[-2:]) if len(parts) > 2 else target
            self.target = parent_domain
            self.engagement_dir = str(base / parent_domain)
            self._single_host = target
        else:
            # scope (self.target) stores the bare domain for in-scope matching;
            # engagement_dir uses the cli.py convention "wildcard_<domain>" so
            # resume/status/findings commands find this engagement.
            clean_target = target.lstrip("*.")
            self.target = clean_target
            eng_name = target.replace("://", "_").replace("/", "_").replace("*.", "wildcard_")
            self.engagement_dir = str(base / eng_name)
            self._single_host = ""
        self.state = EngagementState(self.engagement_dir)
        self.todo = TodoTracker(self.engagement_dir)
        self.notifier = TelegramNotifier(config.telegram)
        self.metrics = RunMetrics(self.engagement_dir)
        self.evidence = EvidenceManager(self.engagement_dir)
        self.coverage = CoverageMatrix(self.engagement_dir, scope_type="wildcard")
        self.memory = MemoryManager(self.engagement_dir)
        self.skill_loader = SkillLoader()
        self.skill_registry = SkillRegistry(self.engagement_dir)
        self._target_states = {}  # type: Dict[str, TargetState]

        self.system_prompt = SYSTEM_PROMPT_HEADER.replace("{engagement_dir}", self.engagement_dir)
        self.start_time = None  # type: Optional[float]
        self._deadline = None  # type: Optional[float]
        self._POST_PROCESS_RESERVE = 300
        self.phase_outputs = {}  # type: Dict[str, str]
        self._processed_subs = set()  # type: Set[str]
        self._active_host_deadline = None  # type: Optional[float]
        self._active_phase_budgets = {}  # type: Dict[str, int]
        self._active_phase_remaining = {}  # type: Dict[str, int]

    def _get_target_state(self, hostname: str) -> TargetState:
        if hostname not in self._target_states:
            ts = TargetState(self.engagement_dir, hostname)
            ts.initialize()
            self._target_states[hostname] = ts
        return self._target_states[hostname]

    # No token budget — phases run until the agent says "done" or the
    # engagement time runs out.  The context window is the only limit.
    _PHASE_TOKEN_BUDGET = 0

    def _per_vuln_budget(self, phase_max_duration: int, vuln_count: int) -> int:
        if phase_max_duration <= 0:
            phase_max_duration = self._resolve_phase_duration()
        remaining = min(phase_max_duration, self._time_remaining())
        per_vuln = remaining // max(vuln_count, 1)
        return max(1, min(per_vuln, remaining))

    def _build_host_phase_budgets(self, remaining_hosts: int) -> Dict[str, int]:
        """Allocate one bounded slice to every host phase.

        The fair share prevents the first host consuming the engagement. A small
        minimum host slice favors completing a structured pipeline on fewer hosts
        when there is not enough time to do every discovered host properly.
        """
        available = max(0, self._time_remaining() - self._POST_PROCESS_RESERVE)
        if available <= 0:
            return {name: 0 for name in self._HOST_PHASE_WEIGHTS}
        fair_share = available // max(remaining_hosts, 1)
        host_budget = min(self._MAX_HOST_BUDGET, available, max(360, fair_share))
        plan = {}  # type: Dict[str, int]
        for name, weight in self._HOST_PHASE_WEIGHTS.items():
            weighted = max(15, int(host_budget * weight))
            plan[name] = min(weighted, self._HOST_PHASE_CAPS[name])
        return plan

    def _activate_host_budget(self, remaining_hosts: int) -> Dict[str, int]:
        plan = self._build_host_phase_budgets(remaining_hosts)
        self._active_phase_budgets = plan
        self._active_phase_remaining = dict(plan)
        host_total = sum(plan.values())
        self._active_host_deadline = time.monotonic() + host_total if host_total else time.monotonic()
        return plan

    def _current_phase_budget(self, name: str, fraction: float = 1.0) -> int:
        original = self._active_phase_budgets.get(name, 0)
        remaining_for_phase = self._active_phase_remaining.get(name, original)
        if original <= 0 or remaining_for_phase <= 0:
            return 0
        requested = (
            remaining_for_phase
            if fraction >= 1.0
            else max(1, int(original * max(fraction, 0.0)))
        )
        host_remaining = requested
        if self._active_host_deadline is not None:
            host_remaining = max(0, int(self._active_host_deadline - time.monotonic()))
        engagement_remaining = max(0, self._time_remaining() - self._POST_PROCESS_RESERVE)
        allocation = max(
            0,
            min(requested, remaining_for_phase, host_remaining, engagement_remaining),
        )
        self._active_phase_remaining[name] = max(0, remaining_for_phase - allocation)
        return allocation

    def _global_phase_budget(self, name: str) -> int:
        """Give each remaining global phase a bounded share of remaining time."""
        if name not in self._GLOBAL_PHASE_WEIGHTS:
            raise ValueError("Unknown global phase: %s" % name)
        remaining = self._time_remaining()
        if remaining <= 0:
            return 1
        phase_index = self._GLOBAL_PHASE_ORDER.index(name)
        phases_left = self._GLOBAL_PHASE_ORDER[phase_index:]
        remaining_weight = sum(self._GLOBAL_PHASE_WEIGHTS[p] for p in phases_left)
        fair_share = int(
            remaining * self._GLOBAL_PHASE_WEIGHTS[name] / max(remaining_weight, 0.01)
        )
        return max(1, min(fair_share, self._GLOBAL_PHASE_CAPS[name], remaining))

    # -------------------------------------------------------------------
    # Tool status tracking
    # -------------------------------------------------------------------

    def _record_tool_failure(self, tool_name: str, reason: str):
        ts_path = Path(self.engagement_dir) / "work" / "tool_status.json"
        try:
            ts = json.loads(ts_path.read_text()) if ts_path.exists() else {}
        except (json.JSONDecodeError, OSError):
            ts = {}
        entry = ts.get(tool_name, {"failures": 0, "reason": ""})
        entry["failures"] = entry.get("failures", 0) + 1
        entry["reason"] = reason
        ts[tool_name] = entry
        ts_path.write_text(json.dumps(ts, indent=2))
        if entry["failures"] >= 3:
            console.print(
                f"  [yellow]Tool '{tool_name}' failed {entry['failures']} times — "
                f"marking as broken for this engagement[/yellow]"
            )

    def _is_tool_broken(self, tool_name: str) -> bool:
        ts_path = Path(self.engagement_dir) / "work" / "tool_status.json"
        if not ts_path.exists():
            return False
        try:
            ts = json.loads(ts_path.read_text())
            return ts.get(tool_name, {}).get("failures", 0) >= 3
        except (json.JSONDecodeError, OSError):
            return False

    # -------------------------------------------------------------------
    # Main entry point
    # -------------------------------------------------------------------

    def run(self):
        self.start_time = time.time()
        self._deadline = self.start_time + self.duration_hours * 3600
        self._setup_dirs()
        self._print_banner()

        # Pipeline overview
        pipeline_table = Table(title="Pipeline", show_header=True, header_style="bold cyan", width=80)
        pipeline_table.add_column("Phase", style="bold", width=20)
        pipeline_table.add_column("Description", width=56)
        pipeline_table.add_row("1. Enumerate", "subfinder + httpx")
        pipeline_table.add_row("2. Per-sub Recon", "Recon-2 (by response type) → Creative → Oversee")
        pipeline_table.add_row("3. Per-sub Exploit", "All vulns × all endpoints, 20 iter min")
        pipeline_table.add_row("4. Per-sub Validate", "Verify findings have crit/high impact")
        pipeline_table.add_row("5. Per-sub Escalate", "Maximize impact, produce vuln request")
        pipeline_table.add_row("6. Global Validate", "Reproduce and verify all findings")
        pipeline_table.add_row("7. Global Report", "Generate submission-ready reports")
        console.print(pipeline_table)
        console.print()

        self.state.save({
            "phase": "starting",
            "target": self.target,
            "scope": "wildcard",
            "runner": "WildcardScopeRunner",
        })

        self.todo.generate(self.target, "wildcard")

        console.print("[cyan]Launching Brave browser (proxied through Burp)...[/cyan]")
        from hackbot.tools.browser import launch_browser
        try:
            launch_browser(self.config.browser)
            console.print("[green]Brave browser launched — all traffic flows through Burp[/green]")
        except Exception as e:
            console.print(f"[yellow]Browser launch warning: {e}[/yellow]")

        self.notifier.notify_status(
            self.target, "started",
            f"Wildcard-scope engagement started: *.{self.target} ({self.duration_hours}h)"
        )

        self._load_phase_outputs()
        self.skill_registry.initialize(scope_type="wildcard")

        # ============================================================
        # PHASE 1: RECON-1 — subfinder + httpx (global)
        # ============================================================
        if self.skip_enum:
            console.print("[yellow]Skipping RECON-1 (--skip-enum): using target as single subdomain[/yellow]")
            self._seed_single_subdomain(self._single_host)
        else:
            console.print(Panel("RECON-1: Subdomain Enumeration", border_style="bold blue", width=60))
            self._run_enumeration()

        # ============================================================
        # Phase B2 — classify all assets, then per-subdomain pipeline
        # Each subdomain goes through ALL 11 phases before moving to next
        # ============================================================
        subdomains = self._load_subdomains()
        for s in subdomains:
            if "category" not in s:
                s["category"] = _classify_from_httpx(s)
        live_subs = [s for s in subdomains if s.get("category") != CATEGORY_C]

        groups = self._group_subdomains(live_subs)
        total_subs = sum(len(g) for g in groups)

        console.print(
            f"\n[cyan]Live subdomains: {total_subs} in {len(groups)} groups "
            f"(of {len(subdomains)} total)[/cyan]"
        )

        sub_counter = 0
        for grp_idx, group in enumerate(groups, 1):
            hosts_in_group = [s.get("host", "") for s in group]
            console.print(Panel(
                f"GROUP {grp_idx}/{len(groups)}: {', '.join(hosts_in_group)}",
                border_style="bold magenta", width=80,
            ))
            for sub_info in group:
                sub_counter += 1
                hostname = sub_info.get("host", "")
                if not hostname:
                    break
                remaining = self._time_remaining()
                if remaining <= self._POST_PROCESS_RESERVE:
                    console.print(
                        f"\n[yellow]Reserving {self._POST_PROCESS_RESERVE//60}m for "
                        f"post-processing — stopping subdomain pipeline[/yellow]"
                    )
                    break
                if not self._time_check(f"subdomain {hostname}"):
                    break
                console.print(Panel(
                    f"SUBDOMAIN {sub_counter}/{total_subs}: {hostname}",
                    border_style="bold white", width=70,
                ))
                remaining_subs = total_subs - sub_counter + 1
                console.print(f"  [dim]Time remaining: {self._time_remaining()//60}m, {remaining_subs} subdomain(s) left[/dim]")
                try:
                    self._assess_subdomain(hostname, sub_info, remaining_subs)
                finally:
                    self._active_host_deadline = None
                    self._active_phase_budgets = {}
                    self._active_phase_remaining = {}

        # ============================================================
        # PRE-VALIDATION: Apply submission floors + decoy checks
        # ============================================================
        console.print(Panel("SUBMISSION FLOORS: Auto-closing broken findings", border_style="yellow", width=60))
        self._apply_submission_floors()

        # ============================================================
        # PHASE 8: VALIDATOR — check CIA impact, only Critical/High
        # ============================================================
        if self._time_check("validation"):
            console.print(Panel("VALIDATOR: Verify finding impact", border_style="bold green", width=60))
            self._run_validation()

        # ============================================================
        # PHASE 8.5: DISAGREEMENT CHECK — adversarial second review
        # ============================================================
        if self._time_check("disagreement_check"):
            console.print(Panel("DISAGREEMENT: Adversarial finding review", border_style="bold yellow", width=60))
            self._run_disagreement_check()

        # ============================================================
        # PHASE 9: ESCALATOR — push impact to Critical/High
        # ============================================================
        if self._time_check("escalation"):
            console.print(Panel("ESCALATOR: Maximize finding severity", border_style="bold red", width=60))
            self._run_escalation()

        # ============================================================
        # PHASE 10: REPORT — make reports + Telegram notify
        # ============================================================
        if self._time_check("reporting"):
            console.print(Panel("REPORT: Generate & notify", border_style="bold green", width=60))
            self._run_reporting()

        self._finalize()

    # -------------------------------------------------------------------
    # Phase 1: Subdomain enumeration
    # -------------------------------------------------------------------

    def _dedup_wildcard_hosts(self, hosts: List[dict]) -> List[dict]:
        """Deduplicate wildcard DNS catch-all hosts.

        Many wildcard domains (e.g. *.luna.nasa.gov) resolve ANY subdomain to the same
        IP/server, producing thousands of identical httpx results for UUID/hex garbage
        hostnames. This collapses them by fingerprint (status + title + content_length)
        per parent domain, keeping only one representative per group.
        """
        uuid_re = re.compile(
            r'^[0-9a-f]{8}[-_]?[0-9a-f]{4}[-_]?[0-9a-f]{4}[-_]?[0-9a-f]{4}[-_]?[0-9a-f]{12}\.',
            re.IGNORECASE,
        )
        hex_re = re.compile(r'^[0-9a-f]{16,}\.')

        real_hosts = []  # type: List[dict]
        wildcard_buckets = {}  # type: Dict[str, dict]

        for h in hosts:
            hostname = h.get("host", "")
            sc = h.get("status_code", 0)

            if sc == 404 or sc == 0:
                continue

            is_garbage = bool(uuid_re.match(hostname) or hex_re.match(hostname))

            if not is_garbage:
                real_hosts.append(h)
                continue

            parts = hostname.split(".")
            if len(parts) >= 3:
                parent = ".".join(parts[-3:])
            else:
                parent = hostname

            title = str(h.get("title", ""))[:40]
            fp = f"{parent}|{sc}|{title}"

            if fp not in wildcard_buckets:
                wildcard_buckets[fp] = h
                h["_wildcard_dedup_note"] = f"Representative for wildcard pattern on {parent}"

        deduped = real_hosts + list(wildcard_buckets.values())
        dropped = len(hosts) - len(deduped)
        if dropped > 0:
            console.print(
                f"  [cyan]Wildcard DNS dedup: {len(hosts)} → {len(deduped)} "
                f"({dropped} duplicate/garbage hosts removed)[/cyan]"
            )
        return deduped

    def _build_enum_resume_summary(self, eng: Path) -> str:
        """Build a useful enum summary from existing files so later phases know what's there."""
        import json as _json

        candidates = [
            eng / name
            for name in ("subdomains_live_clean.json", "subdomains_live.json", "httpx_json.log")
            if (eng / name).exists() and (eng / name).stat().st_size > 0
        ]
        httpx_json = max(candidates, key=lambda p: p.stat().st_mtime) if candidates else None

        lines = []  # type: List[str]
        subfinder_file = eng / "subdomains_subfinder.txt"
        if subfinder_file.exists():
            subfinder_count = len(subfinder_file.read_text().splitlines())
            lines.append(f"Subfinder found {subfinder_count} subdomains.")
        else:
            lines.append("Subfinder output not found (may have been cleaned up).")

        if httpx_json:
            hosts = []  # type: List[dict]
            for raw in httpx_json.read_text().splitlines():
                raw = raw.strip()
                if not raw:
                    continue
                try:
                    d = _json.loads(raw)
                    hosts.append({
                        "host": d.get("input", ""),
                        "url": d.get("url", ""),
                        "status_code": d.get("status_code", 0),
                        "tech": d.get("tech", []),
                        "title": (d.get("title") or "")[:80],
                        "content_length": d.get("content_length", 0),
                        "webserver": d.get("webserver", ""),
                        "cname": d.get("cname", []),
                        "failed": d.get("failed", False),
                        "error": d.get("error", ""),
                    })
                except (ValueError, KeyError):
                    pass

            raw_count = len(hosts)
            hosts = self._dedup_wildcard_hosts(hosts)
            lines.append(f"httpx probed {raw_count} hosts, {len(hosts)} after wildcard dedup (from {httpx_json.name}).")

            if hosts:
                merged_count = self._merge_subdomain_inventory(hosts)
                lines.append(
                    f"Synchronized work/subdomains.json with {len(hosts)} enum rows "
                    f"({merged_count} total entries)."
                )
                live_file = eng / "subdomains_live.txt"
                live_file.write_text(
                    "\n".join(h.get("url") or h.get("host", "") for h in hosts if h.get("host"))
                    + "\n"
                )

            status_dist = {}  # type: Dict[int, int]
            for h in hosts:
                sc = h.get("status_code", 0)
                status_dist[sc] = status_dist.get(sc, 0) + 1
            dist_str = ", ".join(f"{sc}:{n}" for sc, n in sorted(status_dist.items(), key=lambda x: -x[1])[:8])
            lines.append(f"Status distribution: {dist_str}")

            lines.append(f"\nFiles in {eng}:")
            for f in sorted(eng.glob("subdomains_*")):
                lines.append(f"  - {f.name} ({f.stat().st_size:,} bytes)")
        else:
            live_file = eng / "subdomains_live.txt"
            live_count = len(live_file.read_text().splitlines()) if live_file.exists() else 0
            lines.append(f"httpx live list: {live_count} hosts (plain text, no JSON available).")

            clean_txt = eng / "subdomains_live_clean.txt"
            subs_json = eng / "work" / "subdomains.json"
            if not subs_json.exists() and clean_txt.exists():
                import re as _re
                hosts = []  # type: List[dict]
                for raw_line in clean_txt.read_text().splitlines():
                    raw_line = raw_line.strip()
                    if not raw_line:
                        continue
                    m = _re.match(r'^(https?://([^\s\[]+?))\s*(?:\[(\d+)\])?\s*(?:\[([^\]]*)\])?', raw_line)
                    if m:
                        url_part = m.group(1).rstrip()
                        host_part = m.group(2).rstrip("/")
                        sc = int(m.group(3)) if m.group(3) else 0
                        tech = [t.strip() for t in m.group(4).split(",")] if m.group(4) else []
                        hosts.append({"host": host_part, "url": url_part, "status_code": sc, "tech": tech, "title": ""})
                if hosts:
                    merged_count = self._merge_subdomain_inventory(hosts)
                    lines.append(
                        f"Synchronized work/subdomains.json from plain text with "
                        f"{len(hosts)} rows ({merged_count} total entries)."
                    )

        return "\n".join(lines)

    def _seed_single_subdomain(self, hostname: str):
        """Create subdomains.json with a single host for --skip-enum runs."""
        import subprocess
        eng = Path(self.engagement_dir)
        subs_json = eng / "work" / "subdomains.json"
        subs_json.parent.mkdir(parents=True, exist_ok=True)

        status_code = 0
        title = ""
        tech = []  # type: List[str]
        try:
            resp = subprocess.run(
                ["httpx", "-u", f"https://{hostname}", "-sc", "-td", "-title", "-json", "-silent"],
                capture_output=True, text=True, timeout=30,
                env={**__import__("os").environ, "http_proxy": "", "https_proxy": ""},
            )
            if resp.stdout.strip():
                import json as _json
                for line in resp.stdout.strip().split("\n"):
                    try:
                        d = _json.loads(line)
                        status_code = d.get("status_code", d.get("status-code", 0))
                        title = d.get("title", "")
                        tech = d.get("tech", [])
                    except Exception:
                        pass
        except Exception as e:
            console.print(f"  [yellow]httpx probe failed: {e}[/yellow]")

        entry = {
            "host": hostname,
            "status_code": status_code,
            "title": title,
            "tech_stack": tech,
            "category": "",
        }
        subs_json.write_text(json.dumps([entry], indent=2))
        console.print(f"  [cyan]Seeded {hostname} (status={status_code}, tech={tech})[/cyan]")
        self.phase_outputs["enum"] = f"Single host: {hostname} (status {status_code})"

    @staticmethod
    def _resolve_recon_binary(name: str) -> str:
        resolved = shutil.which(name)
        if resolved:
            return resolved
        for candidate in (
            Path.home() / "go" / "bin" / name,
            Path("/usr/local/bin") / name,
            Path("/opt/homebrew/bin") / name,
        ):
            if candidate.exists() and os.access(str(candidate), os.X_OK):
                return str(candidate)
        return ""

    @staticmethod
    def _run_managed_process(args: List[str], timeout: int, cwd: Path) -> dict:
        """Run a recon process in the foreground and terminate its process group on timeout."""
        env = os.environ.copy()
        for key in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"):
            env.pop(key, None)
        started = time.monotonic()
        process = subprocess.Popen(
            args,
            cwd=str(cwd),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        try:
            stdout, stderr = process.communicate(timeout=max(1, timeout))
            return {
                "returncode": process.returncode,
                "stdout": stdout[-12000:],
                "stderr": stderr[-12000:],
                "elapsed_seconds": round(time.monotonic() - started, 2),
                "timed_out": False,
            }
        except subprocess.TimeoutExpired:
            try:
                os.killpg(process.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                stdout, stderr = process.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                stdout, stderr = process.communicate()
            return {
                "returncode": -1,
                "stdout": stdout[-12000:],
                "stderr": stderr[-12000:],
                "elapsed_seconds": round(time.monotonic() - started, 2),
                "timed_out": True,
            }

    def _run_enumeration(self):
        if "enum" in self.phase_outputs:
            eng = Path(self.engagement_dir)
            # Always re-merge scanner output. Older runs can have a partial
            # subdomains.json even though httpx assessed additional hosts.
            self._build_enum_resume_summary(eng)
            console.print("  [dim]Skipping enumeration (already done)[/dim]")
            return

        eng = Path(self.engagement_dir)
        subfinder_file = eng / "subdomains_subfinder.txt"
        live_file = eng / "subdomains_live.txt"
        if subfinder_file.exists() and live_file.exists():
            console.print("  [dim]Skipping enumeration — subdomains_subfinder.txt and subdomains_live.txt already exist[/dim]")
            summary = self._build_enum_resume_summary(eng)
            self._save_phase_output("enum", summary)
            self.phase_outputs["enum"] = summary
            return

        console.print(Panel(
            "[1] SUBDOMAIN ENUMERATION",
            border_style="cyan", width=60,
        ))

        self.state.save({"phase": "enum", "target": self.target, "scope": "wildcard"})

        phase_id = "wc_enum"
        phase_metrics = self.metrics.start_phase(phase_id)
        enum_budget = min(1800, self._phase_duration(1800))
        enum_deadline = time.monotonic() + enum_budget
        work_dir = eng / "work"
        work_dir.mkdir(parents=True, exist_ok=True)
        results = []  # type: List[str]

        subfinder = self._resolve_recon_binary("subfinder")
        httpx = self._resolve_recon_binary("httpx")
        if not subfinder or not httpx:
            missing = [name for name, path in (("subfinder", subfinder), ("httpx", httpx)) if not path]
            phase_metrics.error_count += 1
            results.append("Missing required enumeration tool(s): %s" % ", ".join(missing))
        else:
            subfinder_timeout = min(600, max(1, int(enum_deadline - time.monotonic())))
            subfinder_result = self._run_managed_process(
                [subfinder, "-d", self.target, "-all", "-silent", "-o", str(subfinder_file)],
                subfinder_timeout,
                eng,
            )
            (work_dir / "enum_subfinder.stderr.log").write_text(subfinder_result["stderr"])
            results.append(
                "subfinder rc=%s elapsed=%ss timeout=%s"
                % (
                    subfinder_result["returncode"],
                    subfinder_result["elapsed_seconds"],
                    subfinder_result["timed_out"],
                )
            )
            if subfinder_result["returncode"] != 0:
                phase_metrics.error_count += 1

            if subfinder_file.exists() and subfinder_file.stat().st_size > 0:
                live_json = eng / "subdomains_live.json"
                httpx_timeout = max(1, int(enum_deadline - time.monotonic()))
                httpx_result = self._run_managed_process(
                    [
                        httpx, "-l", str(subfinder_file), "-sc", "-td", "-title",
                        "-probe", "-json", "-silent", "-o", str(live_json),
                    ],
                    httpx_timeout,
                    eng,
                )
                (work_dir / "enum_httpx.stderr.log").write_text(httpx_result["stderr"])
                results.append(
                    "httpx rc=%s elapsed=%ss timeout=%s"
                    % (
                        httpx_result["returncode"],
                        httpx_result["elapsed_seconds"],
                        httpx_result["timed_out"],
                    )
                )
                if httpx_result["returncode"] != 0:
                    phase_metrics.error_count += 1
                self._record_ssl_failures(httpx_result["stderr"])
            else:
                results.append("httpx skipped because subfinder produced no hosts")

        summary = self._build_enum_resume_summary(eng)
        output = "\n".join(results + [summary])
        self.metrics.finish_phase(phase_id)
        self._save_phase_output("enum", output)
        self.phase_outputs["enum"] = output
        console.print(Panel(output[-4000:], title="Enumeration summary", border_style="cyan"))

    # -------------------------------------------------------------------
    # Phase 2: Per-subdomain assessment
    # -------------------------------------------------------------------

    def _content_fingerprint(self, sub_info: dict) -> str:
        """Build a fingerprint from content_length + title + webserver + cname for dedup."""
        cl = str(sub_info.get("content_length", ""))
        title = str(sub_info.get("title", ""))
        ws = str(sub_info.get("webserver", ""))
        cname = str(sub_info.get("cname", ""))
        if cl and title:
            return f"{cl}|{title}|{ws}|{cname}"
        return ""

    def _assess_subdomain(self, hostname: str, sub_info: dict, remaining_hosts: int = 1):
        if hostname in self._processed_subs:
            console.print(f"  [dim]Already processed: {hostname}[/dim]")
            return

        self._processed_subs.add(hostname)
        phase_budgets = self._activate_host_budget(remaining_hosts)
        console.print(
            "  [dim]Phase budgets: %s[/dim]"
            % ", ".join(
                "%s=%dm" % (name, max(1, seconds // 60))
                for name, seconds in phase_budgets.items()
            )
        )

        fp = self._content_fingerprint(sub_info)
        if fp and hasattr(self, '_content_fp_map'):
            if fp in self._content_fp_map:
                sibling = self._content_fp_map[fp]
                console.print(
                    f"  [yellow]DEDUP: {hostname} identical to {sibling} — skipping[/yellow]"
                )
                return
            self._content_fp_map[fp] = hostname
        elif fp:
            self._content_fp_map = {fp: hostname}

        ts = self._get_target_state(hostname)

        # Skip subdomains already fully tested in a prior run
        if ts.get_phase_status("completion_review") == "PASSED":
            console.print(f"  [dim]Already tested: {hostname} — skipping[/dim]")
            return

        # Clean stale data from prior scans
        sub_dir = Path(self.engagement_dir) / "work" / "subdomains" / hostname
        sub_dir.mkdir(parents=True, exist_ok=True)
        notes_path = sub_dir / "notes.md"
        if notes_path.exists():
            notes_text = notes_path.read_text()
            # If notes mention a different date than today, they're stale
            today = time.strftime("%Y-%m-%d")
            if notes_text and today not in notes_text[:200]:
                stale_backup = sub_dir / "notes_prior.md"
                stale_backup.write_text(notes_text)
                notes_path.write_text(f"# {hostname} — Assessment Notes ({today})\n\n")
                console.print(f"  [dim]Archived stale notes from prior scan[/dim]")

        # Phase B2 — classify from httpx data (no agent call needed)
        category = sub_info.get("category", "")
        if not category:
            category = _classify_from_httpx(sub_info)
            sub_info["category"] = category
        self._sync_subdomain_inventory(
            hostname,
            category=category,
            tech_stack=sub_info.get("tech", sub_info.get("tech_stack", [])),
            status_code=sub_info.get("status_code", 0),
            url=sub_info.get("url", ""),
            title=sub_info.get("title", ""),
        )

        console.print(Panel(
            f"ASSESSING: {hostname}\n"
            f"Category: {category} | "
            f"Tech: {', '.join(sub_info.get('tech', sub_info.get('tech_stack', []))) or 'unknown'}",
            border_style="bold magenta", width=70,
        ))

        sub_start = time.time()

        # ===================================================================
        # PHASE 0: INITIALIZATION — set up per-target state
        # ===================================================================
        console.print(Panel(f"[1/11] INITIALIZATION: {hostname}", border_style="bold blue", width=60))
        ts.start_phase("initialization")
        ts.set_category(category)

        # Category C (4xx/5xx/blank): run minimal recon only
        if category == CATEGORY_C:
            console.print(f"  [yellow]Category C ({hostname}) — minimal recon (waymore, dorks, CVEs)[/yellow]")
            ts.finish_phase("initialization", "APPROVED")
            self._run_category_c_recon(hostname)
            ts.finish_phase("completion_review", "APPROVED")
            console.print(f"  [green]{hostname} — Category C assessment complete[/green]")
            return

        # Category D (redirect): run minimal recon only
        if category == CATEGORY_D:
            console.print(f"  [yellow]Category D ({hostname}) — redirect, minimal recon[/yellow]")
            ts.finish_phase("initialization", "APPROVED")
            self._run_category_c_recon(hostname)
            ts.finish_phase("completion_review", "APPROVED")
            console.print(f"  [green]{hostname} — Category D assessment complete[/green]")
            return

        # Category E (API-gated / specialized service): minimal recon only
        if category == CATEGORY_E:
            console.print(f"  [yellow]Category E ({hostname}) — API-gated/specialized, minimal recon[/yellow]")
            ts.finish_phase("initialization", "APPROVED")
            self._run_category_c_recon(hostname)
            self._batch_mark_dead(hostname)
            ts.finish_phase("completion_review", "APPROVED")
            console.print(f"  [green]{hostname} — Category E assessment complete[/green]")
            return

        # Quick dead-host probe: if all paths return identical response, skip
        if category in (CATEGORY_A, CATEGORY_B, CATEGORY_E) and self._detect_dead_host(hostname):
            console.print(f"  [yellow]{hostname} — dead/API-gated host, reclassifying to Category D[/yellow]")
            sub_info["category"] = CATEGORY_D
            ts.set_category(CATEGORY_D)
            ts.set_extra("dead_host_confirmed", True)
            ts.finish_phase("initialization", "APPROVED")
            self._run_category_c_recon(hostname)
            ts.finish_phase("completion_review", "APPROVED")
            console.print(f"  [green]{hostname} — dead host assessment complete[/green]")
            return

        response_type = _classify_response_type(sub_info, category)
        console.print(f"  [cyan]Category: {category} | Response type: {response_type}[/cyan]")
        ts.finish_phase("initialization", "APPROVED")

        # ===================================================================
        # PHASE 1: RECON — deep recon (template varies by response type)
        # ===================================================================
        console.print(Panel(f"[2/11] RECON: {hostname} ({response_type})", border_style="cyan", width=60))
        if not self._time_check(f"recon on {hostname}"):
            return
        ts.start_phase("recon")
        result = self._run_recon2_auth(hostname, skip_quick_wins=True,
                                       response_type=response_type,
                                       max_duration=self._current_phase_budget("recon", 0.65))
        if self._is_api_down(result):
            if not self._wait_for_api(hostname):
                return
        self._extract_structured_data(ts, result)
        ts.finish_phase("recon", "APPROVED")

        reclassified = self._get_subdomain_category(hostname)
        if reclassified == CATEGORY_C:
            console.print(f"  [dim]{hostname} reclassified as Category C after RECON — minimal recon only[/dim]")
            ts.set_category("C")
            self._run_category_c_recon(hostname)
            return

        gaps = self._check_recon_completeness(hostname)
        if gaps:
            console.print(f"  [yellow bold]RECON GAPS: {', '.join(gaps)} — filling[/yellow bold]")
            if self._time_check(f"recon-gap-fill on {hostname}"):
                self._run_recon_gap_fill(
                    hostname, gaps, self._current_phase_budget("recon", 0.15)
                )

        # ===================================================================
        # PHASE 2: RECON CREATIVE
        # ===================================================================
        console.print(Panel(f"[3/11] RECON CREATIVE: {hostname}", border_style="cyan", width=60))
        if not self._time_check(f"recon-creative on {hostname}"):
            ts.finish_phase("recon_creative", "SKIPPED")
        else:
            ts.start_phase("recon_creative")
            result = self._run_recon_creative(
                hostname, max_duration=self._current_phase_budget("recon_creative")
            )
            if self._is_api_down(result):
                if not self._wait_for_api(hostname):
                    return
            self._extract_structured_data(ts, result)
            ts.finish_phase("recon_creative", "APPROVED")

            # Recursive discovery: if JS analysis found new pages, re-enter recon
            new_endpoints = getattr(result, 'new_endpoints', [])
            if new_endpoints and ts.get_discovery_loops() < 3:
                loop_num = ts.increment_discovery_loop()
                console.print(f"  [cyan]RECURSIVE DISCOVERY loop {loop_num}: {len(new_endpoints)} new endpoints found — re-running recon[/cyan]")
                if self._time_remaining() >= 120:
                    self._run_recon2_auth(hostname, skip_quick_wins=True,
                                         response_type=response_type,
                                         max_duration=self._current_phase_budget("recon", 0.35))

        # ===================================================================
        # PHASE 3: RECON OVERSEER (GATE)
        # ===================================================================
        console.print(Panel(f"[4/11] RECON OVERSEER: {hostname}", border_style="cyan", width=60))
        if not self._time_check(f"recon-overseer on {hostname}"):
            ts.finish_phase("recon_overseer", "SKIPPED")
        else:
            ts.start_phase("recon_overseer")
            result = self._run_recon_oversee(
                hostname, max_duration=self._current_phase_budget("recon_overseer")
            )
            if self._is_api_down(result):
                if not self._wait_for_api(hostname):
                    return
            verdict = self._parse_overseer_verdict(result)
            ts.finish_phase("recon_overseer", verdict)

            if verdict == "REWORK_REQUIRED" and self._time_remaining() > 300:
                cat = self._get_subdomain_category(hostname)
                if cat in (CATEGORY_C, CATEGORY_D, CATEGORY_E):
                    console.print(f"  [dim]REWORK skipped — {hostname} is Category {cat}[/dim]")
                else:
                    console.print(f"  [yellow bold]RECON OVERSEER: REWORK REQUIRED — re-running recon[/yellow bold]")
                    self._run_recon2_auth(hostname, skip_quick_wins=True,
                                         response_type=response_type,
                                         max_duration=self._current_phase_budget("recon", 0.35))
            elif verdict == "HUMAN_REVIEW_REQUIRED":
                ts.request_human_review({
                    "feature": "recon",
                    "reason": "Recon overseer flagged for human review",
                    "completed_work": "Recon phases completed",
                    "action_required": "Review recon completeness",
                })
                console.print(f"  [red]HUMAN REVIEW REQUESTED for recon on {hostname}[/red]")
            elif verdict == "BLOCKED":
                console.print(f"  [red]RECON BLOCKED on {hostname} — skipping exploit phases[/red]")
                ts.finish_phase("completion_review", "BLOCKED")
                return

        if self._get_subdomain_category(hostname) == CATEGORY_C:
            console.print(f"  [dim]{hostname} reclassified as Category C after recon overseer — done[/dim]")
            return

        # --- Dead-surface skip ---
        has_dynamic = self._has_dynamic_surface(hostname)
        if not has_dynamic:
            console.print(
                f"  [yellow bold]STATIC HOST — skipping exploit, going to validator[/yellow bold]"
            )
            if self._time_check(f"validator on {hostname}"):
                ts.start_phase("validator")
                self._run_validate_subdomain(
                    hostname, max_duration=self._current_phase_budget("validator")
                )
                ts.finish_phase("validator", "APPROVED")
            else:
                ts.finish_phase("validator", "SKIPPED")
            if self._time_check(f"impact-review on {hostname}"):
                ts.start_phase("impact_review")
                self._run_escalate_subdomain(
                    hostname, max_duration=self._current_phase_budget("impact_review")
                )
                ts.finish_phase("impact_review", "APPROVED")
            else:
                ts.finish_phase("impact_review", "SKIPPED")
            for phase_name in (
                "security_assessment", "assessment_creative", "assessment_overseer"
            ):
                ts.finish_phase(phase_name, "NOT_APPLICABLE")
            ts.finish_phase("reporter", "APPROVED")
            self._finish_completion_review(
                ts, hostname, label="static fast-path", require_coverage=False
            )
            return

        # ===================================================================
        # PHASE 4: SECURITY ASSESSMENT — test EACH ENDPOINT for EVERY bug
        # ===================================================================
        console.print(Panel(f"[5/11] SECURITY ASSESSMENT: {hostname}", border_style="red", width=60))

        # Pre-exploit dead host re-check using structured flag (NOT free-text notes)
        if ts.extra.get("dead_host_confirmed"):
            console.print(f"  [yellow bold]PRE-EXPLOIT: {hostname} confirmed dead/gated by probe — skipping exploit[/yellow bold]")
            self._batch_mark_dead(hostname)
            ts.finish_phase("security_assessment", "APPROVED")
            ts.finish_phase("assessment_creative", "APPROVED")
            ts.finish_phase("assessment_overseer", "APPROVED")
            ts.finish_phase("completion_review", "APPROVED")
            console.print(f"  [green]{hostname} — fast-exited (dead/gated)[/green]")
            return

        if not self._time_check(f"exploit on {hostname}"):
            ts.finish_phase("security_assessment", "SKIPPED")
        else:
            ts.start_phase("security_assessment")
            self._run_exploit_phase(
                hostname,
                max_duration=self._current_phase_budget("security_assessment", 0.75),
            )
            ts.finish_phase("security_assessment", "APPROVED")

        # ===================================================================
        # PHASE 5: ASSESSMENT CREATIVE
        # ===================================================================
        console.print(Panel(f"[6/11] ASSESSMENT CREATIVE: {hostname}", border_style="yellow", width=60))
        if not self._time_check(f"exploit-creative on {hostname}"):
            ts.finish_phase("assessment_creative", "SKIPPED")
        else:
            ts.start_phase("assessment_creative")
            result = self._run_exploit_creative(
                hostname, max_duration=self._current_phase_budget("assessment_creative")
            )
            if self._is_api_down(result):
                if not self._wait_for_api(hostname):
                    return
            self._extract_structured_data(ts, result)
            ts.finish_phase("assessment_creative", "APPROVED")

        if self._get_subdomain_category(hostname) == CATEGORY_C:
            self._batch_mark_dead(hostname)
            return

        # ===================================================================
        # PHASE 6: ASSESSMENT OVERSEER (GATE)
        # ===================================================================
        console.print(Panel(f"[7/11] ASSESSMENT OVERSEER: {hostname}", border_style="yellow", width=60))
        if not self._time_check(f"exploit-overseer on {hostname}"):
            ts.finish_phase("assessment_overseer", "SKIPPED")
        else:
            ts.start_phase("assessment_overseer")
            result = self._run_exploit_oversee(
                hostname, max_duration=self._current_phase_budget("assessment_overseer")
            )
            verdict = self._parse_overseer_verdict(result)
            ts.finish_phase("assessment_overseer", verdict)

            if verdict == "REWORK_REQUIRED" and self._time_remaining() > 300:
                # Do NOT rework on dead/gated hosts — it's a waste
                cat = self._get_subdomain_category(hostname)
                if cat in (CATEGORY_C, CATEGORY_D, CATEGORY_E):
                    console.print(f"  [dim]REWORK skipped — {hostname} is Category {cat} (dead/gated/redirect)[/dim]")
                elif not self._has_dynamic_surface(hostname):
                    console.print(f"  [dim]REWORK skipped — {hostname} has no dynamic surface[/dim]")
                else:
                    console.print(f"  [yellow bold]ASSESSMENT OVERSEER: REWORK — re-running exploit[/yellow bold]")
                    self._run_exploit_phase(
                        hostname,
                        max_duration=self._current_phase_budget("security_assessment", 0.35),
                    )
            elif verdict == "HUMAN_REVIEW_REQUIRED":
                ts.request_human_review({
                    "feature": "assessment",
                    "reason": "Assessment overseer flagged for human review",
                    "completed_work": "Assessment phases completed",
                    "action_required": "Review assessment completeness",
                })
                console.print(f"  [red]HUMAN REVIEW REQUESTED for assessment on {hostname}[/red]")

        if self._get_subdomain_category(hostname) == CATEGORY_C:
            self._batch_mark_dead(hostname)
            return

        # ===================================================================
        # PHASE 7: VALIDATOR
        # ===================================================================
        console.print(Panel(f"[8/11] VALIDATOR: {hostname}", border_style="green", width=60))
        if not self._time_check(f"validator on {hostname}"):
            ts.finish_phase("validator", "SKIPPED")
        else:
            ts.start_phase("validator")
            self._run_validate_subdomain(
                hostname, max_duration=self._current_phase_budget("validator")
            )
            ts.finish_phase("validator", "APPROVED")

        # ===================================================================
        # PHASE 8: IMPACT REVIEW
        # ===================================================================
        console.print(Panel(f"[9/11] IMPACT REVIEW: {hostname}", border_style="bold red", width=60))
        if not self._time_check(f"impact-review on {hostname}"):
            ts.finish_phase("impact_review", "SKIPPED")
        else:
            ts.start_phase("impact_review")
            self._run_escalate_subdomain(
                hostname, max_duration=self._current_phase_budget("impact_review")
            )
            ts.finish_phase("impact_review", "APPROVED")

        # ===================================================================
        # PHASE 9: REPORTER (per-subdomain)
        # ===================================================================
        console.print(Panel(f"[10/11] REPORTER: {hostname}", border_style="bold green", width=60))
        ts.start_phase("reporter")
        ts.finish_phase("reporter", "APPROVED")

        # ===================================================================
        # PHASE 10: COMPLETION REVIEW
        # ===================================================================
        console.print(Panel(f"[11/11] COMPLETION REVIEW: {hostname}", border_style="bold white", width=60))
        ts.start_phase("completion_review")

        # Use CoverageMatrix.get_coverage_stats for real numbers
        cov_stats = self.coverage.get_coverage_stats(hostname=hostname)
        cov_total = cov_stats.get("total_cells", 0)
        cov_tested = cov_stats.get("tested", 0)
        cov_na = cov_stats.get("by_status", {}).get("NOT_APPLICABLE", 0)
        cov_blocked = cov_stats.get("by_status", {}).get("BLOCKED", 0)

        pending = cov_total - cov_tested
        if cov_total == 0:
            console.print(f"  [red]Coverage: no matrix entries for {hostname}[/red]")
        elif pending > 0:
            pct = round(cov_tested / cov_total * 100, 1)
            console.print(f"  [yellow]Coverage: {cov_tested}/{cov_total} ({pct}%), {pending} PENDING, {cov_blocked} BLOCKED, {cov_na} N/A[/yellow]")
        else:
            console.print(f"  [green]Coverage: {cov_tested}/{cov_total} tested (100%)[/green]")

        if ts.has_pending_human_reviews():
            console.print(f"  [red]WARNING: Pending human reviews on {hostname}[/red]")

        self._finish_completion_review(ts, hostname)

    def _finish_completion_review(
        self, ts, hostname: str, label: str = "", require_coverage: bool = True
    ) -> bool:
        """Only approve completion when every applicable phase actually passed.

        A phase skipped for budget reasons must not make the host look complete:
        the resume path skips hosts whose completion_review is PASSED.
        """
        required = (
            "initialization", "recon", "recon_creative", "recon_overseer",
            "security_assessment", "assessment_creative", "assessment_overseer",
            "validator", "impact_review", "reporter",
        )
        incomplete = [
            name for name in required
            if ts.get_phase_status(name) not in ("PASSED", "NOT_APPLICABLE")
        ]
        blockers = []
        if incomplete:
            blockers.append("phases: " + ", ".join(incomplete))
        if require_coverage:
            stats = self.coverage.get_coverage_stats(hostname=hostname)
            by_status = stats.get("by_status", {})
            unresolved = sum(
                by_status.get(name, 0)
                for name in (
                    "PENDING", "IN_PROGRESS", "POTENTIAL_FINDING",
                    "HUMAN_REVIEW_REQUIRED",
                )
            )
            if stats.get("total_cells", 0) == 0:
                blockers.append("no host-local coverage cells")
            elif unresolved:
                blockers.append(f"{unresolved} unresolved coverage cells")
        if ts.has_pending_human_reviews():
            blockers.append("pending human reviews")
        if blockers:
            ts.finish_phase("completion_review", "INCOMPLETE")
            console.print(
                f"  [yellow]{hostname} — INCOMPLETE (will retry on resume): "
                f"{'; '.join(blockers)}[/yellow]"
            )
            return False
        ts.finish_phase("completion_review", "APPROVED")
        console.print(
            f"  [green]{hostname} — ALL 11 PHASES COMPLETE"
            f"{' (' + label + ')' if label else ''}[/green]"
        )
        return True

    def _run_category_c_recon(self, hostname: str):
        """Minimal assessment for Category C (404/5xx/blank) hosts.

        Methodology says these still get waymore, Google dorks, and CVE checks.
        """
        ts = self._get_target_state(hostname)
        ts.start_phase("recon")

        phase_id = "wc_catc_%s" % hostname.replace(".", "_")
        phase_metrics = self.metrics.start_phase(phase_id)

        budget = max(1, min(120, self._time_remaining()))
        task = (
            f"This host ({hostname}) returned a 404/5xx/blank page. "
            f"It is NOT dead — there may be hidden endpoints.\n\n"
            f"IMPORTANT: You MUST stay on {hostname} ONLY. Do NOT visit or test any other subdomain.\n"
            f"You have 2 minutes max. Be fast and focused.\n\n"
            f"Run these checks (DO NOT skip any):\n"
            f"1. Check domain-level waymore results: grep '{hostname}' waymore_domain.txt (do NOT re-run waymore per subdomain)\n"
            f"2. Google dorks: site:{hostname} inurl:api OR inurl:admin OR inurl:login OR inurl:config OR intitle:index.of\n"
            f"3. Check for CVEs on any technology identified in HTTP headers\n"
            f"4. Try common paths: /api, /admin, /login, /graphql, /swagger, /.env, /.git\n"
            f"5. Check if any waymore URLs return 200\n\n"
            f"Save ALL discovered endpoints to endpoints.json.\n"
            f"If you find ANY live endpoint, write notes with what you found.\n"
            f"If nothing at all, write notes saying this host is confirmed dead."
        )

        try:
            tools = get_phase_tools("recon2", self.config, self.engagement_dir,
                                    hostname)
            engine = AgentEngine(
                api_key=self.config.deepseek.api_key,
                base_url=self.config.deepseek.base_url,
                model=self.config.deepseek.model,
                max_duration_seconds=budget,
                phase_metrics=phase_metrics,
                recon_mode=True,
                single_host_mode=True,
            )
            engine.register_tools(tools)

            context = self._build_phase_context(hostname, "recon")
            result = engine.run(self.system_prompt, task, context=context)
            self._write_phase_notes(hostname, "category_c_recon", result.output)
            self._notify_findings("category_c_recon", result)
        except Exception as e:
            console.print(f"  [red]Category C recon failed: {e}[/red]")

        self.metrics.finish_phase(phase_id)
        ts.finish_phase("recon", "APPROVED")

    def _parse_overseer_verdict(self, result: AgentResult) -> str:
        """Extract APPROVED/REWORK_REQUIRED/BLOCKED/HUMAN_REVIEW_REQUIRED from overseer output."""
        output = result.output.upper()
        for verdict in OVERSEER_VERDICTS:
            if verdict in output:
                return verdict
        for note in result.notes:
            text = str(note).upper()
            for verdict in OVERSEER_VERDICTS:
                if verdict in text:
                    return verdict
        return "APPROVED"

    def _extract_structured_data(self, ts: TargetState, result: AgentResult):
        """Extract structured data from agent result into per-target state."""
        for ep in getattr(result, 'new_endpoints', []):
            ts.add_endpoint({"url": ep, "discovery_source": "agent"})
        for js in getattr(result, 'new_js_files', []):
            ts.add_javascript({"url": js, "source": "agent"})
        for tech in getattr(result, 'technologies_found', []):
            existing = ts.read_technology()
            if tech not in existing:
                ts.update_technology(existing + f"\n- {tech}")
        technologies = list(getattr(result, 'technologies_found', []))
        if technologies:
            self._sync_subdomain_inventory(ts.hostname, tech_stack=technologies)
        for blocker in getattr(result, 'blockers', []):
            ts.add_lead(f"BLOCKER: {blocker}", priority="high")

    def _build_phase_context(self, hostname: str, phase: str) -> str:
        """Build structured context for agent handoff."""
        ts = self._get_target_state(hostname)
        return ts.get_context_for_handoff()

    def _has_dynamic_surface(self, hostname: str) -> bool:
        """Check if recon found any dynamic attack surface worth exploiting."""
        sub_dir = Path(self.engagement_dir) / "work" / "subdomains" / hostname
        ep_path = sub_dir / "endpoints.json"
        if ep_path.exists():
            try:
                data = json.loads(ep_path.read_text())
                endpoints = data.get("endpoints", data.get("paths", []))
                if isinstance(endpoints, list):
                    for ep in endpoints:
                        if isinstance(ep, dict):
                            status = ep.get("status", ep.get("status_code", 0))
                            if isinstance(status, str):
                                try:
                                    status = int(status)
                                except (ValueError, TypeError):
                                    status = 0
                            if status == 200 and ep.get("params"):
                                return True
                            path = ep.get("path", ep.get("url", ""))
                            if any(kw in path.lower() for kw in [
                                "/api", "/graphql", "/rest", "/v1", "/v2",
                                "/auth", "/login", "/admin", "/dashboard",
                            ]):
                                if status not in (403, 404):
                                    return True
                elif isinstance(endpoints, dict):
                    if len(endpoints) > 0:
                        return True
            except (json.JSONDecodeError, ValueError):
                pass
        notes_path = sub_dir / "notes.md"
        if notes_path.exists():
            notes = notes_path.read_text().lower()
            if any(kw in notes for kw in [
                "api endpoint", "login form", "registration",
                "graphql", "swagger", "dynamic content",
                "parameters accepted", "reflects input",
            ]):
                return True
        return False

    def _detect_dead_host(self, hostname: str) -> bool:
        """Probe 4 diverse paths. Detect dead/archived/API-gated hosts.

        Returns True when:
        - All probes return identical status+body (original check)
        - All probes return 410 Gone (archived/suspended)
        - All probes return 400/401 with API-key-gate phrases
        - All non-error probes are 4xx/5xx with identical body shape
        """
        from hackbot.tools.burp import BurpMCPClient
        try:
            client = BurpMCPClient(self.config.burp)
        except Exception:
            return False

        probe_paths = ["/", "/api", "/health", "/nonexistent-" + hostname.split(".")[0]]
        fingerprints = []  # type: List[tuple]
        raw_statuses = []  # type: List[int]
        raw_bodies = []  # type: List[str]
        full_heads = []  # type: List[str]
        for path in probe_paths:
            try:
                raw = "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n" % (path, hostname)
                resp = client.send_http1(hostname, 443, True, raw)
                # send_http1 returns {"result": "<raw HTTP response text>"}; fall back to str() if shape differs.
                if isinstance(resp, dict):
                    resp_body = resp.get("result", "") or ""
                    if not isinstance(resp_body, str):
                        resp_body = str(resp_body)
                else:
                    resp_body = str(resp)
                sc_match = re.search(r'HTTP/\d[\.\d]*\s+(\d+)', resp_body)
                sc = sc_match.group(1) if sc_match else "0"
                # Fingerprint tail — used for identity comparison (closing tags are stable across paths).
                body_tail = resp_body[-200:] if len(resp_body) > 200 else resp_body
                # Body head — used for SPA/doctype marker matching (markers live near the start).
                body_head = resp_body[:1500].lower() if len(resp_body) > 1500 else resp_body.lower()
                fingerprints.append((sc, body_tail.strip()))
                try:
                    raw_statuses.append(int(sc))
                except ValueError:
                    raw_statuses.append(0)
                raw_bodies.append(body_tail.strip().lower())
                full_heads.append(body_head)
            except Exception:
                fingerprints.append(("err", ""))
                raw_statuses.append(0)
                raw_bodies.append("")
                full_heads.append("")

        if len(fingerprints) < 3:
            return False
        if all(fp[0] in ("0", "err") for fp in fingerprints):
            return False

        # Check 1: all identical (original) — but NOT for SPAs (client-side routing returns same HTML shell for all paths)
        if all(fp == fingerprints[0] for fp in fingerprints[1:]):
            status_code = fingerprints[0][0]
            # Match SPA markers against the HEAD of the body (where doctype/root div/framework refs live),
            # not the tail. The tail check was a bug — markers like <html, <!doctype, react, vue are at the START.
            body_head_lower = full_heads[0] if full_heads else ""
            is_spa = (
                status_code == "200"
                and any(marker in body_head_lower for marker in (
                    "<html", "<!doctype", "<div id=\"root\"", "<div id=\"app\"",
                    "bundle.js", "chunk.js", "__next", "nuxt", "vite",
                    "react", "angular", "vue", "<script",
                ))
            )
            if is_spa:
                console.print(f"  [cyan]SPA DETECTED: {hostname} — identical responses are client-side routing, NOT dead[/cyan]")
                return False
            console.print(f"  [yellow bold]DEAD HOST: {hostname} — all probes identical (status {status_code})[/yellow bold]")
            return True

        # Check 2: all 410 Gone (archived/suspended)
        non_err = [s for s in raw_statuses if s > 0]
        if non_err and all(s == 410 for s in non_err):
            console.print(f"  [yellow bold]DEAD HOST: {hostname} — all probes 410 (archived/suspended)[/yellow bold]")
            return True

        # Check 3: API-key-gated — all 400/401 with gate phrases
        api_gate_phrases = ("missing key", "api key required", "unauthorized",
                            "invalid api key", "token required", "authentication required",
                            "api-key", "apikey")
        if non_err and all(s in (400, 401, 403) for s in non_err):
            gate_match = sum(
                1 for b in raw_bodies if b and any(p in b for p in api_gate_phrases)
            )
            if gate_match >= 2:
                console.print(f"  [yellow bold]DEAD HOST: {hostname} — API-key-gated ({gate_match}/{len(non_err)} probes match gate pattern)[/yellow bold]")
                return True

        # Check 4: all non-error probes are 4xx/5xx (no 2xx/3xx at all)
        if non_err and all(s >= 400 for s in non_err):
            unique_bodies = set(b[:50] for b in raw_bodies if b)
            if len(unique_bodies) <= 2:
                console.print(f"  [yellow bold]DEAD HOST: {hostname} — all probes 4xx/5xx with {len(unique_bodies)} unique response(s)[/yellow bold]")
                return True

        return False

    def _group_subdomains(self, live_subs: List[dict]) -> List[List[dict]]:
        """Group subdomains into chunks of 3-5 by similarity.
        Order: real named apps first, UUID/hex garbage last."""
        MAX_GROUP = 5

        groups = {}  # type: Dict[str, List[dict]]

        for sub in live_subs:
            host = sub.get("host", "")
            cat = sub.get("category", _classify_from_httpx(sub))

            if cat == CATEGORY_D:
                key = "redirect"
            else:
                parts = host.split(".")
                if len(parts) >= 3:
                    key = ".".join(parts[-3:])
                else:
                    key = host

            if key not in groups:
                groups[key] = []
            groups[key].append(sub)

        def _group_sort_key(group_subs):
            """Sort groups: real named apps first (priority 0), redirects (1), UUID/hex garbage last (2)."""
            first_host = group_subs[0].get("host", "")
            first_cat = group_subs[0].get("category", "A")
            first_sc = group_subs[0].get("status_code", 0)

            if first_cat == CATEGORY_D:
                return (1, first_host)

            if self._UUID_PATTERN.match(first_host) or self._HEX_GARBAGE_PATTERN.match(first_host):
                return (2, first_host)

            if first_sc == 200:
                return (0, first_host)
            if first_sc in (301, 302, 303):
                return (0, first_host)

            return (0, first_host)

        result = []  # type: List[List[dict]]
        for key, subs in groups.items():
            while len(subs) > MAX_GROUP:
                result.append(subs[:MAX_GROUP])
                subs = subs[MAX_GROUP:]
            if subs:
                result.append(subs)

        result.sort(key=_group_sort_key)

        return result

    def _create_accounts(self, hostname: str):
        console.print(f"  [cyan]Creating accounts on {hostname}...[/cyan]")

        phase_id = f"wc_access_{hostname.replace('.', '_')}"
        PHASE_TOOL_MAP[phase_id] = TOOL_PROFILES["access"]
        phase_metrics = self.metrics.start_phase(phase_id)

        engine = AgentEngine(
            api_key=self.config.deepseek.api_key,
            base_url=self.config.deepseek.base_url,
            model=self.config.deepseek.model,
            max_iterations=0,
            iteration_delay=1.0,
            max_token_budget=self._PHASE_TOKEN_BUDGET,
            phase_metrics=phase_metrics,
            max_duration_seconds=self._phase_duration(600),
        )

        tools = get_phase_tools(phase_id, self.config, self.engagement_dir, hostname)
        tools.extend(self._get_notes_tools(hostname))
        engine.register_tools(tools)

        task = (
            "## !! MANDATORY: call create_temp_email BEFORE filling any email field !!\n"
            "NEVER type example.com or any invented email. Only use create_temp_email output.\n\n"
            f"Create test accounts on {hostname} using THE BROWSER (not curl):\n"
            "\n## Step 0: Get Real Email Addresses (DO THIS FIRST)\n"
            "1. create_temp_email(label='attacker') — returns a real email. SAVE IT.\n"
            "2. create_temp_email(label='victim') — returns a second real email. SAVE IT.\n"
            "\n## Account A (attacker)\n"
            "3. browser_navigate to the signup/register page\n"
            "4. browser_fill the email field with THE EXACT ADDRESS from step 1\n"
            "5. Complete signup, verify email if needed via check_inbox(label='attacker')\n"
            "6. Login, dump cookies/tokens to work/subdomains/"
            f"{hostname}/auth-a.json\n"
            "\n## Account B (victim)\n"
            "7. Repeat signup with THE EXACT ADDRESS from step 2\n"
            "8. Dump to work/subdomains/"
            f"{hostname}/auth-b.json\n"
            "\n## Checks\n"
            "9. CHECK: does the cookie/token scope extend to the parent domain "
            f"({self.target})? This is a critical cross-domain finding.\n"
            "10. Note auth mechanism: cookie/JWT/session/API key\n"
            "NEVER type example.com or any invented email. Only use create_temp_email output.\n"
            f"Target: {hostname}"
        )
        context = _build_context(self.engagement_dir, hostname, self.phase_outputs, "")

        result = engine.run(self.system_prompt, task, context)
        self.metrics.finish_phase(phase_id)
        self._save_phase_output(f"access_{hostname}", result.output)
        self._notify_findings(f"access_{hostname}", result)

    # -------------------------------------------------------------------
    # Note-making agent — runs after every phase to summarize
    # -------------------------------------------------------------------

    def _write_phase_notes(self, hostname: str, phase_name: str, phase_output: str):
        """Run a small agent to write structured notes after each phase."""
        console.print(f"  [dim]Writing notes for {phase_name} on {hostname}...[/dim]")

        notes_dir = Path(self.engagement_dir) / "work" / "subdomains" / hostname
        notes_dir.mkdir(parents=True, exist_ok=True)
        notes_path = notes_dir / "notes.md"

        header = f"\n\n## {phase_name} — {time.strftime('%Y-%m-%d %H:%M')}\n"
        summary_lines = []  # type: List[str]

        output_lines = phase_output.strip().split("\n") if phase_output else []
        for line in output_lines[-50:]:
            line_lower = line.lower()
            if any(kw in line_lower for kw in [
                "found", "endpoint", "vuln", "auth", "cookie", "token",
                "redirect", "error", "tech", "server", "api", "js",
                "finding", "lead", "secret", "key", "injection",
                "bypass", "disclosure", "xss", "sqli", "ssrf",
            ]):
                summary_lines.append(f"- {line.strip()[:200]}")

        if not summary_lines:
            summary_lines.append("- Phase completed, no notable output lines captured")

        content = header + "\n".join(summary_lines[:30]) + "\n"

        existing = notes_path.read_text() if notes_path.exists() else ""
        notes_path.write_text(existing + content)

    # -------------------------------------------------------------------
    # Recon completeness check + gap-fill
    # -------------------------------------------------------------------

    def _check_recon_completeness(self, hostname: str) -> List[str]:
        """Check if critical recon deliverables exist. Returns list of gap names."""
        refreshed = self._get_subdomain_category(hostname)
        if refreshed == CATEGORY_C:
            return []

        sub_dir = Path(self.engagement_dir) / "work" / "subdomains" / hostname
        gaps = []  # type: List[str]

        # Check JS chunks downloaded
        js_dir = sub_dir / "js" / "chunks"
        main_js = list((sub_dir / "js").glob("main*.js")) if (sub_dir / "js").exists() else []
        if main_js and (not js_dir.exists() or len(list(js_dir.glob("*.js"))) < 3):
            gaps.append("js_chunks")

        # Check waymore ran (skip if tool is known-broken)
        if not self._is_tool_broken("waymore"):
            waymore_dir = sub_dir / "waymore"
            waymore_files = list(sub_dir.glob("*waymore*"))
            if not waymore_dir.exists() and not waymore_files:
                gaps.append("waymore")

        # Check katana ran
        katana_files = list(sub_dir.glob("*katana*"))
        if not katana_files:
            gaps.append("katana")

        # Check endpoints.json exists
        ep_file = sub_dir / "endpoints.json"
        if not ep_file.exists():
            gaps.append("endpoints")

        return gaps

    def _run_recon_gap_fill(self, hostname: str, gaps: List[str], max_duration: int = 300):
        """Run a targeted recon pass to fill specific gaps."""
        console.print(f"  [cyan]RECON GAP-FILL on {hostname}: {', '.join(gaps)}...[/cyan]")

        phase_id = f"wc_recon_gapfill_{hostname.replace('.', '_')}"
        PHASE_TOOL_MAP[phase_id] = TOOL_PROFILES["recon2"]
        phase_metrics = self.metrics.start_phase(phase_id)

        engine = AgentEngine(
            api_key=self.config.deepseek.api_key,
            base_url=self.config.deepseek.base_url,
            model=self.config.deepseek.model,
            max_iterations=0,
            iteration_delay=1.0,
            max_token_budget=0,
            phase_metrics=phase_metrics,
            max_duration_seconds=max(1, min(300, max_duration)),
            skip_quick_wins=True,
            recon_mode=True,
            single_host_mode=True,
        )

        tools = get_phase_tools(phase_id, self.config, self.engagement_dir, hostname)
        tools.extend(self._get_notes_tools(hostname))
        tools.extend(self._get_subdomain_tools())
        engine.register_tools(tools)

        sub_dir = Path(self.engagement_dir) / "work" / "subdomains" / hostname

        gap_instructions = []  # type: List[str]
        if "js_chunks" in gaps:
            gap_instructions.append(
                "JS CHUNKS NOT DOWNLOADED: main.js exists but webpack chunks were never fetched. "
                "Parse main.js for the chunk map (__webpack_require__.u), download ALL chunks, "
                "and grep them for: API endpoints, secrets, auth config, route tables, hardcoded URLs."
            )
        if "waymore" in gaps:
            gap_instructions.append(
                "WAYMORE NOT RUN: Run waymore on the domain to discover historical URLs, "
                "JS files, and endpoints from web archives. Command: "
                f"http_proxy='' https_proxy='' waymore -i {hostname} -mode U -oU "
                f"{sub_dir}/waymore_urls.txt"
            )
        if "katana" in gaps:
            gap_instructions.append(
                "KATANA NOT RUN: Run katana to crawl and discover endpoints. Command: "
                f"http_proxy='' https_proxy='' katana -u https://{hostname} -d 3 -jc "
                f"-o {sub_dir}/katana_urls.txt"
            )
        if "endpoints" in gaps:
            gap_instructions.append(
                "ENDPOINTS.JSON MISSING: Compile all discovered endpoints (from JS analysis, "
                "waymore, katana, browser crawling) into endpoints.json at: "
                f"{sub_dir}/endpoints.json"
            )

        task = (
            f"## RECON GAP-FILL for {hostname}\n\n"
            f"STRICT SCOPE: Run ONLY the specific gap-fill commands below. "
            f"Do NOT test vulnerabilities, do NOT probe for injection, do NOT test headers. "
            f"This is RECON ONLY — run the tool, save the output, update notes, STOP.\n\n"
            + "\n\n".join(f"### GAP {i+1}: {g}" for i, g in enumerate(gap_instructions))
            + "\n\n"
            f"Work directory: {sub_dir}\n"
            f"Do NOT skip any gap. Complete each one fully.\n"
            f"After filling gaps, update notes with what you found. Then STOP.\n"
            f"Do NOT test for XSS, SQLi, SSTI, cache poisoning, host headers, or ANY vulnerabilities.\n"
        )
        context = _build_context(self.engagement_dir, hostname, self.phase_outputs, "")

        result = engine.run(self.system_prompt, task, context)
        self.metrics.finish_phase(phase_id)
        self._save_phase_output(f"recon_gapfill_{hostname}", result.output)
        self._write_phase_notes(hostname, "RECON GAP-FILL", result.output)

    # -------------------------------------------------------------------
    # Phase runners: recon-2, oversee, creative, exploit, escalator
    # -------------------------------------------------------------------

    def _is_api_down(self, result: AgentResult) -> bool:
        """Check if an AgentResult indicates the API is unreachable."""
        if not result.success and result.iterations <= 1:
            out = result.output.lower()
            if "connection" in out or "unreachable" in out or "api error" in out:
                return True
        return False

    def _wait_for_api(self, hostname: str) -> bool:
        """Wait with exponential backoff until the API is reachable. Returns True if recovered."""
        import socket
        from urllib.parse import urlparse

        parsed = urlparse(self.config.deepseek.base_url)
        api_host = parsed.hostname or "api.deepseek.com"
        api_port = parsed.port or 443

        for attempt in range(1, 11):
            backoff = min(30 * (2 ** (attempt - 1)), 300)
            remaining = float(self._time_remaining())
            if self._active_host_deadline is not None:
                remaining = min(
                    remaining - self._POST_PROCESS_RESERVE,
                    self._active_host_deadline - time.monotonic(),
                )
            if remaining <= 0:
                console.print(
                    f"  [yellow]API still down and phase budget is exhausted — skipping {hostname}[/yellow]"
                )
                return False
            wait_seconds = min(float(backoff), remaining)
            console.print(
                f"  [red bold]API DOWN — attempt {attempt}/10, waiting "
                f"{wait_seconds:.0f}s before retry...[/red bold]"
            )
            time.sleep(wait_seconds)
            if wait_seconds < backoff:
                return False
            try:
                probe_remaining = float(self._time_remaining())
                if self._active_host_deadline is not None:
                    probe_remaining = min(
                        probe_remaining - self._POST_PROCESS_RESERVE,
                        self._active_host_deadline - time.monotonic(),
                    )
                if probe_remaining <= 0:
                    return False
                sock = socket.create_connection(
                    (api_host, api_port), timeout=max(0.1, min(10.0, probe_remaining))
                )
                sock.close()
                console.print(f"  [green]API connection restored after {attempt} attempts[/green]")
                return True
            except (socket.timeout, socket.error, OSError):
                continue
        console.print(f"  [red bold]API still unreachable after 10 attempts — skipping {hostname}[/red bold]")
        return False

    def _run_recon2_auth(self, hostname: str, skip_quick_wins: bool = False,
                         task_override: str = "",
                         response_type: str = RESPONSE_TYPE_AUTH,
                         max_duration: int = 0):
        """Deep recon for a subdomain. Template chosen by response_type."""
        console.print(f"  [cyan]RECON-2 ({response_type}) on {hostname}...[/cyan]")

        phase_id = f"wc_recon2_{hostname.replace('.', '_')}"
        PHASE_TOOL_MAP[phase_id] = TOOL_PROFILES["recon2"]
        phase_metrics = self.metrics.start_phase(phase_id)

        system_prompt = self.system_prompt
        skill_content = self.skill_loader.load_single("javascript-analysis")
        if skill_content:
            if len(skill_content) > 15000:
                skill_content = skill_content[:15000] + "\n[...truncated]"
            system_prompt += f"\n\n---\n\n# Skill: javascript-analysis\n\n{skill_content}"

        auth_bypass_skill = self.skill_loader.load_single("authentication-bypass")
        if auth_bypass_skill:
            if len(auth_bypass_skill) > 10000:
                auth_bypass_skill = auth_bypass_skill[:10000] + "\n[...truncated]"
            system_prompt += f"\n\n---\n\n# Skill: authentication-bypass\n\n{auth_bypass_skill}"

        engine = AgentEngine(
            api_key=self.config.deepseek.api_key,
            base_url=self.config.deepseek.base_url,
            model=self.config.deepseek.model,
            max_iterations=0,
            iteration_delay=1.0,
            max_token_budget=self._PHASE_TOKEN_BUDGET,
            phase_metrics=phase_metrics,
            max_duration_seconds=self._resolve_phase_duration(max_duration),
            recon_mode=True,
            skip_quick_wins=skip_quick_wins,
            single_host_mode=True,
        )

        tools = get_phase_tools(phase_id, self.config, self.engagement_dir, hostname)
        tools.extend(self._get_notes_tools(hostname))
        tools.extend(self._get_subdomain_tools())
        engine.register_tools(tools)

        findings = self.evidence.list_all()
        findings_summary = ""
        if findings.get("count", 0) > 0:
            findings_summary = json.dumps(findings.get("findings", []), indent=2, default=str)

        if task_override:
            task = task_override
        elif response_type == RESPONSE_TYPE_4XX_5XX:
            task = _task_recon2_error_page(hostname, self.target)
        elif response_type == RESPONSE_TYPE_3XX:
            task = _task_recon2_redirect(hostname, self.target)
        else:
            task = _task_recon2_auth(hostname, self.target)
        context = _build_context(self.engagement_dir, hostname, self.phase_outputs, findings_summary)

        result = engine.run(system_prompt, task, context)
        self.metrics.finish_phase(phase_id)
        self._save_phase_output(f"recon2_{hostname}", result.output)
        self._notify_findings(phase_id, result)
        self._write_phase_notes(hostname, "RECON-2 + AUTH", result.output)
        self._check_waymore_result(hostname)
        self._auto_fetch_burp_history(hostname)
        return result

    def _auto_fetch_burp_history(self, hostname: str):
        """Mechanically fetch Burp proxy history for this host after recon-2."""
        sub_dir = Path(self.engagement_dir) / "work" / "subdomains" / hostname
        burp_urls_file = sub_dir / "burp_urls.txt"
        if burp_urls_file.exists() and burp_urls_file.stat().st_size > 50:
            return

        try:
            from hackbot.tools.burp import BurpMCPClient
            burp = BurpMCPClient()
            result = burp.search_history(hostname)
            if not result or isinstance(result, dict) and result.get("error"):
                return

            urls = set()  # type: set
            entries = result if isinstance(result, list) else result.get("entries", [])
            for entry in entries:
                url = ""
                if isinstance(entry, dict):
                    url = entry.get("url", entry.get("path", ""))
                elif isinstance(entry, str):
                    url = entry
                if url:
                    urls.add(url)

            if urls:
                sub_dir.mkdir(parents=True, exist_ok=True)
                burp_urls_file.write_text("\n".join(sorted(urls)))
                console.print(
                    f"  [dim]Auto-fetched {len(urls)} URLs from Burp history for {hostname}[/dim]"
                )
        except Exception:
            pass

    def _check_waymore_result(self, hostname: str):
        sub_dir = Path(self.engagement_dir) / "work" / "subdomains" / hostname
        waymore_files = list(sub_dir.glob("*waymore*"))
        has_urls = False
        for wf in waymore_files:
            if wf.stat().st_size > 10:
                has_urls = True
                break
        if not has_urls and not self._is_tool_broken("waymore"):
            self._record_tool_failure(
                "waymore",
                "Returned 0 URLs (no API keys configured or CDX unavailable)"
            )

    def _run_recon_oversee(self, hostname: str, max_duration: int = 0):
        """Review recon quality, generate leads."""
        console.print(f"  [cyan]RECON OVERSEE on {hostname}...[/cyan]")

        # Quick-exit for dead/minimal hosts — cap overseer budget
        cat = self._get_subdomain_category(hostname)
        has_surface = self._has_dynamic_surface(hostname)
        overseer_budget = self._PHASE_TOKEN_BUDGET
        overseer_duration = self._resolve_phase_duration(max_duration)
        if cat in (CATEGORY_C, CATEGORY_D) or not has_surface:
            overseer_budget = min(100000, overseer_budget)
            overseer_duration = min(300, overseer_duration)
            console.print(f"  [dim]Minimal surface — capped overseer to 100k tokens / 5 min[/dim]")

        phase_id = f"wc_oversee_{hostname.replace('.', '_')}"
        PHASE_TOOL_MAP[phase_id] = TOOL_PROFILES["oversee"]
        phase_metrics = self.metrics.start_phase(phase_id)

        engine = AgentEngine(
            api_key=self.config.deepseek.api_key,
            base_url=self.config.deepseek.base_url,
            model=self.config.deepseek.model,
            max_iterations=0,
            iteration_delay=1.0,
            max_token_budget=overseer_budget,
            phase_metrics=phase_metrics,
            max_duration_seconds=overseer_duration,
            skip_quick_wins=True,
            recon_mode=True,
            single_host_mode=True,
        )

        tools = get_phase_tools(phase_id, self.config, self.engagement_dir, hostname)
        tools.extend(self._get_notes_tools(hostname))
        engine.register_tools(tools)

        overseer_task = _task_recon_oversee(hostname)
        overseer_task += (
            "\n\nYou are the RECON OVERSEER — a quality gate.\n"
            "After reviewing, state your verdict as one of:\n"
            "- APPROVED: recon is complete, proceed to exploitation\n"
            "- REWORK_REQUIRED: critical gaps found, recon must re-run\n"
            "- BLOCKED: cannot proceed (e.g. auth wall with no credentials)\n"
            "- HUMAN_REVIEW_REQUIRED: needs human judgment\n\n"
            "State your verdict clearly: VERDICT: <one of the above>"
        )
        context = _build_context(self.engagement_dir, hostname, self.phase_outputs, "")

        result = engine.run(self.system_prompt, overseer_task, context)
        self.metrics.finish_phase(phase_id)
        self._save_phase_output(f"oversee_{hostname}", result.output)
        self._write_phase_notes(hostname, "RECON OVERSEE", result.output)
        return result

    def _run_recon_creative(self, hostname: str, max_duration: int = 0):
        """Deep interactive crawl, authenticated katana, build JS file list."""
        console.print(f"  [cyan]RECON CREATIVE on {hostname}...[/cyan]")

        phase_id = f"wc_creative_{hostname.replace('.', '_')}"
        PHASE_TOOL_MAP[phase_id] = TOOL_PROFILES["recon_creative"]
        phase_metrics = self.metrics.start_phase(phase_id)

        engine = AgentEngine(
            api_key=self.config.deepseek.api_key,
            base_url=self.config.deepseek.base_url,
            model=self.config.deepseek.model,
            max_iterations=0,
            iteration_delay=1.0,
            max_token_budget=self._PHASE_TOKEN_BUDGET,
            phase_metrics=phase_metrics,
            max_duration_seconds=self._resolve_phase_duration(max_duration),
            skip_quick_wins=True,
            recon_mode=True,
            single_host_mode=True,
        )

        tools = get_phase_tools(phase_id, self.config, self.engagement_dir, hostname)
        tools.extend(self._get_notes_tools(hostname))
        engine.register_tools(tools)

        task = _task_recon_creative(hostname)
        context = _build_context(self.engagement_dir, hostname, self.phase_outputs, "")

        result = engine.run(self.system_prompt, task, context)
        self.metrics.finish_phase(phase_id)
        self._save_phase_output(f"creative_{hostname}", result.output)
        self._write_phase_notes(hostname, "RECON CREATIVE", result.output)
        return result

    def _filter_applicable_vulns(self, hostname: str, sub_info: dict) -> List[dict]:
        """Analyze target surface and return only applicable vulns, prioritized."""
        notes_path = Path(self.engagement_dir) / "work" / "subdomains" / hostname / "notes.md"
        notes = notes_path.read_text() if notes_path.exists() else ""
        notes_lower = notes.lower()

        # Fast-exit: if host is API-key-gated or confirmed dead, skip ALL vulns
        api_gate_phrases = ("missing key", "api key required", "api-key-gated",
                            "api-key gate", "x-api-key", "token required")
        dead_phrases = ("archived", "suspended", "410 gone", "host confirmed dead",
                        "all probes return identical")
        if any(p in notes_lower for p in api_gate_phrases):
            sc = sub_info.get("status_code", 0)
            if isinstance(sc, str):
                try:
                    sc = int(sc)
                except (ValueError, TypeError):
                    sc = 0
            if sc in (0, 400, 401, 403):
                console.print(f"  [yellow bold]API-KEY-GATED HOST — skipping ALL vulns[/yellow bold]")
                for vuln in VULN_CHECKLIST:
                    self.coverage.mark_na(hostname, vuln["id"], "Host is API-key-gated — no testable surface")
                return []
        if any(p in notes_lower for p in dead_phrases):
            console.print(f"  [yellow bold]DEAD/ARCHIVED HOST — skipping ALL vulns[/yellow bold]")
            for vuln in VULN_CHECKLIST:
                self.coverage.mark_na(hostname, vuln["id"], "Host is dead/archived — no testable surface")
            return []

        tech = set()  # type: Set[str]
        for t in sub_info.get("tech", sub_info.get("tech_stack", [])):
            tech.add(t.lower())
        tech_str = " ".join(tech)

        has_php = "php" in tech_str or "wordpress" in notes_lower or "laravel" in notes_lower or "X-Powered-By: PHP" in notes
        has_java = "java" in tech_str or "spring" in notes_lower or "tomcat" in notes_lower
        has_dotnet = ".net" in tech_str or "asp.net" in notes_lower or "iis" in notes_lower
        has_python = "python" in tech_str or "django" in notes_lower or "flask" in notes_lower
        has_node = "node" in tech_str or "express" in notes_lower or "next.js" in notes_lower
        has_api = "/api/" in notes or "/wp-json/" in notes or "rest" in notes_lower or "graphql" in notes_lower
        has_login = "login" in notes_lower or "sign-in" in notes_lower or "wp-login" in notes_lower
        has_upload = "upload" in notes_lower or "multipart" in notes_lower
        has_xml = "xml" in notes_lower or "soap" in notes_lower or "content-type: text/xml" in notes_lower
        has_jwt = "jwt" in notes_lower or "bearer" in notes_lower or "authorization: bearer" in notes_lower
        has_oauth = "oauth" in notes_lower or "openid" in notes_lower
        has_websocket = "websocket" in notes_lower or "ws://" in notes or "wss://" in notes
        has_cache = "cdn" in notes_lower or "cloudflare" in notes_lower or "akamai" in notes_lower or "x-cache" in notes_lower or "varnish" in notes_lower
        has_nginx = "nginx" in notes_lower
        has_403 = "403" in notes

        priority = []   # type: List[dict]  # high-value for this surface
        applicable = []  # type: List[dict]  # test but lower priority
        skipped = []    # type: List[str]   # not applicable

        for vuln in VULN_CHECKLIST:
            vid = vuln["id"]
            coverage_key = f"{hostname}:{vid}"
            if self._is_vuln_tested(coverage_key):
                continue

            # --- Skip inapplicable vulns (mark NOT_APPLICABLE in coverage) ---
            skip_reason = ""
            if vid == "jwt" and not has_jwt:
                skip_reason = "no JWT/Bearer tokens"
            elif vid == "oauth" and not has_oauth and not has_login:
                skip_reason = "no OAuth/OpenID"
            elif vid == "websocket" and not has_websocket:
                skip_reason = "no WebSocket"
            elif vid == "xxe" and not has_xml and not has_java and not has_dotnet:
                skip_reason = "no XML/SOAP surface"
            elif vid == "nosqli" and (has_php and "mongo" not in notes_lower and "nosql" not in notes_lower):
                skip_reason = "PHP/MySQL stack, no NoSQL indicators"
            if skip_reason:
                skipped.append(f"{vuln['name']} ({skip_reason})")
                self.coverage.mark_na(hostname, vid, skip_reason)
                continue
            if vid == "file_upload" and not has_upload:
                skipped.append(f"{vuln['name']} (no upload surface)")
                self.coverage.mark_na(hostname, vid, "no upload surface")
                continue

            # --- Prioritize vulns based on tech stack ---
            if vid == "sqli" and (has_php or has_java or has_dotnet or has_api):
                priority.append(vuln)
            elif vid == "ssrf" and has_api:
                priority.append(vuln)
            elif vid == "ssti" and (has_python or has_node or has_java):
                priority.append(vuln)
            elif vid == "cmdi" and (has_php or has_python):
                priority.append(vuln)
            elif vid == "path_traversal" and (has_php or has_java or has_nginx):
                priority.append(vuln)
            elif vid == "deserialization" and (has_java or has_dotnet or has_php):
                priority.append(vuln)
            elif vid in ("auth_bypass", "bac", "idor", "privesc", "broken_function_auth") and has_login:
                priority.append(vuln)
            elif vid in ("cache_poison", "cache_deception") and has_cache:
                priority.append(vuln)
            elif vid == "forbidden_bypass" and has_403:
                priority.append(vuln)
            elif vid == "smuggling" and has_nginx:
                priority.append(vuln)
            elif vid == "info_disclosure":
                priority.append(vuln)
            elif vid == "crlf":
                priority.append(vuln)
            elif vid == "business_logic" and has_api:
                priority.append(vuln)
            elif vid == "api_security" and has_api:
                priority.append(vuln)
            else:
                applicable.append(vuln)

        ordered = priority + applicable

        if skipped:
            console.print(f"  [dim]Skipped {len(skipped)} inapplicable vulns: {'; '.join(skipped)}[/dim]")
        if priority:
            console.print(f"  [cyan]Priority vulns ({len(priority)}): {', '.join(v['name'] for v in priority)}[/cyan]")

        return ordered

    def _extract_batch_leads(self, phase_output: str) -> str:
        """Extract actionable leads from a completed exploit batch for the next batch."""
        if not phase_output:
            return ""
        leads = []  # type: List[str]
        for line in phase_output.split("\n"):
            ll = line.lower()
            if any(kw in ll for kw in [
                "sqli", "sql injection", "quote break", "sleep(",
                "collaborator", "callback", "oob", "reflected",
                "deserialization", "rce", "command injection",
                "ssrf", "redirect", "open redirect", "lfi",
                "interesting", "investigate", "lead", "promising",
                "next step", "discriminator", "confirm",
                "candidate", "potential", "finding",
            ]):
                leads.append(line.strip())
        if not leads:
            return ""
        leads_text = "\n".join(leads[-30:])
        return f"## Leads from prior exploit batches\n{leads_text}"

    def _register_host_endpoints_in_coverage(self, hostname: str) -> int:
        """Register this host's discovered endpoints as host-qualified cells.

        Must run before vulnerability filtering, because mark_na() only touches
        this host's rows and the filter needs the rows to already exist.
        """
        ep_path = (
            Path(self.engagement_dir) / "work" / "subdomains" / hostname
            / "endpoints.json"
        )
        if not ep_path.exists():
            return 0
        registered = 0
        try:
            ep_data = json.loads(ep_path.read_text())
            endpoints = (
                ep_data if isinstance(ep_data, list)
                else ep_data.get("endpoints", ep_data.get("paths", []))
            )
            for ep in endpoints:
                if isinstance(ep, dict):
                    ep_str = ep.get("url", ep.get("path", ""))
                    method = ep.get("method", "GET")
                    if ep_str:
                        self.coverage.ensure_endpoint(
                            f"{method} {ep_str}", hostname=hostname
                        )
                        registered += 1
                elif isinstance(ep, str) and ep:
                    self.coverage.ensure_endpoint(f"GET {ep}", hostname=hostname)
                    registered += 1
            if registered > 0:
                self.coverage._save()
                console.print(
                    f"  [dim]Registered {registered} endpoints in coverage matrix[/dim]"
                )
        except (json.JSONDecodeError, ValueError, OSError):
            return 0
        return registered

    def _run_exploit_phase(self, hostname: str, max_duration: int = 0):
        """Test applicable endpoints for prioritized vuln classes.

        Groups vulns into batches that share ONE engine call. Each batch
        inherits a leads summary from prior batches so promising leads
        (like SQLi) are carried forward instead of lost.
        """
        sub_info = self._get_sub_info(hostname)
        self._register_host_endpoints_in_coverage(hostname)
        ordered_vulns = self._filter_applicable_vulns(hostname, sub_info)

        if not ordered_vulns:
            console.print(f"  [dim]No untested applicable vulns for {hostname}[/dim]")
            return

        console.print(f"  [cyan]EXPLOIT PHASE on {hostname} — {len(ordered_vulns)} applicable vulns[/cyan]")

        findings = self.evidence.list_all()
        findings_summary = ""
        if findings.get("count", 0) > 0:
            findings_summary = json.dumps(findings.get("findings", []), indent=2, default=str)

        # Inter-batch leads carry forward between batches
        accumulated_leads = ""

        # --- Batch vulns into groups of 5 that share one bounded phase budget ---
        BATCH_SIZE = 5
        batch_count = (len(ordered_vulns) + BATCH_SIZE - 1) // BATCH_SIZE
        phase_budget = self._resolve_phase_duration(max_duration)
        phase_budget = max(1, min(phase_budget, self._time_remaining()))
        phase_deadline = time.monotonic() + phase_budget
        for batch_start in range(0, len(ordered_vulns), BATCH_SIZE):
            batch = ordered_vulns[batch_start:batch_start + BATCH_SIZE]
            if not self._time_check(f"exploit batch on {hostname}"):
                break

            batch_index = batch_start // BATCH_SIZE
            batches_left = max(1, batch_count - batch_index)
            assessment_remaining = max(0, int(phase_deadline - time.monotonic()))
            if assessment_remaining <= 0:
                console.print(
                    f"  [yellow]Security-assessment budget exhausted on {hostname}[/yellow]"
                )
                break
            batch_duration = max(1, assessment_remaining // batches_left)

            batch_names = [v["name"] for v in batch]
            batch_ids = [v["id"] for v in batch]
            console.print(f"    [cyan]Batch {batch_start // BATCH_SIZE + 1}: {', '.join(batch_names)}[/cyan]")

            phase_id = f"wc_exploit_{hostname.replace('.', '_')}_batch{batch_start}"
            # Use gated profile (extra blocks: katana/nuclei) for minimal-surface hosts
            cat = self._get_subdomain_category(hostname)
            if cat in (CATEGORY_C, CATEGORY_D, CATEGORY_E) or not self._has_dynamic_surface(hostname):
                PHASE_TOOL_MAP[phase_id] = TOOL_PROFILES["exploit_gated"]
            else:
                PHASE_TOOL_MAP[phase_id] = TOOL_PROFILES["exploit"]
            phase_metrics = self.metrics.start_phase(phase_id)

            system_prompt = self.system_prompt
            for vuln in batch:
                skill_content = self.skill_loader.load_single(vuln["skill"])
                if skill_content:
                    if len(skill_content) > 10000:
                        skill_content = skill_content[:10000] + "\n[...truncated]"
                    system_prompt += f"\n\n---\n\n# Skill: {vuln['skill']}\n\n{skill_content}"
                self.skill_registry.record_invocation(vuln["skill"], hostname, "exploit")

            engine = AgentEngine(
                api_key=self.config.deepseek.api_key,
                base_url=self.config.deepseek.base_url,
                model=self.config.deepseek.model,
                max_iterations=0,
                min_iterations=20,
                iteration_delay=1.0,
                max_token_budget=self._PHASE_TOKEN_BUDGET,
                phase_metrics=phase_metrics,
                max_duration_seconds=batch_duration,
                skip_quick_wins=True,
                single_host_mode=True,
                disable_staleness=True,
            )

            tools = get_phase_tools(phase_id, self.config, self.engagement_dir, hostname)
            tools.extend(self._get_notes_tools(hostname))
            engine.register_tools(tools)

            task = _task_test_vuln_batch(hostname, batch)
            context = _build_context(self.engagement_dir, hostname, self.phase_outputs, findings_summary)
            if accumulated_leads:
                context += "\n\n" + accumulated_leads

            # Add budget-exhaustion save instruction to system prompt
            system_prompt += (
                "\n\n## CRITICAL: Save leads before budget exhaustion\n"
                "If you discover a promising lead (e.g. a parameter that breaks SQL queries, "
                "a reflected input, an OOB callback) but cannot fully confirm it before your "
                "budget runs out: IMMEDIATELY call create_candidate with what you have. "
                "Include the endpoint, parameter, evidence so far, and planned next steps. "
                "A partial candidate saved is infinitely better than a lost lead."
            )

            result = engine.run(system_prompt, task, context, vuln_class=",".join(batch_ids))
            self.metrics.finish_phase(phase_id)
            self._save_phase_output(f"exploit_{hostname}_batch{batch_start}", result.output)
            for vuln in batch:
                self._mark_vuln_tested(f"{hostname}:{vuln['id']}")
            self._notify_findings(phase_id, result)
            self._write_phase_notes(hostname, f"EXPLOIT: {', '.join(batch_names)}", result.output)

            # Extract leads for the next batch
            new_leads = self._extract_batch_leads(result.output)
            if new_leads:
                accumulated_leads = new_leads
                console.print(f"    [cyan]Extracted leads for next batch[/cyan]")

            if result.findings:
                console.print(f"    [green]Batch: {len(result.findings)} finding(s)![/green]")

            if self._is_api_down(result):
                console.print(f"  [red bold]API down during exploit batch — pausing[/red bold]")
                if not self._wait_for_api(hostname):
                    return

            if self._get_subdomain_category(hostname) == CATEGORY_C:
                console.print(f"  [dim]{hostname} reclassified as dead during EXPLOIT — skipping remaining[/dim]")
                self._batch_mark_dead(hostname)
                break

    def _run_exploit_creative(self, hostname: str, max_duration: int = 0):
        """Look for missed exploitation leads."""
        console.print(f"  [cyan]EXPLOIT CREATIVE on {hostname}...[/cyan]")

        phase_id = f"wc_exploit_creative_{hostname.replace('.', '_')}"
        PHASE_TOOL_MAP[phase_id] = TOOL_PROFILES["exploit_creative"]
        phase_metrics = self.metrics.start_phase(phase_id)

        engine = AgentEngine(
            api_key=self.config.deepseek.api_key,
            base_url=self.config.deepseek.base_url,
            model=self.config.deepseek.model,
            max_iterations=0,
            iteration_delay=1.0,
            max_token_budget=self._PHASE_TOKEN_BUDGET,
            phase_metrics=phase_metrics,
            max_duration_seconds=self._resolve_phase_duration(max_duration),
            skip_quick_wins=True,
            single_host_mode=True,
        )

        tools = get_phase_tools(phase_id, self.config, self.engagement_dir, hostname)
        tools.extend(self._get_notes_tools(hostname))
        engine.register_tools(tools)

        findings = self.evidence.list_all()
        findings_summary = ""
        if findings.get("count", 0) > 0:
            findings_summary = json.dumps(findings.get("findings", []), indent=2, default=str)

        task = _task_exploit_creative(hostname)
        context = _build_context(self.engagement_dir, hostname, self.phase_outputs, findings_summary)

        result = engine.run(self.system_prompt, task, context)
        self.metrics.finish_phase(phase_id)
        self._save_phase_output(f"exploit_creative_{hostname}", result.output)
        self._write_phase_notes(hostname, "EXPLOIT CREATIVE", result.output)
        return result

    def _run_exploit_oversee(self, hostname: str, max_duration: int = 0):
        """Audit exploitation thoroughness."""
        console.print(f"  [cyan]EXPLOIT OVERSEE on {hostname}...[/cyan]")

        # Cap budget for minimal-surface hosts
        cat = self._get_subdomain_category(hostname)
        has_surface = self._has_dynamic_surface(hostname)
        overseer_budget = self._PHASE_TOKEN_BUDGET
        overseer_duration = self._resolve_phase_duration(max_duration)
        if cat in (CATEGORY_C, CATEGORY_D, CATEGORY_E) or not has_surface:
            overseer_budget = min(100000, overseer_budget)
            overseer_duration = min(300, overseer_duration)
            console.print(f"  [dim]Minimal surface — capped exploit overseer to 100k tokens / 5 min[/dim]")

        phase_id = f"wc_exploit_oversee_{hostname.replace('.', '_')}"
        PHASE_TOOL_MAP[phase_id] = TOOL_PROFILES["oversee"]
        phase_metrics = self.metrics.start_phase(phase_id)

        engine = AgentEngine(
            api_key=self.config.deepseek.api_key,
            base_url=self.config.deepseek.base_url,
            model=self.config.deepseek.model,
            max_iterations=0,
            iteration_delay=1.0,
            max_token_budget=overseer_budget,
            phase_metrics=phase_metrics,
            max_duration_seconds=overseer_duration,
            skip_quick_wins=True,
            single_host_mode=True,
        )

        tools = get_phase_tools(phase_id, self.config, self.engagement_dir, hostname)
        tools.extend(self._get_notes_tools(hostname))
        engine.register_tools(tools)

        overseer_task = _task_exploit_oversee(hostname)
        overseer_task += (
            "\n\nYou are the ASSESSMENT OVERSEER — a quality gate.\n"
            "After reviewing, state your verdict as one of:\n"
            "- APPROVED: assessment is complete, proceed to validation\n"
            "- REWORK_REQUIRED: critical gaps found, assessment must re-run\n"
            "- BLOCKED: cannot proceed\n"
            "- HUMAN_REVIEW_REQUIRED: needs human judgment\n\n"
            "State your verdict clearly: VERDICT: <one of the above>"
        )
        context = _build_context(self.engagement_dir, hostname, self.phase_outputs, "")

        result = engine.run(self.system_prompt, overseer_task, context)
        self.metrics.finish_phase(phase_id)
        self._save_phase_output(f"exploit_oversee_{hostname}", result.output)
        self._write_phase_notes(hostname, "EXPLOIT OVERSEE", result.output)
        return result

    @staticmethod
    def _finding_matches_host(finding: dict, hostname: str) -> bool:
        """Findings currently store the host inside endpoint, not as a field."""
        return any(
            hostname in str(finding.get(field, ""))
            for field in ("subdomain", "host", "endpoint", "title")
        )

    def _run_validate_subdomain(self, hostname: str, max_duration: int = 0):
        """Per-subdomain validator: verify findings have real-world crit/high impact."""
        console.print(f"  [cyan]VALIDATOR on {hostname}...[/cyan]")

        # Check if there are any findings for this host before spinning up an agent
        findings = self.evidence.list_all()
        host_findings = [
            f for f in findings.get("findings", [])
            if self._finding_matches_host(f, hostname)
        ]
        if not host_findings:
            console.print(f"  [dim]No findings for {hostname} — skipping validator[/dim]")
            return

        phase_id = f"wc_validate_{hostname.replace('.', '_')}"
        PHASE_TOOL_MAP[phase_id] = TOOL_PROFILES["validate"]
        phase_metrics = self.metrics.start_phase(phase_id)

        engine = AgentEngine(
            api_key=self.config.deepseek.api_key,
            base_url=self.config.deepseek.base_url,
            model=self.config.deepseek.model,
            max_iterations=0,
            iteration_delay=1.0,
            max_token_budget=self._PHASE_TOKEN_BUDGET,
            phase_metrics=phase_metrics,
            max_duration_seconds=self._resolve_phase_duration(max_duration),
            single_host_mode=True,
            disable_staleness=True,
        )

        tools = get_phase_tools(phase_id, self.config, self.engagement_dir, hostname)
        tools.extend(self._get_notes_tools(hostname))
        engine.register_tools(tools)

        findings_summary = json.dumps(host_findings, indent=2, default=str)
        task = _task_validate_subdomain(hostname)
        context = _build_context(self.engagement_dir, hostname, self.phase_outputs, findings_summary)

        result = engine.run(self.system_prompt, task, context)
        self.metrics.finish_phase(phase_id)
        self._save_phase_output(f"validate_{hostname}", result.output)
        self._write_phase_notes(hostname, "VALIDATOR", result.output)
        return result

    def _run_escalate_subdomain(self, hostname: str, max_duration: int = 0):
        """Per-subdomain escalator: maximize impact, produce report with vuln request."""
        console.print(f"  [cyan]ESCALATOR on {hostname}...[/cyan]")

        findings = self.evidence.list_all()
        host_findings = [
            f for f in findings.get("findings", [])
            if self._finding_matches_host(f, hostname)
        ]
        if not host_findings:
            console.print(f"  [dim]No findings for {hostname} — skipping escalator[/dim]")
            return

        phase_id = f"wc_escalate_{hostname.replace('.', '_')}"
        PHASE_TOOL_MAP[phase_id] = TOOL_PROFILES["escalator"]
        phase_metrics = self.metrics.start_phase(phase_id)

        engine = AgentEngine(
            api_key=self.config.deepseek.api_key,
            base_url=self.config.deepseek.base_url,
            model=self.config.deepseek.model,
            max_iterations=0,
            iteration_delay=1.0,
            max_token_budget=self._PHASE_TOKEN_BUDGET,
            phase_metrics=phase_metrics,
            max_duration_seconds=self._resolve_phase_duration(max_duration),
            single_host_mode=True,
            disable_staleness=True,
        )

        tools = get_phase_tools(phase_id, self.config, self.engagement_dir, hostname)
        tools.extend(self._get_notes_tools(hostname))
        engine.register_tools(tools)

        findings_summary = json.dumps(host_findings, indent=2, default=str)
        task = _task_escalate_subdomain(hostname)
        context = _build_context(self.engagement_dir, hostname, self.phase_outputs, findings_summary)

        result = engine.run(self.system_prompt, task, context)
        self.metrics.finish_phase(phase_id)
        self._save_phase_output(f"escalate_{hostname}", result.output)
        self._write_phase_notes(hostname, "ESCALATOR", result.output)
        return result

    # -------------------------------------------------------------------
    # Pre-validation: submission floors + decoy check
    # -------------------------------------------------------------------

    _BROKEN_PREMISE_PATTERNS = [
        (r"(?:stolen|leaked|compromised)\s+(?:session|token|cookie)", "Impact starts from stolen session/token"),
        (r"(?:guess|brute.?force)\s+(?:a\s+)?(?:random\s+)?(?:uuid|token|id)", "Requires guessing random UUID with no way to obtain it"),
        (r"(?:only|just)\s+(?:affects?|harms?)\s+(?:own|self|same)\s+(?:account|user)", "Self-attack only — attacker harms only their own account"),
        (r"blind\s+ssrf.*(?:no|without)\s+(?:response|callback|oob)", "Blind SSRF with no response or OOB callback"),
    ]

    def _apply_submission_floors(self):
        """Auto-close findings with broken premises before validation."""
        all_findings = self.evidence.list_all()
        if all_findings.get("count", 0) == 0:
            return

        closed = 0
        for f in all_findings.get("findings", []):
            title = f.get("title", "")
            desc = f.get("description", "")
            cat = f.get("category", "")
            combined = f"{title} {desc}".lower()

            if cat in NOT_HUNTED:
                console.print(f"  [yellow]Floor: closing '{title}' — not-hunted category ({cat})[/yellow]")
                self._reject_finding(f.get("slug", ""), f"Not-hunted category: {cat}")
                closed += 1
                continue

            for pattern, reason in self._BROKEN_PREMISE_PATTERNS:
                if re.search(pattern, combined, re.IGNORECASE):
                    console.print(f"  [yellow]Floor: closing '{title}' — {reason}[/yellow]")
                    self._reject_finding(f.get("slug", ""), reason)
                    closed += 1
                    break

        if closed:
            console.print(f"  [cyan]Submission floors closed {closed} finding(s)[/cyan]")

    def _reject_finding(self, slug: str, reason: str):
        """Move a finding to rejected/ with a reason."""
        if not slug:
            return
        src = self.evidence.candidates_dir / slug
        if not src.exists():
            for d in self.evidence.findings_dir.iterdir():
                if d.is_dir() and slug in d.name:
                    src = d
                    break
        if not src.exists():
            return

        dst = self.evidence.rejected_dir / slug
        dst.mkdir(parents=True, exist_ok=True)
        for item in src.iterdir():
            if item.is_dir():
                shutil.copytree(str(item), str(dst / item.name), dirs_exist_ok=True)
            else:
                shutil.copy2(str(item), str(dst / item.name))
        (dst / "rejection_reason.txt").write_text(reason)
        shutil.rmtree(str(src), ignore_errors=True)

    # -------------------------------------------------------------------
    # Phase 4: Validation + reporting
    # -------------------------------------------------------------------

    def _run_validation(self):
        console.print(Panel(
            "VALIDATION — Reproduce and verify all findings",
            border_style="green", width=60,
        ))

        phase_id = "wc_validate"
        PHASE_TOOL_MAP[phase_id] = TOOL_PROFILES["validate"]
        phase_metrics = self.metrics.start_phase(phase_id)

        engine = AgentEngine(
            api_key=self.config.deepseek.api_key,
            base_url=self.config.deepseek.base_url,
            model=self.config.deepseek.model,
            max_iterations=0,
            iteration_delay=1.0,
            max_token_budget=self._PHASE_TOKEN_BUDGET,
            phase_metrics=phase_metrics,
            max_duration_seconds=self._global_phase_budget("validation"),
            disable_staleness=True,
        )

        skill_content = self.skill_loader.load_single("waf-bypass")
        system_prompt = self.system_prompt
        if skill_content:
            if len(skill_content) > 15000:
                skill_content = skill_content[:15000] + "\n[...truncated]"
            system_prompt += f"\n\n---\n\n# Skill: waf-bypass\n\n{skill_content}"

        tools = get_phase_tools(phase_id, self.config, self.engagement_dir, "*." + self.target)
        engine.register_tools(tools)

        task = _task_validate(self.target)
        findings = self.evidence.list_all()
        findings_summary = ""
        if findings.get("count", 0) > 0:
            findings_summary = json.dumps(
                findings.get("findings", []), indent=2, default=str
            )
        context = _build_context(
            self.engagement_dir, None, self.phase_outputs, findings_summary,
        )

        result = engine.run(system_prompt, task, context)
        self.metrics.finish_phase(phase_id)
        self._save_phase_output("validate", result.output)
        self.phase_outputs["validate"] = result.output

        self._print_phase_summary("VALIDATION", result, phase_metrics)

    def _run_disagreement_check(self):
        """Adversarial second review — challenges every finding's severity and impact."""
        findings = self.evidence.list_all()
        if findings.get("count", 0) == 0:
            console.print("  [dim]No findings to challenge[/dim]")
            return

        phase_id = "wc_disagree"
        PHASE_TOOL_MAP[phase_id] = TOOL_PROFILES["oversee"]
        phase_metrics = self.metrics.start_phase(phase_id)

        engine = AgentEngine(
            api_key=self.config.deepseek.api_key,
            base_url=self.config.deepseek.base_url,
            model=self.config.deepseek.model,
            max_iterations=0,
            iteration_delay=1.0,
            max_token_budget=self._PHASE_TOKEN_BUDGET,
            phase_metrics=phase_metrics,
            max_duration_seconds=self._global_phase_budget("disagreement"),
            disable_staleness=True,
        )

        tools = get_phase_tools(phase_id, self.config, self.engagement_dir, "*." + self.target)
        engine.register_tools(tools)

        findings_json = json.dumps(findings.get("findings", []), indent=2, default=str)

        task = (
            f"You are an ADVERSARIAL REVIEWER for {self.target}. "
            "Your job is to CHALLENGE every finding — try to DISPROVE each one.\n\n"
            "For EACH finding below, write a disagreement note evaluating:\n"
            "1. Is the severity overclaimed? (97% of automated findings overclaim)\n"
            "2. Does the attack path actually work? Can an outsider trigger it?\n"
            "3. Is the prerequisite chain realistic? (stolen token = no, public endpoint = yes)\n"
            "4. Is there REAL impact on other users' data, or only the attacker's own?\n"
            "5. Does it match a NOT_HUNTED pattern? (subdomain takeover, self-XSS, missing headers)\n"
            "6. Is a claimed secret actually a decoy/test key?\n\n"
            "Read each finding's evidence/ directory. Write your disagreement notes to:\n"
            "  work/disagreement_notes.md\n\n"
            "Format each entry as:\n"
            "## [finding-title]\n"
            "**Verdict:** AGREE / DISAGREE / DOWNGRADE\n"
            "**Reason:** [specific evidence for your verdict]\n"
            "**Suggested severity:** [your assessment]\n\n"
            f"FINDINGS TO CHALLENGE:\n{findings_json}"
        )

        result = engine.run(self.system_prompt, task, "")
        self.metrics.finish_phase(phase_id)
        self._save_phase_output("disagreement", result.output)
        self.phase_outputs["disagreement"] = result.output
        self._print_phase_summary("DISAGREEMENT", result, phase_metrics)

    def _run_escalation(self):
        console.print(Panel(
            "ESCALATOR — Push finding impact to Critical/High",
            border_style="bold red", width=60,
        ))

        phase_id = "wc_escalate"
        PHASE_TOOL_MAP[phase_id] = TOOL_PROFILES["escalator"]
        phase_metrics = self.metrics.start_phase(phase_id)

        engine = AgentEngine(
            api_key=self.config.deepseek.api_key,
            base_url=self.config.deepseek.base_url,
            model=self.config.deepseek.model,
            max_iterations=0,
            iteration_delay=1.0,
            max_token_budget=self._PHASE_TOKEN_BUDGET,
            phase_metrics=phase_metrics,
            max_duration_seconds=self._global_phase_budget("escalation"),
            disable_staleness=True,
        )

        tools = get_phase_tools(phase_id, self.config, self.engagement_dir, "*." + self.target)
        engine.register_tools(tools)

        task = _task_escalator(self.target)
        findings = self.evidence.list_all()
        findings_summary = ""
        if findings.get("count", 0) > 0:
            findings_summary = json.dumps(
                findings.get("findings", []), indent=2, default=str
            )
        context = _build_context(
            self.engagement_dir, None, self.phase_outputs, findings_summary,
        )

        result = engine.run(self.system_prompt, task, context)
        self.metrics.finish_phase(phase_id)
        self._save_phase_output("escalation", result.output)
        self._notify_findings(phase_id, result)

        self._print_phase_summary("ESCALATION", result, phase_metrics)

    def _run_reporting(self):
        console.print(Panel(
            "REPORTING — Generate submission-ready reports + Telegram notify",
            border_style="green", width=60,
        ))

        phase_id = "wc_report"
        PHASE_TOOL_MAP[phase_id] = TOOL_PROFILES["report"]
        phase_metrics = self.metrics.start_phase(phase_id)

        engine = AgentEngine(
            api_key=self.config.deepseek.api_key,
            base_url=self.config.deepseek.base_url,
            model=self.config.deepseek.model,
            max_iterations=0,
            iteration_delay=1.0,
            max_token_budget=self._PHASE_TOKEN_BUDGET,
            phase_metrics=phase_metrics,
            max_duration_seconds=self._global_phase_budget("reporting"),
            disable_staleness=True,
        )

        tools = get_phase_tools(phase_id, self.config, self.engagement_dir, "*." + self.target)
        engine.register_tools(tools)

        task = _task_report(self.target)
        findings = self.evidence.list_all()
        findings_summary = ""
        if findings.get("count", 0) > 0:
            findings_summary = json.dumps(
                findings.get("findings", []), indent=2, default=str
            )
        context = _build_context(
            self.engagement_dir, None, self.phase_outputs, findings_summary,
        )

        result = engine.run(self.system_prompt, task, context)
        self.metrics.finish_phase(phase_id)
        self._save_phase_output("report", result.output)
        self.phase_outputs["report"] = result.output

        self._print_phase_summary("REPORTING", result, phase_metrics)

    # -------------------------------------------------------------------
    # Tool builders
    # -------------------------------------------------------------------

    def _get_notes_tools(self, subdomain: Optional[str] = None) -> List[ToolDef]:
        if subdomain:
            normalized_host = subdomain.lower().rstrip(".")
            if not re.match(r"^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$", normalized_host):
                raise ValueError(f"Invalid subdomain for notes path: {subdomain!r}")
            notes_path = (
                Path(self.engagement_dir) / "work" / "subdomains"
                / normalized_host / "notes.md"
            )
        else:
            normalized_host = ""
            notes_path = Path(self.engagement_dir) / "work" / "notes.md"

        def _write_notes(**kwargs) -> dict:
            requested_host = str(kwargs.get("host", "")).lower().rstrip(".")
            if requested_host and requested_host != normalized_host:
                return {
                    "error": (
                        f"This write_notes tool is bound to {normalized_host or 'global notes'}, "
                        f"not {requested_host}."
                    )
                }
            content = kwargs.get("content", "")
            mode = kwargs.get("mode", "append")
            notes_path.parent.mkdir(parents=True, exist_ok=True)
            if mode == "overwrite":
                notes_path.write_text(content)
            else:
                existing = notes_path.read_text() if notes_path.exists() else ""
                notes_path.write_text(existing + "\n\n" + content)
            return {
                "status": "saved",
                "path": str(notes_path),
                "host": normalized_host or "global",
            }

        def _read_notes(**kwargs) -> dict:
            if notes_path.exists():
                text = notes_path.read_text()
                # Return the LATEST content (tail) — recent notes are what the agent needs,
                # earlier ones are already in starting context.
                if len(text) > 4000:
                    return {"content": "[...earlier notes in starting context]\n" + text[-4000:]}
                return {"content": text}
            return {"content": "", "note": "notes.md does not exist yet"}

        host_note = f" for {subdomain}" if subdomain else ""
        return [
            ToolDef(
                name="write_notes",
                description=(
                    f"Write to notes.md{host_note}. ONLY write notes about THIS subdomain "
                    f"({subdomain or 'global'}) — notes about other hosts belong in their own files. "
                    "mode='append' (default) or mode='overwrite'."
                ),
                parameters={
                    "type": "object",
                    "properties": {
                        "content": {"type": "string", "description": "Notes content"},
                        "host": {
                            "type": "string",
                            "description": f"Host bound to this tool: {normalized_host or 'global'}",
                        },
                        "mode": {
                            "type": "string",
                            "enum": ["append", "overwrite"],
                            "description": "append (default) or overwrite",
                        },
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

    def _get_subdomain_tools(self) -> List[ToolDef]:
        subs_path = Path(self.engagement_dir) / "work" / "subdomains.json"

        def _read_subdomains(**kwargs) -> dict:
            if subs_path.exists():
                return {"subdomains": json.loads(subs_path.read_text())}
            return {"subdomains": [], "note": "subdomains.json does not exist yet"}

        def _update_subdomain(**kwargs) -> dict:
            host = kwargs.get("host", "")
            category = kwargs.get("category", "")
            tech_stack = kwargs.get("tech_stack", [])
            return self._sync_subdomain_inventory(
                host, category=category, tech_stack=tech_stack
            )

        return [
            ToolDef(
                name="read_subdomains",
                description="Read the subdomain inventory (subdomains.json).",
                parameters={"type": "object", "properties": {}},
                handler=_read_subdomains,
            ),
            ToolDef(
                name="update_subdomain",
                description=(
                    "Update a subdomain's category and tech stack in subdomains.json. "
                    "category: A (interactive app), B (auth-gated), C (error/blank), D (redirect), E (specialized service)"
                ),
                parameters={
                    "type": "object",
                    "properties": {
                        "host": {"type": "string", "description": "Subdomain hostname"},
                        "category": {
                            "type": "string",
                            "enum": ["A", "B", "C", "D", "E"],
                            "description": "Asset category from methodology",
                        },
                        "tech_stack": {
                            "type": "array",
                            "items": {"type": "string"},
                            "description": "Detected technologies",
                        },
                    },
                    "required": ["host"],
                },
                handler=_update_subdomain,
            ),
        ]

    def _get_human_review_tools(self) -> List[ToolDef]:
        def _request_review(**kwargs) -> dict:
            feature = kwargs.get("feature", "unknown")
            context = kwargs.get("context", "")
            question = kwargs.get("question", "Please review this feature")

            self.notifier.notify_handover(
                self.target,
                f"Review needed: {feature}",
                f"{question}\n\nContext: {context[:500]}",
            )
            return {
                "status": "notified",
                "message": (
                    f"Human notified via Telegram to review: {feature}. "
                    "Continue testing while waiting."
                ),
            }

        return [
            ToolDef(
                name="request_human_review",
                description=(
                    "Request a human to review a feature. "
                    "Sends notification via Telegram."
                ),
                parameters={
                    "type": "object",
                    "properties": {
                        "feature": {"type": "string", "description": "Feature to review"},
                        "context": {"type": "string", "description": "What needs review"},
                        "question": {"type": "string", "description": "Question for the human"},
                    },
                    "required": ["feature", "question"],
                },
                handler=_request_review,
            ),
        ]

    # -------------------------------------------------------------------
    # Subdomain helpers
    # -------------------------------------------------------------------

    def _load_subdomains(self) -> List[dict]:
        subs_path = Path(self.engagement_dir) / "work" / "subdomains.json"
        if not subs_path.exists():
            return []
        try:
            data = json.loads(subs_path.read_text())
            if isinstance(data, dict):
                result = []
                for host, info in data.items():
                    if isinstance(info, dict):
                        if "host" not in info:
                            info["host"] = host
                        result.append(info)
                    else:
                        result.append({"host": host})
                return result
            if isinstance(data, list):
                return [d for d in data if isinstance(d, dict)]
            return []
        except (json.JSONDecodeError, ValueError):
            return []

    def _batch_mark_dead(self, hostname: str):
        """Mark all vuln classes as dead in coverage matrix AND tested_vulns for a confirmed-dead host."""
        try:
            from hackbot.coverage import CoverageMatrix
            cm = CoverageMatrix(self.engagement_dir)
            count = 0
            for v in VULN_CHECKLIST:
                cm.record_test(
                    f"https://{hostname}/",
                    v["id"],
                    "dead",
                    notes=f"Host confirmed dead — batch marked",
                )
                self._mark_vuln_tested(f"{hostname}:{v['id']}")
                count += 1
            console.print(f"  [dim]Batch-marked {count} vuln cells as dead for {hostname}[/dim]")
        except Exception:
            pass

    _UUID_PATTERN = re.compile(
        r'^[0-9a-f]{8}[-_]?[0-9a-f]{4}[-_]?[0-9a-f]{4}[-_]?[0-9a-f]{4}[-_]?[0-9a-f]{12}\.',
        re.IGNORECASE,
    )
    _HEX_GARBAGE_PATTERN = re.compile(r'^[0-9a-f]{16,}\.')

    def _load_subdomain_inventory(self) -> List[dict]:
        path = Path(self.engagement_dir) / "work" / "subdomains.json"
        if not path.exists():
            return []
        try:
            data = json.loads(path.read_text())
        except (json.JSONDecodeError, OSError, ValueError):
            return []
        if isinstance(data, dict):
            rows = []
            for host, value in data.items():
                if isinstance(value, dict):
                    row = dict(value)
                    row.setdefault("host", host)
                    rows.append(row)
            return rows
        return [row for row in data if isinstance(row, dict)] if isinstance(data, list) else []

    def _merge_subdomain_inventory(self, rows: List[dict]) -> int:
        path = Path(self.engagement_dir) / "work" / "subdomains.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        by_host = {
            row.get("host", "").lower().rstrip("."): dict(row)
            for row in self._load_subdomain_inventory()
            if row.get("host")
        }
        for incoming in rows:
            host = str(incoming.get("host", "")).lower().rstrip(".")
            if not host:
                continue
            current = by_host.get(host, {"host": host})
            for key, value in incoming.items():
                if value not in (None, "", []):
                    current[key] = value
            current["host"] = host
            if not current.get("category"):
                current["category"] = _classify_from_httpx(current)
            by_host[host] = current
            self._record_service_observations(current)
        ordered = [by_host[host] for host in sorted(by_host)]
        path.write_text(json.dumps(ordered, indent=2, default=str))
        return len(ordered)

    def _sync_subdomain_inventory(self, hostname: str, **updates) -> dict:
        row = {"host": hostname.lower().rstrip(".")}
        row.update({key: value for key, value in updates.items() if value not in (None, "", [])})
        count = self._merge_subdomain_inventory([row])
        return {"status": "updated", "host": row["host"], "inventory_count": count}

    def _record_service_observations(self, sub_info: dict):
        host = str(sub_info.get("host", ""))
        endpoint = str(sub_info.get("url", "")) or (f"https://{host}" if host else "")
        tech = " ".join(str(v) for v in sub_info.get("tech", sub_info.get("tech_stack", [])))
        title = str(sub_info.get("title", ""))
        fingerprint = f"{tech} {title}".lower()
        if "keycloak" in fingerprint:
            self.evidence.save_observation(
                title="Exposed Keycloak console",
                description="A publicly reachable Keycloak console or login surface was identified.",
                endpoint=endpoint,
                category="administrative_console",
                severity="info",
                metadata={"host": host, "technology": tech, "title": title},
            )
        if "uptime kuma" in fingerprint or "uptime-kuma" in fingerprint:
            self.evidence.save_observation(
                title="Public Uptime Kuma dashboard",
                description="A publicly reachable Uptime Kuma status dashboard was identified.",
                endpoint=endpoint,
                category="public_dashboard",
                severity="info",
                metadata={"host": host, "technology": tech, "title": title},
            )
        error_text = str(sub_info.get("error", ""))
        if error_text and re.search(r"(?:ssl|tls|x509|certificate|handshake)", error_text, re.IGNORECASE):
            self.evidence.save_observation(
                title="TLS failure for takeover review",
                description=(
                    "TLS negotiation or certificate validation failed. Review DNS and provider "
                    "ownership manually before treating this as a takeover candidate."
                ),
                endpoint=endpoint,
                category="subdomain_takeover_candidate",
                severity="info",
                metadata={"host": host, "error": error_text[:1000]},
            )

    def _record_ssl_failures(self, stderr: str):
        if not stderr:
            return
        host_re = re.compile(
            r"\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)\b",
            re.IGNORECASE,
        )
        for line in stderr.splitlines():
            if not re.search(r"(?:ssl|tls|x509|certificate|handshake)", line, re.IGNORECASE):
                continue
            match = host_re.search(line)
            if not match:
                continue
            host = match.group(1).lower().rstrip(".")
            if host != self.target and not host.endswith("." + self.target):
                continue
            self._sync_subdomain_inventory(host, failed=True, error=line[:1000])

    def _get_sub_info(self, hostname: str) -> dict:
        """Get the sub_info dict for a hostname from subdomains.json."""
        for sub in self._load_subdomain_inventory():
            if sub.get("host") == hostname:
                return sub
        return {"host": hostname}

    def _get_subdomain_category(self, hostname: str) -> str:
        """Re-read category from subdomains.json."""
        for sub in self._load_subdomain_inventory():
            if sub.get("host") == hostname:
                cat = sub.get("category", "")
                if cat:
                    return cat
                return _classify_from_httpx(sub)
        return ""

    def _update_subdomain_status(self, hostname: str, triage_type: str,
                                 surface_type: str = ""):
        updates = {"triage_type": triage_type}
        if surface_type:
            updates["surface_type"] = surface_type
        self._sync_subdomain_inventory(hostname, **updates)


    def _is_vuln_tested(self, coverage_key: str) -> bool:
        """Check a host's own explicitly host-qualified coverage rows.

        The matrix is engagement-wide and many legacy keys are only
        ``METHOD /path`` with no host. Counting those rows for every host
        causes one host's tests to suppress the same vuln class everywhere
        else, so only rows that mention this hostname may satisfy this test.
        """
        parts = coverage_key.split(":", 1)
        if len(parts) != 2:
            return False
        hostname, vuln_id = parts
        stats = self.coverage.get_coverage_stats(hostname=hostname)
        vc_stats = stats.get("by_class", {}).get(vuln_id, {})
        tested = sum(
            count for status, count in vc_stats.items()
            if status not in ("PENDING", "IN_PROGRESS")
        )
        return tested >= 3

    def _mark_vuln_tested(self, coverage_key: str):
        """No-op — coverage matrix is the source of truth now."""
        pass

    # -------------------------------------------------------------------
    # Infrastructure helpers
    # -------------------------------------------------------------------

    def _save_phase_output(self, phase_id: str, output: str):
        out_dir = Path(self.engagement_dir) / "work" / "phase_outputs"
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / f"{phase_id}.txt").write_text(output or "")

    def _load_phase_outputs(self):
        out_dir = Path(self.engagement_dir) / "work" / "phase_outputs"
        if not out_dir.exists():
            return
        for f in out_dir.glob("*.txt"):
            self.phase_outputs[f.stem] = f.read_text()

    def _time_remaining(self) -> int:
        """Seconds remaining until engagement deadline."""
        if not self._deadline:
            return 99999
        remaining = self._deadline - time.time()
        return max(int(remaining), 0)

    def _phase_duration(self, default_max: int = 0) -> int:
        """Max seconds for a single phase. Never returns all remaining time."""
        remaining = self._time_remaining()
        if remaining <= 0:
            return 1
        if default_max <= 0:
            default_max = 1800
        return max(1, min(remaining, default_max))

    def _resolve_phase_duration(
        self, requested: int = 0, default_max: int = 1800
    ) -> int:
        """Resolve a duration without turning an exhausted 0 into "unlimited".

        AgentEngine uses zero to mean no duration limit, so a phase receiving an
        exhausted host allocation must be reduced to a one-second shutdown
        window instead of falling back to the full engagement remainder.
        """
        engagement_remaining = self._time_remaining()
        if requested > 0:
            return max(1, min(requested, max(engagement_remaining, 1)))
        if self._active_host_deadline is not None:
            host_remaining = int(self._active_host_deadline - time.monotonic())
            usable_engagement = engagement_remaining - self._POST_PROCESS_RESERVE
            return max(1, min(max(host_remaining, 1), max(usable_engagement, 1)))
        return self._phase_duration(default_max)

    def _time_check(self, step_name: str) -> bool:
        if not self.start_time:
            return True
        if self._active_host_deadline is not None and self._time_remaining() <= self._POST_PROCESS_RESERVE:
            console.print(f"\n[yellow]Post-processing reserve reached — skipping {step_name}[/yellow]")
            return False
        if self._active_host_deadline is not None and time.monotonic() >= self._active_host_deadline:
            console.print(f"\n[yellow]Host phase budget exhausted — skipping {step_name}[/yellow]")
            return False
        elapsed = time.time() - self.start_time
        budget = self.duration_hours * 3600

        if elapsed >= budget:
            console.print(f"\n[red]TIME'S UP — skipping {step_name}[/red]")
            return False

        pct = elapsed / budget * 100
        if pct >= 75:
            remaining = budget - elapsed
            console.print(
                f"  [yellow]Time warning: {pct:.0f}% elapsed, "
                f"{remaining/60:.0f}m remaining[/yellow]"
            )
        return True

    def _notify_findings(self, phase_id: str, result: AgentResult):
        for f in result.findings:
            title = f.get("title", f.get("slug", "unknown"))
            self.notifier.notify_finding(self.target, {
                "title": title,
                "severity": f.get("severity", "medium"),
                "phase": phase_id,
            })

    def _print_phase_summary(self, name: str, result: AgentResult, phase_metrics):
        summary = phase_metrics.get_summary()
        console.print(
            f"\n  [cyan]{name} complete:[/cyan] "
            f"{summary['iterations']} iterations, "
            f"{summary['steps']} tool calls, "
            f"target-touch {summary['target_touch_ratio']:.0%}, "
            f"tokens: {summary['tokens_in']+summary['tokens_out']:,}"
        )
        if result.findings:
            console.print(f"  [green]Findings: {len(result.findings)}[/green]")

    def _print_banner(self):
        console.print(Panel(
            f"HackBot v2 — WILDCARD SCOPE\n\n"
            f"Target: *.{self.target}\n"
            f"Duration: {self.duration_hours}h\n"
            f"Vuln classes: {len(VULN_CHECKLIST)}\n"
            f"Instructions: {self.instructions or 'None'}",
            border_style="bold magenta",
            width=70,
        ))

        table = Table(show_header=True, box=None, padding=(0, 1))
        table.add_column("Phase", style="bold")
        table.add_column("Description")
        table.add_row("1. Enumerate", "subfinder + httpx")
        table.add_row("2. Per-subdomain", "Triage → Crawl → Test all vulns → JS extract → Recurse")
        table.add_row("3. Validate", "Reproduce and verify all findings")
        table.add_row("4. Report", "Generate submission-ready reports")
        console.print(table)

        console.print(f"\n[dim]Vuln classes per subdomain:[/dim]")
        for v in VULN_CHECKLIST:
            console.print(f"  [dim]- {v['name']} ({v['skill']})[/dim]")

    def _setup_dirs(self):
        dirs = [
            "work", "work/phase_outputs", "work/subdomains",
            "leads", "gadgets", "findings", "candidates",
            "rejected", "reports", "memory",
        ]
        for d in dirs:
            (Path(self.engagement_dir) / d).mkdir(parents=True, exist_ok=True)

        # Clean up double-nested engagement dirs (bug from prior versions)
        eng_path = Path(self.engagement_dir)
        nested = eng_path / "engagements"
        if nested.exists():
            console.print(f"  [yellow]Cleaning up double-nested engagements/ directory[/yellow]")
            shutil.rmtree(str(nested), ignore_errors=True)

        # Clean up cross-engagement contamination in work/subdomains/
        subs_dir = eng_path / "work" / "subdomains"
        if subs_dir.exists():
            for sub_dir in subs_dir.iterdir():
                if sub_dir.is_dir():
                    name = sub_dir.name
                    if not name.endswith("." + self.target) and name != self.target:
                        console.print(f"  [yellow]Removing cross-engagement data: {name}[/yellow]")
                        shutil.rmtree(str(sub_dir), ignore_errors=True)

        # Fresh run (enum not yet done) → clear stale coverage matrix from prior scans.
        # Resume (subdomains.json present) keeps the matrix so progress is preserved.
        subs_json = eng_path / "work" / "subdomains.json"
        if not subs_json.exists():
            self.coverage.reset_for_new_run()
            console.print(f"  [dim]Fresh run — coverage matrix reset[/dim]")

    def _finalize(self):
        self.metrics.save()
        summary = self.metrics.get_summary()

        self.memory.consolidate_from_run(self.phase_outputs)

        coverage_stats = self.coverage.get_coverage_stats()
        all_findings = self.evidence.list_all()

        subdomains = self._load_subdomains()
        sub_counts = {}  # type: Dict[str, int]
        for s in subdomains:
            tt = s.get("triage_type", "unknown")
            sub_counts[tt] = sub_counts.get(tt, 0) + 1

        sub_summary = ", ".join(f"{k}: {v}" for k, v in sorted(sub_counts.items()))

        console.print(Panel(
            f"WILDCARD SCOPE ENGAGEMENT COMPLETE\n\n"
            f"Duration: {summary['duration_human']}\n"
            f"Total subdomains: {len(subdomains)} ({sub_summary})\n"
            f"Subdomains tested: {len(self._processed_subs)}\n"
            f"Total steps: {summary['total_steps']}\n"
            f"Target-touch ratio: {summary['target_touch_ratio']:.0%}\n"
            f"Coverage: {coverage_stats['coverage_pct']}% "
            f"({coverage_stats['tested']}/{coverage_stats['total_cells']} cells)\n"
            f"Findings: {all_findings['count']}",
            border_style="bold green",
            width=70,
        ))

        self.notifier.notify_status(
            self.target, "complete",
            f"Wildcard-scope engagement complete: *.{self.target}\n"
            f"Duration: {summary['duration_human']}\n"
            f"Subdomains: {len(subdomains)} total, {len(self._processed_subs)} tested\n"
            f"Coverage: {coverage_stats['coverage_pct']}%\n"
            f"Findings: {all_findings['count']}"
        )
