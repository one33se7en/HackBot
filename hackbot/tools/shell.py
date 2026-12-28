import os
import re
import shlex
import subprocess
import urllib.request
from typing import List, Optional

from hackbot.agents.engine import ToolDef
from hackbot.tools.scope import iter_referenced_script_texts

BURP_PROXY = "http://127.0.0.1:8080"
WEBSHARE_PROXY = os.environ.get("WEBSHARE_PROXY_URL", "")

RECON_TOOLS = {"subfinder", "httpx", "amass", "nmap", "masscan", "dnsx", "shuffledns", "nuclei", "waymore", "katana"}
BANNED_HTTP_CMDS = frozenset({"curl", "wget", "http", "httpie"})


def _is_burp_alive(proxy_addr="127.0.0.1:8080"):
    import socket
    try:
        host, port = proxy_addr.split(":")
        s = socket.create_connection((host, int(port)), timeout=2)
        s.close()
        return True
    except (OSError, ValueError):
        return False


def _is_recon_command(command):
    # type: (str) -> bool
    # Check all segments of piped/chained commands for recon tools
    for segment in command.replace("&&", ";").replace("||", ";").split(";"):
        tokens = segment.strip().split()
        if not tokens:
            continue
        # Skip env var assignments (KEY=val) and cd/pushd
        for tok in tokens:
            if "=" in tok and tok.split("=")[0].isidentifier():
                continue
            if tok in ("cd", "pushd", "popd"):
                continue
            basename = tok.split("/")[-1]
            if basename in RECON_TOOLS:
                return True
            break
    return False


# ---------------------------------------------------------------------------
# Banned HTTP client detection
#
# The old implementation split the command on "|" and only looked at the
# first token of each segment.  A loop (`for u in ...; do curl "$u"; done`),
# a heredoc script, a `$(...)` substitution or a background job therefore
# never reached the banned-command check.  The helpers below inspect the
# whole command: obfuscated/quoted names are dequoted, URLs are masked so a
# hostname such as `curl.example.com` is not mistaken for the binary, and
# command words are extracted from their shell invocation positions.
# ---------------------------------------------------------------------------

_URL_LITERAL_RE = re.compile(
    r"""(?i)[a-z][a-z0-9+.-]*://[^\s;|&()<>`]+"""
)
_SUBSTITUTION_RE = re.compile(
    r"\$\(([^()]*)\)|`([^`]*)`"
)
_SHELL_OPERATOR_RE = re.compile(
    r"^(?:[;&|(){}<>]+|[0-9]*[<>]+&?[0-9]*)$"
)
_ASSIGNMENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")

_COMMAND_KEYWORDS = frozenset({
    "if", "then", "elif", "else", "do", "while", "until", "!", "time", "coproc",
})
_LOOP_HEADER_KEYWORDS = frozenset({"for", "select", "case"})
_SHELL_BINARIES = frozenset({"sh", "bash", "zsh", "dash", "ksh", "ash"})
_WRAPPER_BINARIES = frozenset({
    "sudo", "env", "nohup", "exec", "command", "builtin", "xargs", "timeout",
    "nice", "ionice", "stdbuf", "watch", "eval",
})
_WRAPPER_VALUE_FLAGS = {
    "sudo": {"-u", "-g", "-h", "-p", "-c", "-C", "-T", "-r", "-t", "-U"},
    "env": {"-u", "-C", "-S"},
    "xargs": {"-a", "-d", "-e", "-E", "-I", "-L", "-n", "-P", "-s"},
    "nice": {"-n"},
    "ionice": {"-c", "-n", "-p", "-P", "-u"},
    "stdbuf": {"-i", "-o", "-e"},
    "watch": {"-n", "-d"},
    "timeout": {"-k", "-s", "--kill-after", "--signal"},
}


def _strip_shell_quoting(text):
    # type: (str) -> str
    """Drop shell quotes/escapes so c'u'rl or c\\url is seen as curl."""
    text = text.replace("\\/", "/")
    text = text.replace("\\", "")
    return text.replace("'", "").replace('"', "")


def _shell_c_payload(tokens, start):
    # type: (List[str], int) -> str
    """Return the script argument of `sh -c '<script>'` (also -lc, -ec...)."""
    idx = start
    while idx < len(tokens):
        tok = tokens[idx]
        if _SHELL_OPERATOR_RE.match(tok):
            return ""
        if re.match(r"^-[A-Za-z]*c[A-Za-z]*$", tok) and idx + 1 < len(tokens):
            return tokens[idx + 1]
        idx += 1
    return ""


def _skip_wrapper_args(tokens, start, wrapper):
    # type: (List[str], int, str) -> int
    """Skip a wrapper's own options/values so its real command is inspected."""
    idx = start
    value_flags = _WRAPPER_VALUE_FLAGS.get(wrapper, set())
    duration_seen = False
    while idx < len(tokens):
        tok = tokens[idx]
        if not tok:
            idx += 1
            continue
        if _SHELL_OPERATOR_RE.match(tok):
            break
        if tok.startswith("-"):
            idx += 1
            flag = tok.split("=", 1)[0].lower()
            if "=" not in tok and flag in value_flags and idx < len(tokens):
                idx += 1
            continue
        if _ASSIGNMENT_RE.match(tok):
            idx += 1
            continue
        if wrapper == "timeout" and not duration_seen:
            # The first positional argument of `timeout` is the duration.
            duration_seen = True
            idx += 1
            continue
        break
    return idx


def _words_from_tokens(tokens, depth=0):
    # type: (List[str], int) -> object
    """Yield command words at shell invocation positions in a token list."""
    idx = 0
    total = len(tokens)
    expect_command = True
    while idx < total:
        tok = tokens[idx]
        idx += 1
        if not tok:
            continue
        if _SHELL_OPERATOR_RE.match(tok):
            expect_command = True
            continue
        if not expect_command:
            continue
        if tok.startswith("-"):
            continue
        low = tok.lower()
        if low in _COMMAND_KEYWORDS:
            continue
        if low in _LOOP_HEADER_KEYWORDS or low == "function":
            expect_command = False
            continue
        if _ASSIGNMENT_RE.match(tok):
            continue
        base = low.rsplit("/", 1)[-1]
        if base in _WRAPPER_BINARIES:
            if base == "eval":
                for word in _iter_command_words_depth(" ".join(tokens[idx:]), depth + 1):
                    yield word
                return
            idx = _skip_wrapper_args(tokens, idx, base)
            expect_command = True
            continue
        yield base
        if base in _SHELL_BINARIES:
            script = _shell_c_payload(tokens, idx)
            if script:
                for word in _iter_command_words_depth(script, depth + 1):
                    yield word
        expect_command = False


def _iter_command_words_depth(command, depth):
    # type: (str, int) -> object
    if depth > 2:
        return
    for line in (command or "").splitlines() or [""]:
        # Quoted `$(...)` / backtick payloads are opaque to shlex; scan them
        # recursively so `echo "$(curl ...)"` is still understood.
        for match in _SUBSTITUTION_RE.finditer(line):
            inner = match.group(1) if match.group(1) is not None else match.group(2)
            if inner:
                for word in _iter_command_words_depth(inner, depth + 1):
                    yield word
        try:
            lexer = shlex.shlex(line, posix=True, punctuation_chars=True)
            lexer.whitespace_split = True
            tokens = list(lexer)
        except ValueError:
            tokens = _strip_shell_quoting(line).split()
        for word in _words_from_tokens(tokens, depth):
            yield word


def _iter_command_words(command):
    # type: (str) -> object
    """Yield candidate command words from anywhere in a shell command."""
    return _iter_command_words_depth(command, 0)


def _banned_http_in_text(command):
    # type: (str) -> Optional[str]
    text = _strip_shell_quoting(command or "")
    # Mask URL literals so `https://curl.example.com/` is not a "curl" hit.
    masked = _URL_LITERAL_RE.sub(" ", text)
    for name in ("curl", "wget"):
        if re.search(r"(?<![A-Za-z0-9_])%s(?![A-Za-z0-9_])" % name, masked, re.IGNORECASE):
            return name
    for word in _iter_command_words(command or ""):
        if word in ("http", "httpie"):
            return word
    return None


def _check_banned_http_cmd(command, cwd=None):
    # type: (str, Optional[str]) -> Optional[str]
    """Return the banned HTTP client used anywhere in the command, else None.

    Detects curl/wget/http/httpie nested inside loops, conditionals,
    heredocs, command substitutions, variable assignments, generated shell
    scripts and background jobs.  Shell script files referenced by the
    command (`bash /tmp/probe.sh`) are read and inspected as well.
    """
    hit = _banned_http_in_text(command)
    if hit:
        return hit
    for script_text in iter_referenced_script_texts(command, cwd or ""):
        hit = _banned_http_in_text(script_text)
        if hit:
            return hit
    return None


def _make_env(proxy_url):
    env = os.environ.copy()
    if proxy_url:
        env["http_proxy"] = proxy_url
        env["https_proxy"] = proxy_url
        env["HTTP_PROXY"] = proxy_url
        env["HTTPS_PROXY"] = proxy_url
    else:
        for k in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"):
            env.pop(k, None)
    return env


def _resolve_proxy(command, burp_proxy, no_proxy=False, use_webshare=False):
    # type: (str, str, bool, bool) -> str
    if use_webshare and WEBSHARE_PROXY:
        return WEBSHARE_PROXY
    if no_proxy or _is_recon_command(command):
        return ""
    return burp_proxy if burp_proxy and _is_burp_alive(burp_proxy.replace("http://", "")) else ""


_MAX_TIMEOUT = 3600
_RAW_SOCKET_RE = re.compile(
    r'socket\.socket\s*\(|ssl\.wrap_socket|ssl\.SSLContext|'
    r'socket\.create_connection|http\.client\.HTTP[S]?Connection|'
    r'urllib\.request\.urlopen|urllib3\.PoolManager',
    re.IGNORECASE,
)


def _check_script_raw_socket(command):
    """If the command runs a Python script, check for raw socket usage that bypasses proxy."""
    if "<<" in command and _RAW_SOCKET_RE.search(command):
        return "(inline heredoc script)"
    for segment in command.split("&&"):
        segment = segment.strip()
        tokens = segment.split()
        for i, t in enumerate(tokens):
            if t.endswith(".py") or (t.startswith("/tmp") and ".py" in t):
                try:
                    with open(t, "r") as f:
                        content = f.read(10000)
                    if _RAW_SOCKET_RE.search(content):
                        return t
                except (FileNotFoundError, PermissionError):
                    pass
    return None


_TIMEOUT_CMD_RE = re.compile(
    r'\btimeout\s+(?:--?(?:signal|s)(?:=|\s+)\S+\s+)?(\d+)s?\s+'
)

def _run_command(command, timeout=120, cwd="", burp_proxy=BURP_PROXY, no_proxy=False, use_webshare=False):
    m = _TIMEOUT_CMD_RE.search(command)
    if m:
        cmd_timeout = int(m.group(1))
        command = command[:m.start()] + command[m.end():]
        timeout = min(cmd_timeout, timeout or 120)
    banned = _check_banned_http_cmd(command, cwd=cwd or None)
    if banned:
        return {
            "error": (
                "BLOCKED: %s is banned for HTTP requests. Use these tools instead:\n"
                "- Web pages: browser_navigate + browser_get_text\n"
                "- API testing: burp_send_http (preferred) or http_request\n"
                "- Forms: browser_fill + browser_click\n"
                "run_command is ONLY for: ffuf, sqlmap, nmap, nuclei, file ops, python scripts."
            ) % banned,
            "returncode": -1,
        }
    raw_script = _check_script_raw_socket(command)
    if raw_script and burp_proxy:
        return {
            "error": (
                "BLOCKED: Script '%s' uses raw sockets (socket.socket/ssl/http.client) "
                "which bypass and deadlock on the Burp proxy. "
                "Use burp_send_http for HTTP testing instead, or set no_proxy=true if "
                "you need raw socket access (OOB, DNS, etc)."
            ) % raw_script,
            "returncode": -1,
        }
    timeout = min(timeout or 120, _MAX_TIMEOUT)
    effective_proxy = _resolve_proxy(command, burp_proxy, no_proxy, use_webshare)
    try:
        result = subprocess.run(
            command,
            shell=True,
            capture_output=True,
            text=True,
            timeout=timeout,
            cwd=cwd or None,
            env=_make_env(effective_proxy),
        )
        return {
            "stdout": result.stdout[-15000:] if len(result.stdout) > 15000 else result.stdout,
            "stderr": result.stderr[-5000:] if len(result.stderr) > 5000 else result.stderr,
            "returncode": result.returncode,
            "proxy": "webshare" if use_webshare and WEBSHARE_PROXY else ("burp" if effective_proxy else "direct"),
        }
    except subprocess.TimeoutExpired:
        return {"error": "Command timed out after %ds" % timeout, "returncode": -1}
    except Exception as e:
        return {"error": str(e), "returncode": -1}


def _run_command_bg(command, cwd="", burp_proxy=BURP_PROXY, no_proxy=False, use_webshare=False):
    banned = _check_banned_http_cmd(command, cwd=cwd or None)
    if banned:
        return {
            "error": (
                "BLOCKED: %s is banned for HTTP requests. Use these tools instead:\n"
                "- Web pages: browser_navigate + browser_get_text\n"
                "- API testing: burp_send_http (preferred) or http_request\n"
                "- Forms: browser_fill + browser_click"
            ) % banned,
        }
    effective_proxy = _resolve_proxy(command, burp_proxy, no_proxy, use_webshare)
    try:
        proc = subprocess.Popen(
            command,
            shell=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            cwd=cwd or None,
            env=_make_env(effective_proxy),
        )
        return {
            "pid": proc.pid, "status": "started in background",
            "proxy": "webshare" if use_webshare and WEBSHARE_PROXY else ("burp" if effective_proxy else "direct"),
        }
    except Exception as e:
        return {"error": str(e)}


def _check_blocked_commands(command, blocked_commands, cwd=""):
    """Block specific binaries from running in certain phases."""
    if not blocked_commands:
        return None
    blocked = set(str(b).lower() for b in blocked_commands)
    for word in _iter_command_words(command or ""):
        if word in blocked:
            return word
    for script_text in iter_referenced_script_texts(command or "", cwd or ""):
        for word in _iter_command_words(script_text):
            if word in blocked:
                return word
    return None


def get_shell_tools(scope="", readonly=False, burp_proxy=BURP_PROXY, blocked_commands=None) -> List[ToolDef]:
    _blocked = blocked_commands or []

    def _handler(**kw):
        hit = _check_blocked_commands(kw["command"], _blocked, kw.get("cwd", ""))
        if hit:
            return {
                "error": "BLOCKED: '%s' is not allowed in this phase. "
                         "This is a RECON phase — only katana, waymore, and file operations are allowed. "
                         "Subdomain enumeration (subfinder, httpx) was already done. "
                         "Vulnerability testing tools belong in the EXPLOIT phase." % hit,
                "returncode": -1,
            }
        return _run_command(kw["command"], kw.get("timeout", 120), kw.get("cwd", ""), burp_proxy, kw.get("no_proxy", False), kw.get("use_webshare", False))

    tools = [
        ToolDef(
            name="run_command",
            description="Execute a shell command. Attack traffic (curl, ffuf, sqlmap) routes through Burp proxy. Recon tools (subfinder, httpx, nmap, nuclei) go direct. Set use_webshare=true to route through Webshare residential proxy — use this when targets have WAF/rate-limiting (Imperva, Cloudflare) that blocks direct recon. Set no_proxy=true to force no proxy at all.",
            parameters={
                "type": "object",
                "properties": {
                    "command": {"type": "string", "description": "Shell command to execute"},
                    "timeout": {"type": "integer", "description": "Timeout in seconds (default 120)"},
                    "cwd": {"type": "string", "description": "Working directory (optional)"},
                    "no_proxy": {"type": "boolean", "description": "Force no proxy at all (default false)"},
                    "use_webshare": {"type": "boolean", "description": "Route through Webshare residential proxy — use when WAF blocks direct connections (default false)"},
                },
                "required": ["command"],
            },
            handler=_handler,
        ),
    ]

    if not readonly:
        tools.append(
            ToolDef(
                name="run_command_background",
                description="Run a shell command in the background. Recon tools go direct. Set use_webshare=true for WAF-protected targets.",
                parameters={
                    "type": "object",
                    "properties": {
                        "command": {"type": "string", "description": "Shell command to run in background"},
                        "cwd": {"type": "string", "description": "Working directory (optional)"},
                        "no_proxy": {"type": "boolean", "description": "Force no proxy (default false)"},
                        "use_webshare": {"type": "boolean", "description": "Route through Webshare residential proxy (default false)"},
                    },
                    "required": ["command"],
                },
                handler=lambda **kw: _run_command_bg(kw["command"], kw.get("cwd", ""), burp_proxy, kw.get("no_proxy", False), kw.get("use_webshare", False)),
            )
        )

    return tools
