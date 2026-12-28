# HackBot CLI

## Commands

### Hunt — Start a new engagement

```bash
hackbot hunt <target> [options]
```

| Option | Short | Default | Description |
|--------|-------|---------|-------------|
| `--scope` | `-s` | `small` | `small` (single target) or `wildcard` (subdomain enum) |
| `--duration` | `-d` | `4h` | Max duration (e.g. `2h`, `30m`) |
| `--instructions` | `-i` | | Extra instructions for the LLM |
| `--config` | `-c` | `config.yaml` | Path to config file |

```bash
# Small scope — single target, 27-step checklist
hackbot hunt example.com

# Wildcard scope — subdomain enum + per-subdomain testing
hackbot hunt example.com -s wildcard

# With options
hackbot hunt example.com -d 2h -i "focus on auth bypass and IDOR"
```

### Resume — Continue a previous engagement

```bash
hackbot resume <target> [-d 4h] [-i "instructions"]
```

### Status — Check engagement progress

```bash
hackbot status <target>
```

### Findings — List discovered vulnerabilities

```bash
hackbot findings <target>
```

### Skills — List available vulnerability skills

```bash
hackbot skills
```

## Small Scope Methodology (27 steps)

1. Notes & Recon
2. Authentication
3. App Mapping
4. Role Matrix
5. Multi-Role Accounts
6. Broken Access Control
7. Privilege Escalation
8. IDOR
9. SQL Injection
10. XSS (Stored/Reflected/DOM)
11. CSRF
12. SSRF
13. XXE
14. Path Traversal / LFI
15. Open Redirect
16. Info Disclosure
17. Insecure Deserialization
18. SSTI
19. NoSQL Injection
20. CORS Misconfiguration
21. Cache Poisoning / Deception
22. CRLF Injection
23. Command Injection
24. HTTP Request Smuggling
25. JS Extraction
26. Validation
27. Reporting

## Wildcard Scope Methodology

1. **Subdomain Enumeration** — subfinder, httpx
2. **Per-Subdomain Assessment** — triage → accounts → crawl → vuln test → JS extract → recurse
3. **Validation** — reproduce every finding
4. **Reporting** — submission-ready reports

## Tools Available to the Bot

| Tool | Path | Purpose |
|------|------|---------|
| subfinder | `~/go/bin/subfinder` | Subdomain enumeration |
| httpx | `~/go/bin/httpx` | Probe live hosts, tech detection, status codes |
| ffuf | `/opt/homebrew/bin/ffuf` | Directory/endpoint fuzzing |
| katana | `~/go/bin/katana` | Web spider/crawler |
| waymore | `~/Library/Python/3.9/bin/waymore` | Historical URL discovery |
| Wordlist | `wordlists/merged.txt` | 39K entries |

## Bot Capabilities

- **Browser automation** — visible Brave browser, all interaction through browser tools
- **Temp email** — creates real inboxes via mail.tm for account registration + email verification
- **Account management** — saves target credentials, cookies, auth headers to disk
- **Burp integration** — all traffic through Burp proxy (127.0.0.1:8080), MCP tools for scanner/repeater/intruder
- **Evidence collection** — saves request/response pairs as proof for every finding
- **Human-in-the-loop** — prompts the operator at key decision points

## Config

Set `DEEPSEEK_API_KEY` in environment or in `config.yaml`.
