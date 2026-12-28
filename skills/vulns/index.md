# HackBot Elite Skills — Master Vulnerability Index

**Total Skills:** 43 skill files + 1 index | **14,285 lines of techniques** | **Focus:** Web only
**Source:** 19,028 bug bounty writeups analyzed (HackerOne + blog writeups 2013-2024)

---

## Injection Vulnerabilities

| Skill File | Lines | Key Techniques |
|---|---|---|
| [xss.md](xss.md) | 553 | Reflected/Stored/DOM XSS, mXSS, DOMPurify bypass, CSP bypass via XSS, Blind XSS, Polyglot payloads, WAF-specific bypasses (Cloudflare/Akamai/ModSec), Technology-specific (React/Angular/Vue/jQuery), CSS injection data exfil |
| [sql-injection.md](sql-injection.md) | 492 | Union/Error/Blind/Time-based SQLi, Hibernate HQL injection, N1QL injection, Length filter bypass, WAF bypass with XML functions, Second-order SQLi |
| [nosql-injection.md](nosql-injection.md) | 313 | MongoDB operator injection, $gt/$ne/$regex, Server-side JS injection, Aggregation pipeline abuse |
| [server-side-template-injection.md](server-side-template-injection.md) | 314 | Jinja2/Twig/Freemarker/Velocity/Pebble/Mako, Sandbox escape, Blind SSTI detection, Technology fingerprinting |
| [os-command-injection.md](os-command-injection.md) | 269 | Blind/time-based/OOB, Wildcard injection, Argument injection (Git/Tar/Curl/Rsync), $IFS/encoding bypass, ImageMagick/wkhtmltopdf/FFmpeg, Env var injection |
| [header-injection.md](header-injection.md) | 302 | CRLF injection, Host header poisoning, Response splitting, HTTP header abuse |
| [crlf-injection.md](crlf-injection.md) | 251 | CRLF → XSS chain, Log injection, Session fixation via headers, Cache poisoning, Email header injection |

**Cross-references:** XSS chains with CSRF (→ [csrf.md](csrf.md)), SSTI can lead to RCE (→ [rce.md](rce.md)), SQLi → data dump → ATO (→ [account-takeovers.md](account-takeovers.md))

---

## Authentication & Access Control

| Skill File | Lines | Key Techniques |
|---|---|---|
| [authentication-bypass.md](authentication-bypass.md) | 230 | SQLi on login, Default credentials, JWT abuse, Auth type null switching, SSO misconfig, CMS portlet bypass, TeamCity/ColdFusion/ingress-nginx CVEs, Path normalization, HTTP verb tampering |
| [account-takeovers.md](account-takeovers.md) | 479 | Password reset poisoning, Host header injection, Unicode normalization, CORS→ATO, CSRF→ATO, XSS→ATO, Magic link abuse, QR login hijack, Session cookie attacks |
| [2fa-bypass.md](2fa-bypass.md) | 253 | OTP brute force, Response manipulation, Direct navigation, Backup code weakness, OAuth/SSO 2FA skip, Race condition on OTP counter |
| [broken-access-control.md](broken-access-control.md) | 376 | Horizontal/Vertical privesc, Method-based bypass, Path traversal access, API versioning gaps |
| [idor.md](idor.md) | 361 | Sequential ID enum, UUID leakage, Nested object access, GraphQL IDOR, Wildcard ID patterns |
| [privilege-escalation.md](privilege-escalation.md) | 265 | Mass assignment, JWT claim tampering, Cloud IAM (GCP/AWS/Azure), API versioning bypass, Role parameter tampering |
| [oauth-authentication.md](oauth-authentication.md) | 277 | redirect_uri manipulation, Authorization code theft, Token leakage, PKCE bypass, State parameter abuse, SSO gadgets |
| [jwt.md](jwt.md) | 349 | Algorithm confusion (RS256→HS256), None algorithm, JKU/X5U injection, Kid parameter injection, Claim manipulation |
| [session-attacks.md](session-attacks.md) | 321 | Session fixation, Session hijacking, Token prediction, Cookie tampering, Session puzzling |

**Cross-references:** Auth bypass → privesc (→ [privilege-escalation.md](privilege-escalation.md)), OAuth miscfg → ATO (→ [account-takeovers.md](account-takeovers.md)), JWT → auth bypass (→ [authentication-bypass.md](authentication-bypass.md))

---

## Client-Side Vulnerabilities

| Skill File | Lines | Key Techniques |
|---|---|---|
| [csrf.md](csrf.md) | 282 | CSPT2CSRF, SameSite bypass with method override, Cookie smuggling, JSON CSRF, Flash-based CSRF |
| [cors.md](cors.md) | 279 | Wildcard origin, Null origin, Regex bypass, Pre-flight abuse, Subdomain trust exploitation |
| [clickjacking.md](clickjacking.md) | 297 | Frame busting bypass, Drag-and-drop hijack, Multi-step clickjacking, Cursorjacking, Touch event hijack |
| [csp-bypass.md](csp-bypass.md) | 316 | JSONP endpoint abuse, Angular/Vue CSP bypass, Script gadgets, Base-uri injection, CSP policy injection, Worker bypass |
| [open-redirect.md](open-redirect.md) | 262 | Parameter-based, Path-based, JavaScript-based, Protocol-relative, Unicode normalization, Double-URL encoding |
| [prototype-pollution.md](prototype-pollution.md) | 303 | __proto__ manipulation, Constructor.prototype, Gadget chains in popular libraries, Server-side PP, PP→XSS/RCE chains |

**Cross-references:** CSRF + XSS = Stored XSS worm, CORS miscfg → credential theft (→ [account-takeovers.md](account-takeovers.md)), Open redirect → OAuth token theft (→ [oauth-authentication.md](oauth-authentication.md))

---

## Server-Side Vulnerabilities

| Skill File | Lines | Key Techniques |
|---|---|---|
| [ssrf.md](ssrf.md) | 362 | Cloud metadata (IMDSv1/v2), PDF generator SSRF, DNS rebinding, Protocol smuggling (gopher/dict), Blind SSRF chains, URL parser differential |
| [xxe-injection.md](xxe-injection.md) | 399 | Blind XXE with OOB, Local DTD exploitation, XXE via file upload (SVG/DOCX), Second-order XXE, XXE→SSRF, XXE→RCE (PHP expect/XSLT), UTF-7/UTF-16 encoding bypass |
| [rce.md](rce.md) | 367 | Deserialization chains, Template injection→RCE, File upload→RCE, SSRF→Cloud creds→RCE, Dependency confusion→RCE |
| [path-traversal.md](path-traversal.md) | 342 | LFI/RFI, Zip slip, Jenkins CVE-2024-23897, Ghostscript OCR abuse, URL parser differential, Double encoding |
| [file-upload-vulnerabilities.md](file-upload-vulnerabilities.md) | 389 | Extension bypass, Content-Type confusion, Image metadata injection, Polyglot files, Race condition upload, SVG XSS |
| [insecure-deserialization.md](insecure-deserialization.md) | 364 | Java gadget chains (ysoserial), PHP unserialize + phar://, Python pickle, .NET ViewState/BinaryFormatter, Node.js node-serialize, YAML deserialization, Signature/allowlist bypass |
| [race-conditions.md](race-conditions.md) | 285 | Single-packet technique, TOCTOU, Double-spend, Limit bypass, First sequence sync |
| [http-request-smuggling.md](http-request-smuggling.md) | 282 | CL.TE, TE.CL, H2.CL, HTTP/2 downgrade, Request tunneling, Smuggling→SSRF/XSS/cache poison chains |

**Cross-references:** SSRF → cloud credential theft → RCE, Path traversal + file upload = webshell, Deserialization gadgets vary by tech stack (→ [javascript-analysis.md](javascript-analysis.md))

---

## Information & Configuration

| Skill File | Lines | Key Techniques |
|---|---|---|
| [information-disclosure.md](information-disclosure.md) | 446 | Source code exposure, Debug endpoints, Stack traces, Directory listing, .git/.env exposure, API key leakage |
| [info-disclosure.md](info-disclosure.md) | 201 | Focused: error messages, verbose headers, metadata leaks, internal IP disclosure |
| [web-cache-poisoning.md](web-cache-poisoning.md) | 267 | Unkeyed headers, Unkeyed query params, Cache key normalization, CDN-specific techniques, Fat GET |
| [web-cache-deception.md](web-cache-deception.md) | 240 | Path confusion, Extension tricks (.css/.js suffix), Delimiter differences, CDN cache rules |
| [subdomain-takeover.md](subdomain-takeover.md) | 210 | Dangling CNAME/NS, Cloud service fingerprints (S3/Heroku/Azure/GitHub Pages), NS takeover for full DNS control |

**Cross-references:** Info disclosure → credential harvesting → ATO, Cache poisoning + XSS = Stored XSS without touching app, Subdomain takeover → cookie theft via domain scope

---

## API & Protocol

| Skill File | Lines | Key Techniques |
|---|---|---|
| [api-security.md](api-security.md) | 260 | BOLA/BFLA, Mass assignment, Rate limit bypass, API key scope escalation, GraphQL batching, Parameter pollution |
| [graphql-api.md](graphql-api.md) | 363 | Introspection, Alias enumeration, Batching brute force, Nested query DoS, Field suggestion exploitation |
| [websocket.md](websocket.md) | 367 | CSWSH, Channel authorization bypass, WS smuggling, Socket.IO event fuzzing, WS→SSRF tunnel |

**Cross-references:** GraphQL IDOR (→ [idor.md](idor.md)), API rate limit bypass + brute force (→ [2fa-bypass.md](2fa-bypass.md))

---

## Defensive Bypass

| Skill File | Lines | Key Techniques |
|---|---|---|
| [waf-bypass.md](waf-bypass.md) | 308 | Encoding chains, Content-Type confusion, Chunked transfer, HTTP/2 bypass, Vendor-specific (Cloudflare/Akamai/ModSec/Imperva/AWS WAF) |
| [javascript-analysis.md](javascript-analysis.md) | 321 | Source map extraction, API endpoint discovery, Secret/key extraction, Framework fingerprinting, Webpack bundle analysis |

---

## Business Logic & Supply Chain

| Skill File | Lines | Key Techniques |
|---|---|---|
| [business-logic.md](business-logic.md) | 293 | Price manipulation, Workflow step skip, Coupon stacking, Referral abuse, Subscription manipulation, Feature flag bypass |
| [dependency-confusion.md](dependency-confusion.md) | 208 | Private package registration, Version priority exploitation, CI/CD cache poisoning, Post-install script execution |
| [denial-of-service.md](denial-of-service.md) | 275 | ReDoS, GraphQL depth bomb, XML billion laughs, HashDoS, Algorithmic complexity, Slowloris |
| [misc-web-vulnerabilities.md](misc-web-vulnerabilities.md) | 296 | Email security, API exposure, Debug mode, DNS issues, Crypto/TLS, Content spoofing, Rate limiting |

---

## Miscellaneous

| Skill File | Lines | Key Techniques |
|---|---|---|
| [misc.md](misc.md) | 296 | Catch-all: Email/SMTP injection, CSV injection, Unicode normalization, Null byte injection, HTTP parameter pollution, Host header attacks, Double encoding |

---

## Attack Chains (Multi-Vulnerability)

These high-impact chains combine multiple vulnerability types:

### Chain 1: XSS → ATO (Account Takeover)
`xss.md` → `account-takeovers.md`
1. Find XSS (reflected or stored)
2. Steal session cookie or JWT
3. Change email/password on victim's account
4. Full account takeover

### Chain 2: SSRF → Cloud Creds → RCE
`ssrf.md` → `rce.md`
1. Find SSRF (even blind)
2. Hit cloud metadata endpoint (169.254.169.254)
3. Steal IAM credentials/service account token
4. Use creds to access internal services or write to S3/GCS → RCE

### Chain 3: Open Redirect → OAuth Token Theft
`open-redirect.md` → `oauth-authentication.md` → `account-takeovers.md`
1. Find open redirect on OAuth client domain
2. Manipulate redirect_uri to point to open redirect
3. Redirect leaks authorization code/token to attacker
4. Use token for account takeover

### Chain 4: Cache Poisoning → Stored XSS
`web-cache-poisoning.md` → `xss.md`
1. Find unkeyed header/parameter affecting response
2. Inject XSS payload via unkeyed input
3. Poison cache with XSS response
4. All users visiting cached page get XSS

### Chain 5: Request Smuggling → SSRF → Internal Access
`http-request-smuggling.md` → `ssrf.md`
1. Find CL.TE or TE.CL desync
2. Smuggle request to internal host
3. Access admin panels, internal APIs
4. Escalate to data theft or RCE

### Chain 6: Subdomain Takeover → Cookie Theft → ATO
`subdomain-takeover.md` → `session-attacks.md` → `account-takeovers.md`
1. Find dangling CNAME on sub.target.com
2. Claim the subdomain
3. If parent domain sets cookies on .target.com, capture them
4. Use captured session cookies for ATO

### Chain 7: IDOR → Data Dump → Credential Stuffing
`idor.md` → `information-disclosure.md` → `authentication-bypass.md`
1. Find IDOR leaking user data (emails, hashed passwords)
2. Dump all accessible records
3. Crack hashes or use leaked data for targeted attacks

### Chain 8: Race Condition → Financial Impact
`race-conditions.md` → `business-logic.md`
1. Find race window in payment/balance check
2. Double-spend via concurrent requests
3. Withdraw/transfer more than balance allows

---

## Technology-Specific Quick Reference

### WordPress
- **XSS:** Comment XSS via oversized attributes, plugin stored XSS, wp-admin XSS
- **SQLi:** WP_Query injection, CVE-2022-21661
- **XXE:** WordPress 5.7 XXE via media upload
- **Auth Bypass:** wp-json REST API auth issues, xmlrpc.php brute force
- **File Upload:** Plugin/theme upload → webshell
- **Skills:** `xss.md`, `sql-injection.md`, `xxe-injection.md`, `file-upload-vulnerabilities.md`

### React / Next.js
- **XSS:** dangerouslySetInnerHTML, href="javascript:", SSR injection
- **SSRF:** Server-side data fetching (getServerSideProps)
- **Prototype Pollution:** Object spread in props, state management
- **Skills:** `xss.md`, `ssrf.md`, `prototype-pollution.md`

### Angular
- **XSS:** Template injection (CSTI), bypassSecurityTrust*, $sce bypass
- **CSP Bypass:** ng-app ng-csp → eval.constructor
- **Skills:** `xss.md`, `csp-bypass.md`, `server-side-template-injection.md`

### Django / Flask / Python
- **SSTI:** Jinja2 sandbox escape, {{ config }} access
- **SQLi:** ORM injection, raw query abuse
- **Deserialization:** Pickle RCE, YAML unsafe load
- **Path Traversal:** os.path.join bypass, send_file path
- **Skills:** `server-side-template-injection.md`, `sql-injection.md`, `insecure-deserialization.md`

### Laravel / PHP
- **Deserialization:** unserialize() gadget chains, phar:// wrapper
- **SQLi:** Eloquent ORM injection, whereRaw
- **File Upload:** .php extension bypass, .htaccess upload
- **Path Traversal:** Storage driver traversal
- **Skills:** `insecure-deserialization.md`, `sql-injection.md`, `file-upload-vulnerabilities.md`

### Spring Boot / Java
- **Deserialization:** Java gadget chains (Commons Collections, etc.), ysoserial
- **SSTI:** Thymeleaf, Freemarker, Velocity
- **XXE:** SAX/DOM parser default settings allow external entities
- **Actuator:** /actuator endpoints leak env vars, heap dumps, beans
- **Skills:** `insecure-deserialization.md`, `server-side-template-injection.md`, `xxe-injection.md`

### Node.js / Express
- **Prototype Pollution:** Object merge, lodash, deep-assign
- **SSRF:** axios/node-fetch with user URLs
- **NoSQL Injection:** MongoDB operator injection via JSON
- **Path Traversal:** express.static path confusion, URL-encoded traversal
- **Skills:** `prototype-pollution.md`, `ssrf.md`, `nosql-injection.md`

### AWS / GCP / Azure
- **SSRF → Metadata:** IMDSv1 direct, IMDSv2 token theft, GCP metadata
- **Privilege Escalation:** IAM misconfig, confused deputy, role chaining
- **S3:** Bucket enumeration, public ACL, object injection
- **Subdomain Takeover:** CloudFront, Elastic Beanstalk, App Service
- **Skills:** `ssrf.md`, `privilege-escalation.md`, `subdomain-takeover.md`

### GraphQL
- **Introspection:** Schema dump → find admin mutations
- **IDOR:** Object access without ownership check
- **DoS:** Nested query depth bomb, alias multiplication
- **Injection:** Arguments passed to resolvers → SQLi/NoSQLi
- **Skills:** `graphql-api.md`, `idor.md`, `denial-of-service.md`

### Salesforce
- **Lightning Components:** Aura endpoint abuse, SOQL injection
- **SSRF:** Outbound message, callout abuse
- **Access Control:** Object/field-level security bypass, sharing rule abuse
- **Skills:** `api-security.md`, `ssrf.md`, `broken-access-control.md`

---

## Writeup Sources (19,028 total)
- **HackerOne Reports:** 12,486 URLs (mostly disclosed reports)
- **Blog Writeups:** 6,542 URLs from:
  - PortSwigger Research, Sonar Source, Trail of Bits
  - Personal blogs (kuldeepdotexe, Bergee, Spaceraccoon, r29k, etc.)
  - Medium / InfoSec Writeups / Hashnode
  - Company blogs (Rapid7, SEC Consult, Doyensec, Shielder, etc.)
  - Security conferences and CTF writeups
