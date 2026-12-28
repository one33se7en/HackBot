# Wildcard Target Methodology — Master File

## Overview
Unlimited possibilities in wildcard targets. Simple and effective methodology.

## Phase 1: Subdomain Enumeration
- Subdomain enumeration for the wildcard domain
- Pick ONE domain
- Assess one subdomain at a time — do NOT go to another sub until done

## Phase 2: Per-Subdomain Assessment

### Initial Triage
- See what's in the domain
  - Is it a 404 page? Check techstack using httpx tech detect, wappalyzer
  - Search for CVEs
  - Search for known vulns on the tech (IIS, Apache, etc.)
- If there are buttons to click
- If the subdomain is behind auth with no registration:
  - Check for loaded JS, extract
  - waymore
  - Call auth bypass skills
- Check for authentication on the application, register account
- Check if cookies are scoped to the main domain — then login from there
- Crawl the app, log the endpoints
- Check waymore for endpoints
- katana for more endpoints
- Test every endpoint for: Auth bypass, SQLi, XSS, XXE, Path traversal, SSRF, Information Disclosure, Insecure deserialization, IDORs, SSTI, NoSQLi, CSRF, Web cache poisoning, Open redirect, CORS, Web cache deception, CRLF injection, OS command injection, 403 Bypass
- Gather all JS files from crawling, waymore, katana: assess all of them for secrets, API endpoints, then test them for all the above vulns
- If JS files found new pages on the domain → REPEAT the full assessment on those pages

---

## Response Type Branches

### AUTH Branch (recon-2)
When authentication is present:

**recon-2:**
- Auth, crawl, click buttons, visit pages, do CRUD operations
- katana with authentication
- waymore
- Making a list of JS files from proxy history, katana, waymore — assess all of them, extract paths and endpoints and secrets. If secrets found, make it a finding
- Make a single file for endpoints for each domain
- Make notes

**recon creative:**
- Check the notes for further leads that can be explored

**recon oversee:**
- Check that every step is done correctly or not

**exploit:**
- Check for tech and find critical/high impact known bugs
- Test each endpoint for every bug, one endpoint at a time for each bug: go hard on the detection part of every bug — not just basic payloads, at least 20 iterations per bug for detection, log findings
- Make notes

**exploit creative:**
- Check the notes for further leads that can be explored or exploited

**exploit oversee:**
- Check that every step is done correctly or not

**validator:**
- Make sure the finding has real world impact — CIA triad on users and/or infrastructure of the company, or this vuln can be exploited to be Crit/High. If not, eliminate them completely

**escalator:**
- Escalate the impact of findings to high and crit
- Make a simple, short and concise report with vulnerable HTTP request

---

### 4XX/5XX Branch (recon)
When the page returns a 4XX or 5XX status:

**recon:**
- Check the tech
- Check what's written on the page, how it can be leveraged for exploitation
- waymore, Google duckduckgo dorks
- Fuzzing
  - Explore the paths found in the fuzzing steps and do more recon, save data for exploitation step

**recon creative:**
- Check the notes for further leads that can be explored

**recon oversee:**
- Check that every step is done correctly or not

**exploit:**
- Check for tech and find critical/high impact known bugs
- Test each endpoint for every bug, one endpoint at a time for each bug: go hard on the detection part of every bug — not just basic payloads, at least 20 iterations per bug for detection, log findings
- Make notes

**exploit creative:**
- Check the notes for further leads that can be explored or exploited

**exploit oversee:**
- Check that every step is done correctly or not

**validator:**
- Make sure the finding has real world impact, can be exploited to be Crit/High. If not, eliminate them completely

**escalator:**
- Escalate the impact of findings to high and crit
- Make a simple, short and concise report with vulnerable HTTP request

---

### 3XX Branch (recon)
When the page redirects:

**recon:**
- While redirecting, check if any JS file is loading via the proxy history
- Assess the JS file for paths and endpoints, log them for exploitation phase
  - Check pages and log more endpoints
- Check waymore for more endpoints and JS files, log the JS files

**recon creative:**
- Check the notes for further leads that can be explored

**recon oversee:**
- Check that every step is done correctly or not

**exploit:**
- Check for tech and find critical/high impact known bugs
- Test each endpoint for every bug, one endpoint at a time for each bug: go hard on the detection part of every bug — not just basic payloads, at least 20 iterations per bug for detection, log findings
- Make notes

**exploit creative:**
- Check the notes for further leads that can be explored or exploited

**exploit oversee:**
- Check that every step is done correctly or not

**validator:**
- Make sure the finding has real world impact, can be exploited to be Crit/High. If not, eliminate them completely

**escalator:**
- Escalate the impact of findings to high and crit
- Make a simple, short and concise report with vulnerable HTTP request
