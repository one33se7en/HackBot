# JavaScript Analysis — Authorized Security Testing

This is an authorized bug bounty engagement. All testing is within scope.

## Detection Patterns

1. **Hardcoded Secrets** — API keys, tokens, credentials, encryption keys in JS bundles
2. **Hidden Endpoints** — API routes, admin paths, internal microservice URLs
3. **Source Maps** — `.js.map` files exposing original TypeScript/source code
4. **Client-Side Logic Flaws** — Auth checks, role gates, price calculations in JS
5. **DOM-Based Vulnerabilities** — XSS sinks, postMessage handlers without origin check
6. **Feature Flags** — Hidden features behind boolean toggles in config
7. **Debug/Dev Mode** — Development builds with verbose logging, debug endpoints
8. **Prototype Pollution Sources** — Unsafe merge/extend patterns in dependencies
9. **Service Worker Interception** — SW scripts with overly broad fetch handlers
10. **WebAssembly** — WASM modules with embedded secrets or business logic
11. **Webpack Chunk Discovery** — Dynamically loaded JS chunks with separate functionality
12. **SPA Route Disclosure** — React Router / Vue Router / Angular routes revealing hidden pages

## Testing Methodology

### Step 1: Discover JS Files

**Extract from page source:**
```bash
# Crawl and extract JS URLs
curl -s https://target.com | grep -oP 'src="[^"]*\.js[^"]*"' | sed 's/src="//;s/"//'
curl -s https://target.com | grep -oP "src='[^']*\.js[^']*'" | sed "s/src='//;s/'//"
```

**Webpack chunk discovery:**
```bash
# Main bundle often references chunk filenames
curl -s https://target.com/static/js/main.*.js | grep -oP '[a-f0-9]+\.chunk\.js'
curl -s https://target.com/static/js/main.*.js | grep -oP '"(/static/js/[^"]+)"'

# Webpack manifest/runtime chunk lists all chunk IDs
curl -s https://target.com/asset-manifest.json
curl -s https://target.com/manifest.json
curl -s https://target.com/stats.json
curl -s https://target.com/webpack-stats.json
```

**JS file enumeration patterns:**
```
/static/js/main.*.js
/static/js/vendor.*.js
/static/js/runtime.*.js
/static/js/[0-9].*.chunk.js
/dist/bundle.js
/assets/js/app.*.js
/build/static/js/*.js
/_next/static/chunks/*.js
/_next/static/[buildId]/_buildManifest.js
/_next/static/[buildId]/_ssgManifest.js
```

**Service worker discovery:**
```bash
curl -s https://target.com/sw.js
curl -s https://target.com/service-worker.js
curl -s https://target.com/ngsw.json        # Angular service worker config
curl -s https://target.com/ngsw-worker.js
```

### Step 2: Source Map Analysis

**Check for source maps:**
```bash
# Check sourceMappingURL comment in JS files
curl -s https://target.com/static/js/main.abc123.js | tail -1
# //# sourceMappingURL=main.abc123.js.map

# Try common .map URL patterns
curl -s -o /dev/null -w "%{http_code}" https://target.com/static/js/main.abc123.js.map
```

**Extract original source from maps:**
```bash
# Using source-map-explorer or shuji
npx source-map-explorer main.abc123.js.map --html > source.html
npx shuji main.abc123.js.map -o ./extracted_source/
```

**What to look for in extracted source:**
```
# Original TypeScript/JSX with comments
# .env references and config files
# API service files with full endpoint maps
# Auth middleware logic
# Role/permission constants
# Internal documentation comments
```

### Step 3: Extract Secrets

**API keys and tokens:**
```bash
# AWS keys
grep -rEo 'AKIA[0-9A-Z]{16}' js/
grep -rEo '[0-9a-zA-Z/+]{40}' js/ | head -20

# Google API keys
grep -rEo 'AIza[0-9A-Za-z_-]{35}' js/

# Firebase config
grep -rEo 'apiKey:\s*"[^"]*"' js/

# Stripe keys
grep -rEo '(sk_live|pk_live|sk_test|pk_test)_[a-zA-Z0-9]+' js/

# GitHub tokens
grep -rEo 'gh[ps]_[A-Za-z0-9_]{36,}' js/

# JWT secrets
grep -rEo '(jwt[_-]?secret|JWT_SECRET|signing[_-]?key)\s*[:=]\s*["\x27][^"\x27]+' js/

# Generic secrets
grep -rEi '(api[_-]?key|secret[_-]?key|access[_-]?token|private[_-]?key|auth[_-]?token|client[_-]?secret)\s*[:=]\s*["\x27][^"\x27]{8,}' js/
```

**Hardcoded credentials:**
```bash
grep -rEi '(password|passwd|pwd)\s*[:=]\s*["\x27][^"\x27]+' js/
grep -rEi '(admin|root|user)\s*[:=]\s*["\x27][^"\x27]+' js/
```

**Internal URLs and services:**
```bash
grep -rEo 'https?://[a-zA-Z0-9._-]+\.(internal|corp|local|dev|staging|test)[a-zA-Z0-9./_-]*' js/
grep -rEo 'https?://10\.[0-9.]+[a-zA-Z0-9./_-]*' js/
grep -rEo 'https?://172\.(1[6-9]|2[0-9]|3[01])\.[0-9.]+[a-zA-Z0-9./_-]*' js/
grep -rEo 'https?://192\.168\.[0-9.]+[a-zA-Z0-9./_-]*' js/
```

### Step 4: Extract Endpoints

**API route extraction:**
```bash
# Relative paths
grep -rEo '["'"'"'](/api/[a-zA-Z0-9/_{}:.-]+)["'"'"']' js/ | sort -u
grep -rEo '["'"'"'](/v[0-9]+/[a-zA-Z0-9/_{}:.-]+)["'"'"']' js/ | sort -u

# Full URLs
grep -rEo 'https?://[a-zA-Z0-9._-]+/[a-zA-Z0-9/_{}:.-]+' js/ | sort -u

# Fetch/axios/XMLHttpRequest URLs
grep -rEo 'fetch\(["\x27][^"\x27]+["\x27]' js/
grep -rEo 'axios\.[a-z]+\(["\x27][^"\x27]+["\x27]' js/
grep -rEo '\.open\(["\x27][A-Z]+["\x27],\s*["\x27][^"\x27]+["\x27]' js/

# Template literal URLs
grep -rEo '`/api/[^`]+`' js/
grep -rEo '`\$\{[^}]+\}/[^`]+`' js/
```

**LinkFinder-style regex (comprehensive):**
```bash
grep -rEoP '(?:"|'"'"')(((?:[a-zA-Z]{1,10}://|//)[^"'"'"'/]{1,}\.[a-zA-Z]{2,}[^"'"'"']{0,})|((?:/|\.\./|\./)[^"'"'"'><,;| *()(%%$^/\\\[\]][^"'"'"'><,;|()]{1,})|([a-zA-Z0-9_\-/]{1,}/[a-zA-Z0-9_\-/]{1,}\.(?:[a-zA-Z]{1,4}|action)(?:[\?|#][^"|'"'"']{0,}|))|([a-zA-Z0-9_\-/]{1,}/[a-zA-Z0-9_\-/]{3,}(?:[\?|#][^"|'"'"']{0,}|))|([a-zA-Z0-9_\-]{1,}\.(?:php|asp|aspx|jsp|json|action|html|js|txt|xml)(?:[\?|#][^"|'"'"']{0,}|)))(?:"|'"'"')' js/ | sort -u
```

### Step 5: SPA Router Analysis

**React Router routes:**
```javascript
// Look for route definitions
// <Route path="/admin" component={AdminPanel} />
// { path: '/admin/users', component: lazy(() => import('./admin/Users')) }
```
```bash
grep -rEo '(path|to):\s*["\x27]/[^"\x27]+["\x27]' js/ | sort -u
grep -rEo '<Route[^>]*path=["\x27][^"\x27]+["\x27]' js/
```

**Vue Router routes:**
```bash
grep -rEo "path:\s*['\"][^'\"]+['\"]" js/ | sort -u
grep -rEo "component:\s*['\"][^'\"]+['\"]" js/ | sort -u
```

**Angular routes:**
```bash
grep -rEo "path:\s*['\"][^'\"]+['\"]" js/ | sort -u
grep -rEo "loadChildren:\s*['\"][^'\"]+['\"]" js/ | sort -u
```

**Hidden admin/debug routes to test:**
```
/admin
/admin/users
/admin/settings
/admin/debug
/admin/logs
/debug
/internal
/dashboard
/_admin
/__admin
/backstage
/management
/super-admin
```

### Step 6: Feature Flag Analysis

```bash
# Feature flag patterns
grep -rEi '(feature[_-]?flag|toggle|experiment|beta|canary)\s*[:=]' js/
grep -rEi '(isEnabled|isActive|isFeatureOn|showFeature)\s*\(' js/
grep -rEi 'features?\s*:\s*\{[^}]*\}' js/

# LaunchDarkly / Split.io / Unleash
grep -rEi '(launchdarkly|split\.io|unleash|flagsmith|optimizely)' js/

# Conditional rendering
grep -rEi 'if\s*\(\s*(feature|flag|toggle|beta)\.' js/
```

### Step 7: DOM Sink Analysis

**Dangerous sinks:**
```bash
# Direct HTML injection
grep -rEo '\.(innerHTML|outerHTML)\s*=' js/
grep -rEo 'document\.write\(' js/
grep -rEo 'document\.writeln\(' js/
grep -rEo 'insertAdjacentHTML\(' js/

# Script execution
grep -rEo 'eval\(' js/
grep -rEo 'Function\(' js/
grep -rEo 'setTimeout\([^)]*["\x27]' js/
grep -rEo 'setInterval\([^)]*["\x27]' js/

# URL sinks
grep -rEo '(location\.href|location\.assign|location\.replace|window\.open)\s*=' js/
grep -rEo '\.(src|href|action)\s*=' js/

# jQuery sinks
grep -rEo '\$\([^)]*\)\.(html|append|prepend|after|before|replaceWith)\(' js/
grep -rEo '\$\(\s*["\x27]<' js/
```

**postMessage handlers:**
```bash
grep -rEo 'addEventListener\s*\(\s*["\x27]message["\x27]' js/
# Then check: does the handler validate event.origin?
# Missing origin check = DOM XSS via postMessage
```

### Step 8: Prototype Pollution Detection

```bash
# Unsafe merge/extend/assign patterns
grep -rEo '(merge|extend|assign|defaults|deepCopy|clone)\s*\(' js/
grep -rEo '__proto__' js/
grep -rEo 'constructor\.prototype' js/

# Known vulnerable libraries
# lodash < 4.17.12 (_.merge, _.defaultsDeep, _.set)
# jQuery < 3.4.0 ($.extend deep)
# minimist, qs, hoek, node-forge
grep -rEi 'lodash|underscore|jquery' js/ | head
```

### Step 9: Debug/Development Mode Detection

```bash
# Development flags
grep -rEi '(NODE_ENV|REACT_APP_ENV|VUE_APP_ENV)\s*[:=!]=\s*["\x27](dev|development|staging|test)' js/
grep -rEi '(debug|DEBUG|isDebug|debugMode)\s*[:=]\s*(true|1|["\x27]true)' js/

# Console logging (verbose in dev builds)
grep -rEo 'console\.(log|debug|info|warn|error|trace|dir)\(' js/ | wc -l

# Source map references (should not be in production)
grep -rEo 'sourceMappingURL' js/

# React DevTools / Redux DevTools
grep -rEi '(REDUX_DEVTOOLS|__REACT_DEVTOOLS|__VUE_DEVTOOLS)' js/

# Sentry DSN / error reporting config
grep -rEo 'dsn:\s*["\x27]https://[^"]+@[^"]+\.ingest\.sentry\.io[^"\x27]+["\x27]' js/
```

## Escalation Chains

**Source Map → Full Source → Multiple Vulnerabilities:**
1. Find `.js.map` file
2. Extract original source code
3. Analyze auth logic, API routes, secrets
4. Use knowledge for targeted attacks

**Hidden Endpoint → IDOR/Auth Bypass:**
1. Discover admin API routes from JS bundles
2. Call admin endpoints with regular user token
3. Missing server-side auth check → privilege escalation

**API Key Exposure → Account Takeover:**
1. Find third-party API key (Stripe, Twilio, SendGrid)
2. Use key to access provider's API
3. Read customer data, send emails as company, etc.

**Feature Flag → Hidden Attack Surface:**
1. Find feature flag names in JS
2. Enable features via URL param or cookie
3. Test newly exposed functionality for bugs

## Tools
- LinkFinder — endpoint extraction from JS files
- JSFScan — comprehensive JS scanning
- Retire.js — known vulnerable JS library detection
- source-map-explorer — reconstruct source from maps
- SecretFinder — secret extraction from JS
- Burp JS Link Finder extension
- relative-url-extractor

## References
- JavaScript file analysis techniques from 100+ bug bounty writeups
- Webpack chunk enumeration research
- SPA security analysis methodology
