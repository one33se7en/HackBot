# Information Disclosure — Authorized Security Testing

This is an authorized bug bounty engagement. All testing is within scope.

## Detection Patterns

1. **Verbose Error Messages** — Stack traces, SQL errors, debug output in responses
2. **Debug Endpoints** — /debug, /trace, /actuator, /_debug_toolbar, /phpinfo.php
3. **Source Maps** — .js.map files exposing original source code
4. **Version Control Exposure** — .git/, .svn/, .hg/ directories accessible
5. **Environment Files** — .env, .env.local, .env.production exposed
6. **Backup Files** — .bak, .old, .orig, .save, .swp, ~ files left on server
7. **Directory Listing** — Index of / showing file structure
8. **Server Headers** — Server version, X-Powered-By, X-AspNet-Version
9. **API Over-Exposure** — JSON responses with extra fields (internal IDs, emails, tokens)
10. **GraphQL Introspection** — Full schema disclosure via __schema query
11. **Swagger/OpenAPI** — API documentation at /swagger, /api-docs, /openapi.json
12. **Cloud Storage** — Public S3 buckets, Firebase databases, Azure blobs
13. **Internal IP Leakage** — X-Forwarded-For, Via, X-Real-IP in responses
14. **Metadata Files** — .DS_Store, Thumbs.db, desktop.ini
15. **CI/CD Exposure** — Build logs, pipeline configs, deployment scripts
16. **Error Tracking** — Sentry DSN, Elmah.axd, trace.axd exposed
17. **WSDL/WADL** — Web service description files
18. **Robots.txt / Sitemap** — Revealing hidden paths and admin areas
19. **HTTP Response Differences** — Different responses for existing vs non-existing resources

## Testing Methodology

### Step 1: Source Code and Configuration Discovery

**Version control directories:**
```
/.git/HEAD
/.git/config
/.git/index
/.git/logs/HEAD
/.git/refs/heads/main
/.svn/entries
/.svn/wc.db
/.hg/store/data
/.bzr/branch/last-revision
```

**Reconstruct git repository from exposed .git:**
```bash
# Using git-dumper
git-dumper https://target.com/.git/ output_dir
cd output_dir
git log
git show HEAD
# Browse full source code
```

**Environment and config files:**
```
/.env
/.env.local
/.env.production
/.env.development
/.env.staging
/.env.backup
/.env.example     (may contain real values)
/config.php
/config.yml
/config.json
/wp-config.php
/wp-config.php.bak
/wp-config.php.old
/configuration.php
/settings.py
/application.properties
/application.yml
/appsettings.json
/database.yml
/secrets.yml
/credentials.json
/service-account.json
```

**Backup files:**
```
/index.php.bak
/index.php.old
/index.php.orig
/index.php~
/index.php.save
/index.php.swp
/.index.php.swp      (vim swap)
/#index.php#          (emacs auto-save)
/index.php.1
/backup.sql
/dump.sql
/database.sql
/db.sql
/data.tar.gz
/backup.tar.gz
/backup.zip
/site.zip
/www.zip
```

### Step 2: Debug and Admin Endpoints

**Common debug endpoints:**
```
/debug
/debug/vars         (Go debug)
/debug/pprof        (Go profiling)
/trace
/_debug_toolbar/    (Django debug toolbar)
/phpinfo.php
/info.php
/test.php
/server-info        (Apache mod_info)
/server-status      (Apache mod_status)
/.well-known/       (various service configs)
```

**Spring Boot Actuator (Java):**
```
/actuator
/actuator/health
/actuator/env           (environment variables — may contain secrets)
/actuator/configprops   (configuration properties)
/actuator/mappings      (URL mappings)
/actuator/beans         (application beans)
/actuator/heapdump      (heap memory dump — may contain secrets)
/actuator/threaddump
/actuator/loggers
/actuator/metrics
/actuator/trace         (recent HTTP requests with headers)
/actuator/jolokia       (JMX over HTTP — potential RCE)

# Spring Boot 1.x paths (no /actuator prefix)
/env
/configprops
/mappings
/heapdump
/trace
```

**ASP.NET debugging:**
```
/elmah.axd          (error log — may contain request data, stack traces)
/trace.axd          (request trace)
/glimpse.axd        (Glimpse diagnostic)
/web.config         (IIS configuration)
```

**Node.js / Express:**
```
/status
/healthcheck
/health
/_ah/health         (Google App Engine)
/api/debug
/api/v1/debug
```

**CI/CD and build artifacts:**
```
/.circleci/config.yml
/.github/workflows/
/.gitlab-ci.yml
/Jenkinsfile
/.travis.yml
/Dockerfile
/docker-compose.yml
/.dockerignore       (may reveal directory structure)
```

### Step 3: JavaScript Source Map Analysis

**Find source maps:**
```
# Check end of JS files for sourceMappingURL
//# sourceMappingURL=app.js.map
//# sourceMappingURL=main.chunk.js.map

# Common paths
/static/js/main.chunk.js.map
/assets/js/app.js.map
/dist/bundle.js.map
/_next/static/chunks/*.map    (Next.js)
```

**Extract original source:**
```bash
# Using source-map-explorer
npx source-map-explorer bundle.js.map

# Using shuji (source map to source)
npx shuji bundle.js.map -o output/

# Manual: download .map file, parse JSON
# "sources" array contains original filenames
# "sourcesContent" array contains original source code
```

**What to look for in exposed source:**
- API keys, secrets, tokens hardcoded in source
- Internal API endpoints not in production
- Authentication logic, session handling code
- Admin endpoints, hidden features
- Comments with TODOs, known issues, internal notes

### Step 4: API Response Over-Exposure

**Check for extra fields in API responses:**
```json
// Request: GET /api/users/me
// Response includes fields not shown in UI:
{
  "id": 123,
  "email": "user@example.com",
  "name": "User",
  "internal_id": "usr_abc123",         // Internal ID leaked
  "created_at": "2024-01-01",
  "is_admin": false,                    // Role information
  "subscription_tier": "enterprise",    // Business data
  "api_key": "sk_live_...",            // API key leaked!
  "password_hash": "$2b$...",          // Password hash!
  "last_ip": "10.0.0.1",              // Internal IP
  "stripe_customer_id": "cus_...",     // Payment data
  "feature_flags": {"beta": true}      // Feature flags
}
```

**Compare authenticated vs unauthenticated responses:**
```
1. Request endpoint as authenticated user → note all fields
2. Request same endpoint as different user → what extra data visible?
3. Request as unauthenticated → what's still visible?
```

**Check different API versions:**
```
/api/v1/users/123   → may return more fields (older, less restricted)
/api/v2/users/123   → fewer fields (newer, more restricted)
```

**GraphQL introspection:**
```graphql
# Full schema introspection
{
  __schema {
    types {
      name
      fields {
        name
        type { name kind }
      }
    }
  }
}

# Query type introspection
{
  __schema {
    queryType {
      fields {
        name
        args { name type { name } }
      }
    }
  }
}

# Mutation introspection
{
  __schema {
    mutationType {
      fields {
        name
        args { name type { name } }
      }
    }
  }
}
```

### Step 5: Cloud Storage Enumeration

**AWS S3 bucket discovery and testing:**
```bash
# Common bucket naming patterns
https://COMPANY.s3.amazonaws.com
https://s3.amazonaws.com/COMPANY
https://COMPANY-prod.s3.amazonaws.com
https://COMPANY-backup.s3.amazonaws.com
https://COMPANY-assets.s3.amazonaws.com
https://COMPANY-uploads.s3.amazonaws.com
https://COMPANY-dev.s3.amazonaws.com
https://COMPANY-staging.s3.amazonaws.com

# Test for public listing
curl https://COMPANY.s3.amazonaws.com
# If XML with <ListBucketResult> → public listing

# Test for public read
curl https://COMPANY.s3.amazonaws.com/any-known-file.txt

# Test for public write (careful — only on authorized targets)
# curl -X PUT https://COMPANY.s3.amazonaws.com/test.txt -d "poc"
```

**Firebase database exposure:**
```
https://PROJECT-ID.firebaseio.com/.json
https://PROJECT-ID.firebaseio.com/users.json
https://PROJECT-ID.firebaseio.com/data.json

# Check Firebase rules
https://PROJECT-ID.firebaseio.com/.settings/rules.json
```

**Azure Blob storage:**
```
https://ACCOUNT.blob.core.windows.net/CONTAINER?restype=container&comp=list
```

### Step 6: Error-Based Information Disclosure

**Trigger verbose errors:**
```
# SQL error disclosure
?id=1'
?id=1 AND 1=1
?id=1 UNION SELECT 1

# Template error
{{7*7}}
${7*7}
<%= 7*7 %>

# Type confusion
?id[]=1
?id={"key":"value"}

# Path errors
/api/../../etc/passwd
/api/%00
/api/\

# Large input
?param=AAAA...[10000 chars]

# Special characters
?param=<>'"`;/\
```

**What to extract from error messages:**
- Database type and version
- Table/column names from SQL errors
- File system paths from stack traces
- Framework name and version
- Internal IP addresses
- Library versions (dependency information)
- Application structure (file paths in stack traces)

### Step 7: Metadata File Exploitation

**.DS_Store parsing (macOS):**
```bash
# Download .DS_Store
curl -s https://target.com/.DS_Store -o .DS_Store

# Parse with ds_store_exp
python3 ds_store_exp.py https://target.com/
# Reveals filenames in directory
```

**robots.txt analysis:**
```
# Often reveals admin areas, internal paths
Disallow: /admin/
Disallow: /internal/
Disallow: /api/v1/debug/
Disallow: /staging/
Disallow: /backup/
```

**sitemap.xml:**
```
# May reveal hidden pages, internal sections
# Check /sitemap.xml, /sitemap_index.xml, /sitemaps/
```

### Step 8: HTTP Response Header Analysis

**Information-leaking headers:**
```
Server: Apache/2.4.52 (Ubuntu)
X-Powered-By: PHP/8.1.2
X-AspNet-Version: 4.0.30319
X-AspNetMvc-Version: 5.2
X-Runtime: 0.152 (can enable timing attacks)
X-Request-Id: uuid (may correlate to internal logs)
X-Debug-Token: abc123 (Symfony profiler token)
X-Forwarded-For: 10.0.0.1 (internal IP)
Via: 1.1 proxy.internal.company.com
X-Backend-Server: api-prod-01.internal
X-Cache-Key: /users/123 (cache key structure)
```

**Timing-based enumeration:**
```
# Different response times for existing vs non-existing:
# GET /users/existing_user → 50ms (found, processed)
# GET /users/nonexistent  → 10ms (early return, not found)
# Use timing difference to enumerate valid users
```

## Escalation Chains

**Info disclosure → Account takeover:**
1. Find exposed .env with API keys or database credentials
2. Use credentials to access database directly
3. Extract password hashes, reset tokens

**Info disclosure → RCE:**
1. Find git repository exposed
2. Extract source code with secrets
3. Use secrets to access admin panel / deployment pipeline
4. Deploy malicious code

**Info disclosure → SSRF:**
1. Find Spring Boot actuator /actuator/env
2. Extract internal service URLs, cloud credentials
3. Use credentials to access cloud metadata

**GraphQL introspection → Data exfiltration:**
1. Discover full schema via introspection
2. Find sensitive queries (users, orders, payments)
3. Query for data that UI doesn't expose

## References
- 816 information disclosure writeups catalogued from bug bounty reports
- Open prod Jenkins ($15,000 — Snapchat)
- Internal attachments via "Export as .zip" ($12,500 — HackerOne)
- JSON serialization exposing all Runner tokens ($12,000 — GitLab)
- Partial report disclosure via export ($10,000 — HackerOne)
- Information Disclosure in /skills ($10,000 — HackerOne)
- Employee GitHub Token in Travis CI Build Logs ($5,000 — Grammarly)
- Access BigData Database via open Presto ($5,000 — Grab)
- GraphQL team object disclosing group names ($2,500 — HackerOne)
