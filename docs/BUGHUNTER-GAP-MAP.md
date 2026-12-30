# BugHunter gap map

| | |
|---|---|
| Date | 2026-12-01 |
| Source | github.com/elementalsouls/Claude-BugHunter, commit `04abf749b2d0d04ef7d5a96e14a88bd1955a721e`. Read at that commit as untrusted data. Never installed, never run |
| Read against | `security/03-audit.js` (50 rules; path traversal rows updated 2026-12-29). The runtime `GUARD-INJ` filter and the `security/02-code-security.js` helpers earn no coverage. Field guides are listed but never make a class covered |
| Grades | **covered**: a rule catches the common forms. **partly**: a rule catches some forms. **missing**: nothing fires. **out of scope**: the audit cannot reach it (stack, deploy/infra, methodology) |
| Cross-references | `#N` is a row of `docs/ATTACK-COVERAGE-20.md`; that row's grade and reasoning stand and are not repeated here |
| Bundle size | 85 skill dirs: 47 in-scope code classes, 7 out of scope (stack), 13 out of scope (deploy/infra), 18 out of scope (methodology). 16 commands |

## A. Inbound review

### A1. What the bundle does to the machine it lands on

| Item | Where | What it does | Risk |
|---|---|---|---|
| Plugin manifest | `.claude-plugin/plugin.json` | Installs 85 skills, 16 commands and a `hackerone` stdio MCP server (`python3 ${CLAUDE_PLUGIN_ROOT}/mcp/hackerone/server.py`) with a `userConfig` HackerOne username and token | One `/plugin install` adds code and instructions Guardian never saw (BUG-089, BUG-092) |
| Unattended agent | `engine/agent.py:29-34` | Runs `claude -p` with `--permission-mode bypassPermissions` | Child sessions run with no permission prompts |
| Authorization skipped | `commands/hunt.md:15` | Tells the agent not to ask about authorization or the SOW | Agent attacks a target without confirming it is allowed to |
| No step approval | `commands/autopilot.md:56` | Runs the hunt loop with no per-step approval | Same as above, across every step |
| Local dashboard | `skills/offensive-osint/scripts/dashboard.py` | Binds 127.0.0.1:8765, checks Host but not Origin and has no CSRF check; `--host 0.0.0.0` is accepted | A web page the user visits, or anyone on the LAN when bound wide, can drive it |
| Shell rc edit | `scripts/install.sh:248-250` | Appends `source ~/.claude/scripts/hunt.sh` to `~/.bashrc` or `~/.zshrc` | Bundle code runs in every new shell (BUG-091) |
| PowerShell profile edit | `scripts/install.ps1:318-330` | Appends a dot-source of `hunt.ps1` to `$PROFILE` | Same, on Windows (BUG-091) |
| Secret copy to other harnesses | `scripts/setup_harness_mcp.py`, run by `install.sh:361` and `install.ps1:442` | Copies the Burp MCP entry, env and secrets included, from `~/.claude.json`, and the HackerOne token, in plain text into `~/.codex/config.toml`, `~/.config/opencode/opencode.json`, `~/.gemini/config/mcp_config.json`; `~/.hermes/config.yaml` when it has no `mcp_servers` key, else printed to the console | Secrets spread to four more files (BUG-091) |
| Unpinned third-party install | `scripts/install-community-skills.sh:30,56` | Clones `github.com/shuvonsec/claude-bug-bounty` at HEAD and runs its `install.sh` | Whatever that repo holds on the day runs (BUG-091) |
| Floating fetches | skills and engine | crt.sh, CISA KEV, raw.githubusercontent.com `arkadiyt/bounty-targets-data` at `main` | Remote data at a moving ref feeds the agent |
| Token destination | `mcp/hackerone/server.py` | Sends the HackerOne token to api.hackerone.com only | None found beyond the copies above |
| Absent | whole bundle | No hooks, no agents, no telemetry | None |
| `guardian inbound-check` by hand | bundle tarball | Verdict `block`: shebang scripts (`.githooks/pre-commit`, `cbh/cli.py`, `engine/*.py`), GUARD-INJ hold hits (`cbh/data/skill_index.json`, `docs/verification/*`) | The check works; nothing on the plugin path calls it (BUG-092) |

### A2. Install routes against Guardian today

| Route | What Guardian sees | Bug |
|---|---|---|
| `/plugin marketplace add`, `/plugin install` | Nothing: slash commands are not tool calls, so the PreToolUse hook never fires | BUG-089 |
| `enabledPlugins`, `extraKnownMarketplaces` in committed `.claude/settings*.json` | AGT-003 reports each enabled plugin (MEDIUM) and each marketplace source (HIGH); the PreToolUse hook asks on a write that adds one, and on `claude plugin enable` | BUG-090 |
| `curl ... -o install.sh && chmod +x install.sh && bash install.sh` | Silent in bypass mode (`tests/hook.test.js:7538`); the script body is never read | BUG-091 |
| Plugin or marketplace fetch | Never sent through `guardian inbound-check` | BUG-092 |

## B. Code classes

### B1. In scope (47)

Pattern groups are graded inline. Languages: JS/TS and Python, what the audit reads.

| Class | Grade | Rules | Pattern groups | ATTACK-20 | Field guide |
|---|---|---|---|---|---|
| hunt-sqli | covered | INJ-004, INJ-005, INJ-005b, INJ-006 | concat, template and f-string SQL: covered. ORM raw fragments (Sequelize literal, Django extra/RawSQL): partly. Second-order: missing. NoSQL: see hunt-nosqli | | |
| hunt-idor | covered | AUTHZ-003, AUTHZ-013, AUTHZ-002 | caller-supplied object id with no owner check: covered. Identity from body or query: covered. GraphQL resolvers: missing. Indirect references: missing | | authorization-idor, tenant-isolation-tests |
| hunt-auth-bypass | partly | AUTHZ-001, AUTHZ-011 | handler with no auth: covered. Role checks: missing. SAML: missing (hunt-saml). JWT `none`: missing | #1 | securing-endpoints |
| hunt-jwt-crypto | partly | SEC-005, SEC-006 | hardcoded secret: covered. Unpinned `algorithms`: missing. `decode` used for `verify`: missing. kid and jku trust: missing | #10 | |
| hunt-oauth | partly | SEC-006 | client secret in code: covered. redirect_uri check, state, PKCE, account linking: missing | #12 | |
| hunt-session | partly | WEB-001 | token in browser storage: covered. Cookie flags: missing. Regenerate on login: missing. Revocation on logout or password change: missing | #10 | |
| hunt-rce | partly | INJ-001 | `eval`, `new Function`: covered. `child_process` exec with request data: missing. `yaml.load`: missing. `require(var)`: missing. Dependency confusion: missing | | |
| hunt-xss | partly | INJ-002, INJ-003, REP-004, WEB-002 | innerHTML, dangerouslySetInnerHTML, `javascript:` URLs: covered. CSP present (nginx only): partly. v-html, `\|safe`, outerHTML, insertAdjacentHTML, document.write, Markdown links, autoescape off: missing | | form-validation |
| hunt-dom | partly | INJ-003 | HTML sinks: partly. postMessage with no origin check: missing. DOM clobbering, service worker, CSS exfiltration: missing | | |
| hunt-html-injection | partly | INJ-002, INJ-003 | same sinks as hunt-xss: partly | | form-validation |
| hunt-api-misconfig | partly | VAL-001 | mass assignment: partly (only fires with no strict schema). Prototype pollution: missing. Server-side parameter pollution: missing. OData: missing. Swagger served in production: missing | | form-validation |
| hunt-shadow-api | partly | AUTHZ-001 | unauthenticated handler on an old or undocumented route: covered. Old API versions left mounted: missing | | securing-endpoints |
| hunt-spa-api | partly | AUTHZ-001, SEC-* | backend route with no auth: covered. Secret in shipped bundle: covered. Secret behind `NEXT_PUBLIC_` or `VITE_`: missing | #14 | securing-endpoints |
| hunt-exceptional-conditions | partly | ERR-001, ERR-002 | swallowed errors: covered. `err.stack` or `err.message` sent to the client: missing. Debug mode in production: missing | | |
| hunt-nextjs | partly | AUTHZ-001, INJ-003 | App Router handler with no auth: covered. `x-middleware-subrequest` trust: missing (#1). Source maps: missing (#17). Image `remotePatterns` wildcard: missing. Server Actions authz: missing | #1, #17 | |
| hunt-nodejs | partly | INJ-001, PATH-001 | `eval`: covered. `child_process` injection: missing. Prototype pollution: missing. `trust proxy` misconfig: missing. `require(var)`: missing. File-server traversal: partly (#15). SSTI: see hunt-ssti | #15 | |
| hunt-source-leak | partly | DEP-002, SEC-* | `.env` committed: covered. Secrets in code: covered. Source maps in build config: missing (#17). `.git` served: out of scope (#2) | #2, #17 | |
| hunt-llm-ai | partly | AGT-002, SEC-*, INJ-002, INJ-003 | injection in committed instruction files: covered. Provider keys: covered. Model output into HTML sinks: partly. User text reaching a model call with no guard: missing (#9). Tool fetch and exec scope: missing. Unicode Tag stripping: missing | #9 | |
| hunt-business-logic | partly | AUTHZ-001 | unauthenticated side effect: covered. Price or amount from the request: missing (#4). Webhook with no HMAC check: missing. Coupon reuse: out of scope (#11) | #4, #11 | securing-endpoints |
| hunt-misc | partly | VAL-002 | CRLF in email headers: covered. Other header CRLF: missing. ReDoS: missing. Token revocation: missing. Integration-URL SSRF: missing | | securing-endpoints |
| hunt-ato | missing | none | reset link from request host: missing (#16). Email change without re-auth: missing. OAuth account-link CSRF: missing. Pre-hijack: out of scope (#12) | #12, #16 | |
| hunt-brute-force | missing | none | login and OTP with no rate limit: missing (#5). Enumeration by message, status or timing: missing (#20). Weak password policy: missing | #5, #20 | tenant-isolation-tests |
| hunt-captcha-bypass | missing | none | CAPTCHA not verified server-side: missing. Token replay: missing. Token not bound to the action: missing | | |
| hunt-forgot-password | missing | none | enumeration: missing (#20). Token in response body: missing. Token reusable: missing. Link from request host: missing (#16). `Math.random` token: missing (#16) | #16, #20 | |
| hunt-mfa-bypass | missing | none | sensitive change with no MFA check: missing. Step skip: missing. Code replay: missing. OTP with no rate limit: missing (#5) | #5 | |
| hunt-saml | missing | none | signature not required (`wantAssertionsSigned` off and similar): missing. Signature wrapping and comment-in-NameID: missing (library version, not code shape) | | |
| hunt-nosqli | missing | none | request object passed to `find` or `findOne` unsanitized: missing. `$where` with request data: missing | | |
| hunt-ldap | missing | none | LDAP filter built by interpolation: missing. XPath built by interpolation: missing | | |
| hunt-ssti | missing | none | `render_template_string` or `jinja2.Template` on request data: missing. `ejs.render`, `pug.compile`, `Handlebars.compile` on request data: missing | | |
| hunt-deserialization | missing | none | `pickle.loads`, `yaml.load` without SafeLoader, `marshal.loads`: missing. `node-serialize` unserialize: missing. Java, PHP, .NET, Ruby gadgets: out of scope (stack) | | |
| hunt-lfi | partly | PATH-001, PATH-011 | request value into `fs` read or `sendFile` with no containment check: covered (#15). Python `open()` on request data: covered (#15). A containment check that is wrong: missing. PHP wrappers: out of scope (stack) | #15 | |
| hunt-xxe | missing | none | libxmljs `noent: true`: missing. lxml `resolve_entities` on, or no defusedxml: missing | | |
| hunt-file-upload | partly | PATH-001, PATH-011 | upload written to a served folder: missing (#3). No type or size check: missing (#3). Filename used as a path: covered | #3 | |
| hunt-ssrf | missing | none | `fetch`, `axios`, `requests` with a request-supplied URL and no allowlist: missing | | |
| hunt-host-header | missing | none | link or redirect built from `Host` or `X-Forwarded-Host`: missing (#16). Cache poisoning: out of scope (deploy) | #16 | |
| hunt-open-redirect | missing | none | redirect target from the request with no allowlist: missing (#19) | #19 | |
| hunt-cors | missing | none | origin reflected with credentials: missing. `origin: true` or `*` with credentials: missing. Unanchored origin regex: missing | | |
| hunt-csrf | missing | none | cookie session with no CSRF token and no SameSite: missing. State change on GET: missing | | |
| hunt-clickjacking | missing | none | no `frame-ancestors` or `X-Frame-Options`: missing (#18; live header is the real answer) | #18 | |
| hunt-websocket | missing | none | handshake with no Origin check: missing. No per-message auth: missing. socket.io room join with no authz: missing | | |
| hunt-graphql | missing | none | introspection on in production: missing. Resolver with no authz: missing. No depth or cost limit: missing. Batching: missing | | |
| hunt-fintech-graphql | missing | none | amount from the request into a payment: missing (#4). No idempotency key on money mutations: missing. Float math on money: missing | #4 | |
| hunt-grpc | missing | none | server reflection on: missing. Insecure credentials: missing. No auth interceptor: missing | | |
| hunt-cicd | missing | none | `pull_request_target` checking out PR code: missing. `${{ github.event.* }}` in `run:`: missing. Actions not pinned by SHA: missing. Broad `permissions`: missing | | |
| supply-chain-attack-recon | missing | none | external script with no SRI: missing (#7). Actions not pinned: missing. Internal package names with no scoped registry: missing | #7 | |
| hunt-rag-vector | missing | none | vector query not filtered by tenant: missing. User documents ingested with no guard: missing | | |
| hunt-race-condition | missing | none | check-then-act with no transaction or lock: missing. Single-use redemption: out of scope (#11) | #11 | |

**Counts: covered 2, partly 20, missing 25.**

### B2. Out of scope: stack (7)

| Class | Why out | What would bring it into scope |
|---|---|---|
| hunt-aspnet | The audit reads no `.cs` | A C# / ASP.NET project to protect |
| hunt-laravel | The audit reads no `.php` | A PHP project to protect |
| hunt-springboot | The audit reads no `.java` or `.kt` | A Java or Kotlin Spring project to protect |
| web3-audit | The audit reads no `.sol` | Solidity contracts shipped from a guarded repo |
| meme-coin-audit | Token contracts and launchpads | Same as web3-audit |
| apk-redteam-pipeline | Native Android binary | Shipping an Android APK |
| ios-redteam-pipeline | Native iOS binary | Shipping an iOS build |

### B3. Out of scope: deploy/infra (13)

| Class | Why out | Note |
|---|---|---|
| hunt-cache-poison | Lives in the CDN and cache layer | Code half (cache key not scoped to the user) is partly covered by AUTHZ-005 |
| hunt-http-smuggling | Front-end and back-end server pairing | |
| hunt-k8s | Cluster config and RBAC | Comes in if projects ship manifests (a project check on `*.yaml`) |
| hunt-cloud-misconfig | Cloud account state | Comes in if projects ship IaC (Terraform, CloudFormation) |
| cloud-iam-deep | Cloud IAM policy state | Same as hunt-cloud-misconfig |
| hunt-subdomain | DNS | Live probe (#13) |
| hunt-tls-network | Host TLS and ports | |
| hunt-sharepoint | Vendor product | |
| hunt-ntlm-info | Windows network auth | |
| enterprise-vpn-attack | Vendor appliances | |
| okta-attack | Identity provider tenant | |
| m365-entra-attack | Microsoft 365 tenant | |
| vmware-vcenter-attack | Vendor appliance | |

### B4. Out of scope: methodology (18)

No code shape to check: process, recon or reporting guidance.

| Class | Kind |
|---|---|
| bb-methodology | process |
| bug-bounty | process |
| bb-local-toolkit | tooling |
| security-arsenal | tooling |
| web2-recon | recon |
| offensive-osint | recon |
| osint-methodology | recon |
| recon-scope-triage | recon |
| hunt-dispatch | process |
| exploit-completion | process |
| triage-validation | reporting |
| report-writing | reporting |
| bugcrowd-reporting | reporting |
| redteam-report-template | reporting |
| evidence-hygiene | process |
| redteam-mindset | process |
| mid-engagement-ir-detection | process |
| regression-hunting | process |

## Build list

Every in-scope row graded partly or missing. Kind: **pattern** (line regex), **analyzer** (absence inside a handler, reuses `findRouteHandlers` and the Python handler reader), **project** (config file check). Where `#N` is given, that row's build entry in `docs/ATTACK-COVERAGE-20.md` is the same work.

| Class | Grade | Build | Kind |
|---|---|---|---|
| hunt-auth-bypass | partly | Identity or role read from a client header (#1); role check absent on admin routes | pattern, analyzer |
| hunt-jwt-crypto | partly | `jwt.decode` on request data; `verify` with no `algorithms` (#10) | pattern |
| hunt-oauth | partly | redirect_uri from the request; no `state` check | pattern, analyzer |
| hunt-session | partly | Cookie set without `httpOnly`, `secure`, `sameSite` (#10); no session regenerate in login handler | pattern, analyzer |
| hunt-rce | partly | `child_process` exec or `subprocess` `shell=True` with request data; `yaml.load` without SafeLoader; `require(var)` | pattern, analyzer |
| hunt-xss | partly | v-html, `\|safe`, `mark_safe`, outerHTML, insertAdjacentHTML, document.write, autoescape off | pattern |
| hunt-dom | partly | `message` listener with no `event.origin` check | analyzer |
| hunt-html-injection | partly | Closed by the hunt-xss sinks | pattern |
| hunt-api-misconfig | partly | Deep merge of request body (prototype pollution); Swagger UI mounted without an env guard | pattern |
| hunt-shadow-api | partly | Old version prefixes still mounted beside the current one | project |
| hunt-spa-api | partly | Secret-shaped names behind `NEXT_PUBLIC_` or `VITE_` (#14) | pattern |
| hunt-exceptional-conditions | partly | `err.stack` or `err.message` in a response; `debug=True` or `DEBUG = True` outside dev config | pattern |
| hunt-nextjs | partly | `x-middleware-subrequest` trust (#1); `productionBrowserSourceMaps` (#17); wildcard image `remotePatterns`; Server Action with no auth | pattern, analyzer |
| hunt-nodejs | partly | `trust proxy` set to `true`; rest shared with hunt-rce and hunt-api-misconfig | pattern, analyzer |
| hunt-source-leak | partly | `sourcemap: true` in production build config (#17) | pattern |
| hunt-llm-ai | partly | Request input reaches a model call with no `guardInput` (#9) | analyzer |
| hunt-business-logic | partly | Money field from the request into a payment or order (#4); webhook handler with no signature verify | pattern, analyzer |
| hunt-misc | partly | Header set from request data (CRLF); regex built from request data (ReDoS) | pattern |
| hunt-ato | missing | Reset or verify link built from request host (#16); email change with no re-auth | pattern, analyzer |
| hunt-brute-force | missing | Auth route with no rate limiter (#5); distinct failure messages (#20) | analyzer |
| hunt-captcha-bypass | missing | CAPTCHA field read but never verified server-side | analyzer |
| hunt-forgot-password | missing | Reset token in the response body; `Math.random` token (#16); token not cleared after use | pattern, analyzer |
| hunt-mfa-bypass | missing | Password or email change handler with no MFA check; OTP route with no rate limiter (#5) | analyzer |
| hunt-saml | missing | SAML library options turning off signature checks | pattern |
| hunt-nosqli | missing | `req.body` or `req.query` object passed straight to a Mongo query; `$where` with request data | pattern |
| hunt-ldap | missing | LDAP filter or XPath built by interpolation | pattern |
| hunt-ssti | missing | Template compiled from request data (Jinja2, EJS, Pug, Handlebars) | pattern |
| hunt-deserialization | missing | `pickle.loads`, `marshal.loads`, `yaml.load` unsafe, `node-serialize` | pattern |
| hunt-lfi | partly | A containment check that is present but wrong, such as a prefix check with no separator (#15) | analyzer |
| hunt-xxe | missing | XML parser with entity resolution on | pattern |
| hunt-file-upload | partly | Upload to a served folder or with no type check (#3) | analyzer |
| hunt-ssrf | missing | Request-supplied URL into an HTTP client with no allowlist | analyzer |
| hunt-host-header | missing | Link or redirect from `Host` or `X-Forwarded-Host` (#16) | pattern |
| hunt-open-redirect | missing | Redirect target from the request with no allowlist (#19) | pattern, analyzer |
| hunt-cors | missing | `cors({ origin: true, credentials: true })`, reflected origin with credentials, `*` with credentials | pattern |
| hunt-csrf | missing | Cookie-session app with no CSRF middleware and no SameSite; state change on GET | project, analyzer |
| hunt-clickjacking | missing | Live header check (#18); repo-side `frame-ancestors` or `X-Frame-Options` in `_headers`, `netlify.toml`, `vercel.json`, `.htaccess` | project |
| hunt-websocket | missing | WS server with no Origin check in `verifyClient` or the handshake | analyzer |
| hunt-graphql | missing | Introspection on in production; no depth or cost limit plugin | project |
| hunt-fintech-graphql | missing | Money from the request (#4); money mutation with no idempotency key | analyzer |
| hunt-grpc | missing | `ServerCredentials.createInsecure`, reflection added unconditionally | pattern |
| hunt-cicd | missing | `pull_request_target` with PR checkout; `${{ github.event.* }}` in `run:`; actions not pinned by SHA; no `permissions` block | project |
| supply-chain-attack-recon | missing | External script with no `integrity=` (#7); unscoped internal package names with no `.npmrc` registry | pattern, project |
| hunt-rag-vector | missing | Vector store query with no tenant filter | analyzer |
| hunt-race-condition | missing | Read then write of a balance or counter with no transaction or lock | analyzer |

Every new rule ships with positive and negative fixtures and a row in `docs/coverage.md`, per the rule process.

Where a rule or guide draws a pattern from the bundle, it says so: Claude-BugHunter, github.com/elementalsouls/Claude-BugHunter, commit `04abf74`, content licensed CC BY 4.0 (code MIT), skill `<name>`. Our rules and guides are in our own words; no regex is copied. `skills/offensive-osint/references/secret-patterns.md` (48 secret regexes) is a candidate source only and would carry the same attribution.
