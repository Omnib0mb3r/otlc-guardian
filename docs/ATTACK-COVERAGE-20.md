# 20-attack coverage check

Date: 2026-11-24. Source list: Michael's screenshot "20 ways hackers hack your vibe-coded app" (lex-phone file `7432cbfb-...-IMG_5293.jpeg`). Item 19 reads "Phishing redirect" on the image; it is the open redirect class.

Read against `security/03-audit.js` (48 rules) and the runtime injection filter `security/01-injection-guard.js` (`GUARD-INJ-*`, `GUARD-SEC-*`). `security/02-code-security.js` is a helper library (headers, rate limiter), not a check: it protects a project that imports it and proves nothing about one that does not, so it earns no coverage below.

Grades: **covered** (a rule catches the common form), **partial** (a rule catches some forms), **gap** (nothing fires). Gap class: **(a)** new static audit rule, **(b)** live-site check against a deployed URL, **(c)** out of Guardian's scope.

## Results

| # | Attack | Grade | Rules that apply | What they miss | Gap class and reasoning |
|---|--------|-------|------------------|----------------|-------------------------|
| 1 | Header bypass | gap | none. AUTHZ-001 counts any mention of `authorization`, `x-internal-secret` or `api_key` as an auth check | Identity, role or allowlist read from a client header (`x-user-id`, `x-role`, `x-forwarded-for` as an IP allowlist, Next.js `x-middleware-subrequest`). AUTHZ-002 reads body and query only | (a) line pattern: identity or trust decision read from `req.headers` other than a verified bearer token |
| 2 | Public .git folder | gap | none. The audit skips `.git` by design | A deployed docroot serving `/.git/HEAD` | (b) code cannot show what the host serves; probe `/.git/HEAD` and `/.git/config` |
| 3 | Exposed uploads | gap | none (coverage.md: ASVS V5 not covered, CWE-434 not covered) | Uploads written under `public/` or a static-served folder, `express.static` on the upload dir, public bucket ACLs, no type or size check | (a) analyzer: upload handler (multer, formidable, `writeFile`) whose destination is served statically or has no type check. A (b) listing probe adds little |
| 4 | Checkout tampering (client-set price) | gap | AUTHZ-001 fires only if the Stripe call has no auth; VAL-001 wants a schema, and a schema happily validates a forged price | `req.body.price`, `amount`, `total`, `unitPrice`, `discount` flowing into `stripe.*.create`, a payment or an order write | (a) line pattern plus analyzer: money field read from the request reaches a payment or order side effect |
| 5 | Credential stuffing | gap | none | Login, signup and reset routes with no rate limiter or lockout | (a) analyzer: handler that calls a password compare or auth sign-in with no rate-limit middleware on the route or app |
| 6 | Open database | partial | SEC-011 (connection string with credentials), SEC-005, SEC-006, CFG-003 (hardcoded IP) | Firebase rules `allow read, write: if true`, Supabase tables with RLS off, docker-compose publishing 5432/3306/27017/6379 to the host, Mongo or Redis with no auth | (a) project check reading `firestore.rules`, `database.rules.json`, Supabase migrations and compose files. A (b) port probe is out of scope (scanning a host, not a URL) |
| 7 | Compromised CDN | gap | none (coverage.md V3: no subresource-integrity rule) | `<script src="https://...">` or `<link rel=stylesheet>` from a third-party host without `integrity=` | (a) line pattern on `.html .htm .vue .svelte` and JSX: external script without `integrity`. Cheapest build on the list |
| 8 | SMS abuse | partial | AUTHZ-001 fires when an unauthenticated handler calls `messages.create(` (matches its generic `.create(` side effect) | OTP and verification routes are public on purpose, so the real fault is no rate limit, no country allowlist and no CAPTCHA; AUTHZ-001 says nothing there. Python Twilio calls | (a) same analyzer as #5, extended to SMS senders (Twilio, Vonage, SNS `publish`). Country allowlists live in the provider console: (c) |
| 9 | Prompt injection | partial | Runtime `GUARD-INJ-*` (normalization and decode passes), AGT-002 on committed instruction files, the PreToolUse hook | Pattern based: reworded instructions pass (BUG-029 open). No static rule checks that the app routes user text through `guardInput` before a model call, so an app that never imports the guard gets no finding | (a) analyzer: request input reaches an LLM client call (`messages.create`, `chat.completions.create`, `generateText`) with no `guardInput` in the handler |
| 10 | Forged session | partial | WEB-001 (token in browser storage), AUTHZ-004 (secret compared with `===`), SEC-005 and SEC-006 catch some hardcoded JWT secrets | `jwt.decode` used where `jwt.verify` is meant, `algorithms` not pinned or `none` allowed, weak literal secrets like `"secret"`, session cookies without `httpOnly`, `secure`, `sameSite` or signing (ASVS V7, V9 not covered) | (a) line patterns: `jwt.decode(` on request data, `verify` with no `algorithms`, cookie set without the flags |
| 11 | Coupon reuse | gap | none | Single-use enforcement and the race between check and redeem | (c) business logic. A static rule cannot know a coupon is single-use; this belongs in a guide and the project's tests |
| 12 | Account pre-hijack | gap | none | Signup that grants access before email verification, OAuth login that merges into an unverified local account | (c) depends on the auth provider's account-linking settings and flow design, not a code shape. Guide material |
| 13 | Subdomain takeover | gap | none | CNAME pointing at a deprovisioned Netlify, Heroku, S3, GitHub Pages or Azure target | (b) DNS plus HTTP fingerprint against the live domain; nothing in a repo shows it |
| 14 | Cloud key exposure | covered | SEC-001, SEC-001b, SEC-002 (AWS), SEC-003 (GitHub), SEC-004 (private key, also inside a GCP service-account JSON), SEC-010 (Anthropic), SEC-011, SEC-012 (Google), SEC-013 (Slack), SEC-014 (Stripe live); runtime `GUARD-SEC-*` | Azure storage keys and SAS tokens, secrets exposed through `NEXT_PUBLIC_` or `VITE_` env names that ship to the browser, keys already in git history, secrets in `.jsonc` Base44 configs | Core form covered. Follow-ups are (a): Azure formats, public-prefixed secret names |
| 15 | Path traversal | gap | none (CWE-22 not covered) | `fs.readFile`, `res.sendFile`, `path.join` or `open()` fed from `req.params`, `req.query` or a Python route arg with no containment check | (a) analyzer, JS/TS and Python: request value reaches a file API with no `path.resolve` plus prefix check |
| 16 | Reset link hijack | gap | none | Reset URL built from `req.headers.host` or `x-forwarded-host` (host header poisoning); reset tokens from `Math.random`; tokens with no expiry | (a) line patterns: link built from the request host; `Math.random` near token or reset code |
| 17 | Public source maps | gap | none | Deployed `*.js.map` files, `//# sourceMappingURL` in shipped bundles | (b) fetch the bundle and its `.map` on the live site. A cheap (a) companion: `sourcemap: true` or `productionBrowserSourceMaps: true` in build config |
| 18 | Clickjacking | gap | WEB-002 checks only that some nginx server block has a CSP; nothing reads `frame-ancestors` or `X-Frame-Options` | Netlify `_headers`, Vercel, cPanel `.htaccess` and app-set headers; whether the page actually frames | (b) the real answer is the response header on the live URL; headers come from too many layers for a repo scan to be trusted |
| 19 | Phishing (open) redirect | gap | none. REP-004 is `javascript:` URLs, a different fault | `res.redirect(req.query.next)`, `Response.redirect(searchParams.get(...))`, `window.location = params.get(...)` with no allowlist | (a) line pattern plus analyzer: redirect target from the request with no same-origin or allowlist check |
| 20 | Account enumeration | gap | none | Login or reset returning "user not found" versus "wrong password", different status codes, or an early return that skips the hash compare (timing) | (a) analyzer on auth handlers: distinct failure messages or statuses. Timing is weak statically; a (b) differential probe would need test accounts, so leave it |

**Counts: covered 1, partial 4, gap 15.** Gaps by class: (a) 9 (#1, 3, 4, 5, 7, 15, 16, 19, 20), (b) 4 (#2, 13, 17, 18), (c) 2 (#11, 12).

## Chatbot Security Stack spec

`docs/CHATBOT-SECURITY-STACK.md` is not in this repo. Investigator summaries from 2026-11-23 say it was written here with Tier 2 rules and a 20-attack table, but it is absent from the working tree and from every branch's git history, so it never landed. No mapping against its text is possible until it is found or rewritten.

Without the spec, the proposed rules a chatbot backend plainly needs are: #9 (unguarded model input), #5 and #8 (rate limits on public endpoints that spend money), #14 (provider keys), #10 (session forgery on the chat session), #19 (links the bot emits). Confirm against the spec once it exists.

## Proposed build order

1. **`guardian probe <url>` live check (b)**, one build closing four gaps: `/.git/HEAD`, source maps, `frame-ancestors` and `X-Frame-Options`, and dangling CNAME on the domain. Nothing in the audit can reach these.
2. **Cheap line patterns (a)**: #7 SRI, #19 open redirect, #16 reset link from request host, #4 money field from request, #1 identity from header, #10 `jwt.decode` and cookie flags. Each is a regex with fixtures.
3. **Analyzers (a)**, reusing `findRouteHandlers` and the Python handler reader: #9 model call without `guardInput`, #5 and #8 auth or SMS route without a rate limiter, #15 path traversal, #3 uploads into a served folder, #20 enumeration messages.
4. **Project config check (a)**: #6 Firebase rules, Supabase RLS, compose port publishing.
5. **Guides (c)**: #11 coupon reuse and #12 pre-hijack as field guides, no rule.

Every new rule ships with positive and negative fixtures and a row in `docs/coverage.md`, per the existing rule process.
