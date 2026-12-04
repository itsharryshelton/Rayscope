# Rayscope

Rayscope is an open-source desktop app and CLI for edge / CDN debugging, with a focus on Cloudflare: HTTP requests with full header analysis, Cloudflare Ray ID + colo, block/challenge detection (403s, 1xxx and 52x errors), TLS inspection, DNS across resolvers, 403/WAF client matrices, and edge-vs-origin comparisons. Claude Code can use it too, through an MCP server and a JSON CLI that share the app's history and test suites.

```
build\bin\rayscope.exe       desktop app (Wails + WebView2)
build\bin\rayscope-cli.exe   CLI, MCP server (stdio) and browser mode
```

The desktop app is Windows-only (Wails + WebView2), and the build script is PowerShell. Rayscope is developed and tested on Windows 11.

## Build

Requirements: Go 1.26+ and WebView2 (preinstalled on Windows 11). No Node/npm needed to build.

Optional external tools, only for the customer / exposure / ports features:
- **Cloudflare `cf` CLI** (`npm install -g cf`, Node.js 22.18+) for pulling a customer's account. Authenticate once per customer with `cf auth create <profile>`; Rayscope calls `cf --profile <profile>` and never stores credentials itself. Point `RAYSCOPE_CF` at the `cf` entry script if it isn't on `PATH`.
- **nmap** (https://nmap.org/download) for the Ports view. The connect scan needs no elevation. Point `RAYSCOPE_NMAP` at `nmap.exe` if it isn't on `PATH`.

```powershell
.\build.ps1              # vet + test + build both exes
.\build.ps1 -CliOnly     # rebuild just the CLI
```

`build.ps1` installs the Wails CLI if it's missing. It also stops any running Rayscope process, because Windows locks running executables (Claude Code restarts the MCP server the next time it's used).

## Features

| View | What it does |
|---|---|
| **Request** | Any method, headers, body. You can set a `--resolve`-style IP pin, override SNI, force HTTP/1.1 or HTTP/2, follow redirects (each hop recorded), skip TLS verification, use a proxy or an mTLS client cert. Results show the status, CDN and stack (e.g. `Cloudflare → Vercel → nginx`), Server, CF-Ray with colo and city, cache status, the IP you actually connected to (flagged if it's a Cloudflare IP), TLS version, cipher, key exchange (including post-quantum `X25519MLKEM768`) and cert. Also a timing waterfall (DNS / connect / TLS / wait / transfer), annotated key headers, all headers, the body (decoded from gzip/br/zstd/deflate, with JSON pretty-printed), the raw response, and a copyable curl in bash, PowerShell or cmd form. **Import curl** accepts DevTools "Copy as cURL" output (bash or cmd), runbook commands and combined flags like `-sSLk`. |
| **403 / WAF matrix** | Sends one URL as many clients (curl, Chrome UA only, Chrome with full browser headers, Firefox, Safari, iPhone, Googlebot, Bingbot, ClaudeBot, GPTBot, python-requests, Go, Wget, no UA), across methods and HTTP versions. The table shows status, block kind and code, whether the block came from the edge or the origin, `cf-mitigated`, colo, Ray ID, cache and page title. |
| **TLS fingerprints & HTTP/3** | Every TLS summary shows the **JA4** (FoxIO, TLS client) and **JA3** of the ClientHello Rayscope actually sent, so it can be matched against `cf.bot_management.ja4` in Cloudflare analytics or a Ray lookup. A **TLS profile** (`go` by default, or `chrome`, `firefox`, `safari`, `ios`, `edge`) sends a browser's ClientHello through uTLS and that browser's HTTP/2 SETTINGS / WINDOW_UPDATE values (the Akamai-style HTTP/2 fingerprint sent is shown too) — limited to the active customer's zones, see [Browser TLS profiles](#browser-tls-profiles-authorisation). The WAF matrix takes TLS profiles as another dimension, so `Chrome + browser headers` with TLS `go` and `chrome` answers "is Bot Management keying on the UA or the fingerprint?" (flagged when the outcome changes). **HTTP/3** (`--http 3`, curl `--http3`/`--http3-only`) runs over QUIC with `--resolve` pinning and SNI override; its JA4 starts with `q`. HTTP/3 timings report DNS, and the QUIC handshake (transport and TLS 1.3 together) as *connect* with TLS 0. No reply to the QUIC Initial gives "QUIC handshake timed out — UDP 443 blocked?". When `alt-svc` advertises h3 on an HTTP/1.1 or HTTP/2 response the result says "HTTP/3 available — try --http 3". |
| **Edge vs origin** | Sends the same request through DNS (the edge) and pinned to an origin IP, then diffs status, headers, body hash, cert and CDN. Volatile headers (ray IDs, cookies) are separated out so the real differences stand out. You can also compare any two curl commands A/B. |
| **TLS / SSL** | Handshake details, the full chain (SANs, expiry, key, SHA-256, PEM copy), trust check against the Windows store, and Cloudflare Origin CA detection. Optional scans: TLS 1.0–1.3 support, TLS 1.3 groups (post-quantum vs classical), and TLS 1.2 cipher suites (weak ones flagged). |
| **DNS** | Queries the system resolver, 1.1.1.1, 8.8.8.8 and 9.9.9.9 over UDP/TCP, the zone's **authoritative NS**, DoH, or any resolver IP you give it. Covers A/AAAA/CNAME/NS/MX/TXT/CAA/HTTPS/SOA with TTLs. Flags orange-cloud (proxied) and grey-cloud (DNS-only) records, the NS and CNAME provider, ECH in HTTPS records, and resolvers that disagree. |
| **Cache** | Sends a URL several times (default 3, max 10) and explains what the cache did, citing the header behind each conclusion: the progression (MISS → HIT, always DYNAMIC / MISS / BYPASS) and what each `cf-cache-status` means; DYNAMIC because the extension isn't in Cloudflare's default cacheable list (embedded from the docs; Cloudflare caches by extension, not MIME type); BYPASS causes (origin `Set-Cookie` — Cloudflare's own `__cf_bm` etc. don't count — `private` / `no-store` / `no-cache` / `max-age=0`, `Authorization`, `Vary: *`, uncacheable status); the effective edge TTL by precedence (`Cloudflare-CDN-Cache-Control` > `CDN-Cache-Control` > `s-maxage` > `max-age` > `Expires` > Cloudflare's per-status default; an Edge Cache TTL rule overrides all and isn't visible, and a HIT despite `max-age=0` is called out as such); Vary handling; a random query parameter to show the query string is in the cache key (**--bust**); and gzip / br / identity variants (one cached copy, strong ETags weakened when compressed). Other CDNs get the raw headers and generic directive meanings. |
| **DNS · Cloudflare checks** | Tick **Cloudflare checks** in the DNS view (`dns <name> --checks`, MCP `dns_lookup` with `checks: true`) for the common support cases. **Delegation**: walks down from the TLD like a resolver and compares the registrar's NS (the parent's referral) with the zone's own NS RRset and with the Cloudflare-assigned pair from the active customer's pull — "registrar nameservers don't match, zone stays Pending/Moved", partial mismatch, mixed providers — and asks every listed nameserver for the zone without recursion to flag **lame delegation** (REFUSED, SERVFAIL, no AA, no address). **DNSSEC** (EDNS0 DO/CD on the wire client): DS at the parent vs DNSKEY at the zone's own servers, matched by key tag, algorithm and digest (SHA-1/256/384, RFC 4034); verdicts unsigned / signed and valid / **stale DS at the registrar** (validating resolvers SERVFAIL — common after moving to or from Cloudflare) / **DNSKEY but no DS** ("DNSSEC enabled at Cloudflare but the DS wasn't added at the registrar", with the DS to add) / expired DNSKEY signatures; plus 1.1.1.1's view (AD bit, SERVFAIL without CD but an answer with CD = broken chain, Extended DNS Errors). Cloudflare signs with algorithm 13 (ECDSA P-256/SHA-256). **CAA**: the RFC 8659 climb (chasing CNAMEs) for the hostname and for Universal SSL's `*.zone` wildcard (`issuewild`), checked against Cloudflare's CAs (Let's Encrypt `letsencrypt.org`, Google Trust Services `pki.goog`, SSL.com `ssl.com`) — "CAA blocks Cloudflare's CAs — Universal SSL can't issue/renew", with the records to add. **Partial (CNAME) setup**: a CNAME to `*.cdn.cloudflare.net` that does (or doesn't) resolve to Cloudflare. Each check has a level, detail, fix and evidence. |
| **Subdomain takeover** | Dangling-CNAME check over every CNAME in the active customer's pulled Cloudflare DNS, or given hostnames (`dns takeover [--from-customer]`, MCP `dns_takeover_check`). Targets on takeover-prone platforms (S3, Elastic Beanstalk, CloudFront, Azure, Heroku, GitHub Pages, Netlify, Fastly, Pantheon, Shopify, Zendesk, Ghost, Read the Docs, Bitbucket, WP Engine, WordPress.com, Surge, Vercel and more — `dns takeover --services` lists them; claim status per [can-i-take-over-xyz](https://github.com/EdOverflow/can-i-take-over-xyz)) are resolved through 1.1.1.1: NXDOMAIN (including Cloudflare-style compact denial) flags the record; a live target gets at most **one HTTP GET per hostname** to match the platform's "no such bucket/app" page. Findings are candidate (claimable), possible, dangling (stale but not claimable), live or error, each with the fix. `--all` resolves every CNAME target (DNS only). |
| **CF trace** | `/cdn-cgi/trace`, optionally pinned to a specific edge IP: colo, your IP and country as Cloudflare sees them, HTTP/TLS version, SNI, WARP/Gateway status and key exchange. |
| **Customers** | Link a session to a customer. Each customer names a **cf CLI auth profile** (and optional account ID + zones in scope); Rayscope pulls their Cloudflare account read-only via the `cf` CLI — zones, every DNS record (with the proxied flag and the origin IPs sitting in record content) and origin-protection settings (SSL mode, min TLS, Always Use HTTPS, Authenticated Origin Pulls). The active customer tags every run (app, CLI and Claude) and History filters by it. Rayscope stores **no Cloudflare credentials** — the `cf` CLI holds them, and every call is a read: GETs, plus two fixed analytics/log SQL queries that Cloudflare's API takes as a POST body (see Ray ID lookup) and request-tracer simulations, which change nothing (see Simulate through rules). Tick **Full config** (CLI `--full`, MCP `full: true`) to also read, per zone, the rule entry points (WAF custom/managed, rate limiting, cache, origin, configuration, redirect and transform rules — expression, action, parameters, enabled), legacy Page Rules, Workers routes, load balancers, certificate packs (status, CA, validation, expiry), custom hostnames (first 500), DNSSEC, bot management and more settings, and per account the Tunnels (status, connections), load-balancer pools with per-origin health, and Bulk Redirects. Each section succeeds or fails on its own: what the plan or token can't read is marked unavailable, never aborting the pull. Every pull keeps the snapshot it replaces, and shows **Changes since last pull**. |
| **Config audit** | Judges the pulled snapshot (no network): SSL/TLS mode, minimum TLS, Always Use HTTPS, Authenticated Origin Pulls (worse when a DNS-only record publishes a proxied host's origin IP), DNS-only records with sensitive names (admin, vpn, ssh, origin, dev, staging…), the managed WAF ruleset deployment (plan-aware), catch-all and disabled custom rules, Page Rules that weaken security, certificate packs expiring within 30 days or stuck in validation, custom hostnames failing validation, unhealthy load-balancer pools, Tunnels down or degraded, DNSSEC pending, Development Mode on. Findings are bad / warn / info, grouped by severity or zone, each with the fix and a Cloudflare docs link. Only what was pulled is judged; anything the plan or token couldn't read is listed as **not checked**. Below, **Changes between pulls** compares the current snapshot with any of the last five: zones, DNS records, settings, rules, page rules, Workers routes, load balancers, certificates, custom hostnames, DNSSEC, Tunnel and pool health, with changes that weaken security or availability marked notable. |
| **Ray ID lookup** | Give it a customer, a zone (or a hostname, or nothing when the customer has one zone or an account ID — then every zone's analytics is searched) and a Ray ID from an error page or `cf-ray`. It reads what the `cf` CLI can see about that one request: **HTTP analytics** (`events.httpRequests` via `cf sql query`, every plan — host, path, edge and origin status, security action, user agent; bot/WAF scores and JA4 on higher plans), **Logpull** by Ray ID (Enterprise — client IP, colo, cache, edge pathing, all fields), **Log Explorer** `http_requests` and `firewall_events` (add-on — the security events with source and rule ID), the **definition of each rule** the logs name (expression, action, rate-limit settings), and the zone's Security Level, Browser Integrity Check and Bot Fight Mode. The verdict says what happened — blocked / challenged / challenge failed / rate limited (and by which rule), a Cloudflare 52x origin error with its usual cause, the origin's own 4xx/5xx, or an edge error without a rule — and whether Cloudflare or the origin produced the response. On plans without Log Explorer/Logpull no log names the rule (the dashboard's Security Events come from GraphQL, which `cf` can't query), so the zone's enabled rules with the same action are listed as **candidates**, with the ones whose expression mentions this request's host, path, IP, country, ASN or user agent first. Every source reports found / not found / unavailable (plan or token permission, with what's needed) / error. Cloudflare analytics trails live traffic by about 30–90 seconds, so a fresh Ray ID is retried every 15 s for about two minutes (keeping only the final history entry), and a Request result's **Look up Ray** button opens it pre-filled and waits out the lag first. On the CLI use `--wait 120`; over MCP, `waitSeconds`. Each lookup also lists **recent changes** from the account audit log around the request (see below), and can optionally **simulate** the request through the zone's current rules when no log names the rule, turning "candidates" into "matched by simulation". Paste several Ray IDs (up to 25, one per line or comma-separated) for a **batch**: they're looked up three at a time with the zone resolved once, each is saved to History, and a summary table shows ray, colo, time, host/path, status, verdict and rule (from the logs, or the likely candidate) with a click-through to each lookup. |
| **Recent changes** | "What changed before it broke": the customer's account audit log (Audit Logs v2, falling back to the legacy API) — time, who (email or API token, dashboard or API), action, resource, zone and an old → new summary with secret-looking values redacted. Changes to WAF/custom rules, rate limits, bot and security settings are highlighted. In a Ray lookup the window runs from 24 hours before to 1 hour after the request (configurable); without a Ray ID it's the last 24 hours to 90 days, for the whole account or one zone. Needs the account id and a token that can read audit logs (Account Settings Read); otherwise the source says unavailable and what's needed. |
| **Simulate through rules** | Cloudflare Trace (the request tracer): runs a URL — method, protocol, common client headers such as User-Agent, visitor country, bot score, optionally skipping challenges — through one of the customer's zones and shows which rules match in each phase and whether it would be blocked, challenged or redirected. It's a simulation against the zone's **current** configuration (which may differ from when a past request was made): nothing is sent to the origin and no configuration changes. The panel is prefilled from a Ray lookup's request; the host must be in the customer's zones. |
| **Origin exposure** | The Cloudflare-bypass check: given a host and candidate origin IPs (auto-filled from the pulled DNS, or pasted from historical DNS / certificate transparency), it characterises the edge, then connects to each IP directly on HTTPS :443 and plain HTTP :80 with the real Host (and SNI) and reports **exposed** (the origin serves the site off-Cloudflare, so WAF / rate limits / bot management are bypassable), **reachable** (only :80 answers, with other content such as a parking page — not locked to Cloudflare), **inconclusive** (direct HTTPS answers but doesn't match the site), **unreachable** (no response on either port from here — not proof of a Cloudflare-only allow-list) or **cloudflare** (that IP is the edge). Per-port results are shown for each IP. Exposed origins get the fix: lock the origin firewall to Cloudflare's ranges, enable Authenticated Origin Pulls, or front it with a Tunnel. |
| **Origin diagnosis** | One click for "why is this site 52x?" and "which SSL/TLS mode will work?". It requests the page at the edge (status, Cloudflare error code, Ray ID, colo), then for each origin IP (pasted, or from the active customer's pulled DNS, following CNAMEs) it tries **TCP** on :443 and :80 (refused → 521, timeout → 522, no route → 523), a **TLS handshake** with the real SNI (failure → 525; a demand for a client certificate is matched against Authenticated Origin Pulls), judges the **certificate** as Full (strict) does — unexpired, covers the hostname, publicly trusted or issued by the **Cloudflare Origin CA** (its RSA and ECC roots are built in), intermediates sent (else 526) — fetches **plain HTTP** with Cloudflare's `X-Forwarded-Proto`/`CF-Visitor` headers (a redirect to HTTPS means a **Flexible redirect loop**), and times an **HTTPS request** against Cloudflare's 125 s Proxy Read Timeout (524). It then predicts **Off / Flexible / Full / Full (strict) / Strict (SSL-only origin pull)** — works, at risk, unknown or fails with which error — marks the zone's current mode (from the customer's pulled settings or chosen by hand) and flags upcoming failures such as an origin certificate expiring within 14 days under Full (strict). Each verdict has its evidence and a fix. All direct checks run from this machine, so an origin that only admits Cloudflare's IPs legitimately refuses or times out here — the verdicts say so instead of claiming a 521/522. A Request result that is a Cloudflare 52x/530 has a **Diagnose origin** button. |
| **Ports** | nmap TCP connect scan (`-sT`, no admin needed) of in-scope IPs, hostnames or small CIDRs. Profiles for web ports (including Cloudflare's alt ports), common admin/database ports, nmap top-100/1000 and full; optional service/version detection and a fixed allow-list of safe NSE scripts (`ssl-cert`, `http-title`, `ssl-enum-ciphers`…). Open ports are risk-tagged — a database, RDP/WinRM, a container/Kubernetes API or an origin web port reachable directly behind Cloudflare. |
| **Test suites** | Saved requests plus assertions: status, headers (equals/contains/regex/absent), body, CDN, cache status, blocked / block kind, protocol, redirects, latency, minimum TLS version, cert days left, and whether the remote IP is Cloudflare's. You can run a suite from the app, the CLI (exit code 3 on failure) or Claude. Cloudflare edge assertions: `mitigated` (`cf-mitigated` contains), `colo` (one of a list, e.g. `["LHR","MAN"]`) and `rayPresent`. For CI, `suite run <id> --junit out.xml` also writes JUnit XML; `suite watch <id> --every 5m [--until-fail]` re-runs on an interval (30 s minimum), one line per run, each run in history, Ctrl+C to stop. **Save as test** on any Request result pre-fills status, CDN, blocked and cache status, editable before saving. |
| **History** | Every run from the app, CLI and Claude, searchable, with notes. Runs started by Claude are tagged and announced with a toast. "Open in tool" reloads a past run into its view. |
| **HAR import** | Drop in a HAR exported from Chrome, Edge or Firefox DevTools (up to 50 MB / 5000 requests) and every request is analysed offline: CDN, Ray ID + colo, cache status, `cf-mitigated`, block and challenge pages, Cloudflare 52x origin errors, failed and slow requests (wait over 1 s), Cloudflare server IPs, and each Ray ID with its requests. **Secrets are stripped on import**, before anything is stored, shown or given to Claude: values of `Cookie`, `Set-Cookie`, `Authorization`, API-key, `x-auth-*`, `cf-access-*` and any token/secret/key/session/password header (names kept), sensitive query values (`token`, `key`, `sig`, `code`…), request bodies (type and size kept) and response bodies (small HTML/text error pages are scanned for block signatures, then discarded). The table filters by notable / blocked / 52x / slow / host; each row offers **Look up Ray** and **Open as request** (replayed without the redacted headers and parameters). |
| **Reports** | In History, tick runs (or pick a customer and period) and **Export report**: a customer-facing Markdown or standalone HTML report (inline CSS, no scripts) with per-run findings — request status / CDN / Ray / block, WAF matrix, edge-vs-origin differences, Ray verdict and rule, origin-exposure verdicts, suite pass/fail, HAR findings — plus notes and an appendix of Ray IDs. **Every non-Cloudflare IP is replaced** with `origin-1`, `origin-2`… by default (a leaked origin IP recreates the bypass risk) and request secrets are scrubbed. Copy it, or save it to the data directory's `reports\` folder. |
| **Claude Code** | The MCP registration command, CLI examples, the data directory and recent Claude activity. |

**Server-Timing:** every `Server-Timing` header is parsed per the W3C grammar (several headers, comma lists, `dur` / `desc`, quoted strings). Cloudflare's metrics — `cfEdge` / `edge` (time inside Cloudflare, excluding the origin), `cfOrigin` / `origin`, `cfWorker`, `cfCacheStatus` / `cdn-cache`, and `cfL4` (client↔edge transport: RTT, min RTT, RTT variance, lost / retransmitted packets; `rtt` is in microseconds, from Linux `tcp_info`) — become a flag such as `Origin 150 ms · edge 12 ms · client RTT 13.8 ms`, an edge / Worker / origin / network split of the wait phase in the timing waterfall, and the suite assertions `maxOriginMs` and `maxEdgeMs`.

**Redirect loops:** when following redirects, a URL that comes round again stops the chain early with "Redirect loop" (self-redirect, HTTP ↔ HTTPS ping-pong, or a longer cycle). Through Cloudflare, an HTTPS URL redirecting to itself gets the likely cause "SSL/TLS mode Flexible while the origin forces HTTPS — set SSL/TLS mode to Full (strict)". Without following, a redirect whose `Location` is the request URL itself is flagged as a likely loop. Cookie-setting self-redirects are noted as possible cookie checks (Rayscope doesn't carry cookies between hops).

Block detection covers Cloudflare (challenge pages, `cf-mitigated`, block pages, 1xxx codes with explanations, 52x origin errors, Access login redirects, and whether a 403 was generated by the edge or passed through from the origin), CloudFront / AWS WAF, Akamai, Imperva, Sucuri, Vercel firewall, DataDome and PerimeterX.

**What the client presets can't change:** the UA presets swap headers only. Add a TLS profile (`--tls-profile chrome`, or `firefox`, `safari`, `ios`, `edge`) and the ClientHello is a browser's (uTLS presets: Chrome 133, Firefox 120, Safari 16, iOS 14; modern Edge is Chromium, so `edge` sends Chrome's — uTLS's own Edge preset is Edge 85), so JA3/JA4 match that browser. HTTP/2 is only approximated: `golang.org/x/net/http2` sends the browser's SETTINGS values and connection WINDOW_UPDATE, but in Go's order and with an extra `MAX_FRAME_SIZE`, pseudo-headers in Go's order (`:authority, :method, :path, :scheme`, where Chrome sends `m,a,s,p`), no priority signals, and Go's header order and casing — so the HTTP/2 fingerprint (shown on the client card, e.g. `2:0;4:6291456;5:16384;6:262144;1:65536|15663105|0|a,m,p,s` against Chrome's `1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p`) still isn't a browser's, and Bot Management can still tell. Nothing runs JavaScript or solves challenges. HTTP/3 always uses Go's TLS stack (quic-go), so browser profiles are refused with `--http 3`, as is a browser profile through `--proxy`.

### Browser TLS profiles (authorisation)

Impersonating a browser's TLS fingerprint can get automated traffic past bot detection, so Rayscope only allows it for testing a **customer's own** Bot Management / WAF configuration:

- A browser profile runs only while an **active customer** is set, and only against hosts inside that customer's **zones** — the zones on the customer record or in its pulled Cloudflare snapshot; the host must be the zone or a subdomain of it (IP-literal URLs are never in scope). The URL host, an SNI override and a `Host` header override must all be in scope, and so must every redirect hop (an out-of-scope redirect stops at that hop).
- The check is in the service layer, so it covers the app, the CLI, Claude (MCP), suites and the WAF matrix alike, and a refused request never opens a connection. The error is "browser TLS profiles are limited to the active customer's zones — set an active customer that owns this host".
- `go` (the default) needs no customer.
- Use browser profiles only on the customer's own zones, to see how their rules treat real-browser fingerprints — never to get round someone else's bot protection.

## Claude Code access

Register once for all projects:

```powershell
claude mcp add --scope user rayscope -- "<path to repo>\build\bin\rayscope-cli.exe" mcp
```

`build.ps1` prints this command with the full path filled in.

Inside this repo, `.mcp.json` already registers it at project scope; approve it the first time you run `claude` here.

**MCP tools:** `http_request`, `run_curl`, `waf_matrix`, `compare_edge_origin`, `tls_inspect`, `dns_lookup`, `cf_trace`, `list_history`, `get_history`, `annotate_history`, `list_suites`, `get_suite`, `save_suite`, `add_test`, `run_suite`, `ua_presets`, `list_customers`, `active_customer`, `set_active_customer`, `cf_pull`, `cf_data`, `cf_get`, `cf_ray`, `cf_ray_batch`, `cf_changes`, `cf_request_trace`, `origin_exposure`, `port_scan`, `diagnose_origin`, `cf_audit`, `cf_diff`.

**HTTP insights MCP tool:** `cache_check` (cache explainer; `http_request` results also carry `cfTiming` and `redirectLoop`).

DNS checks: `dns_lookup` with `checks: true` (delegation, lame NS, DNSSEC, CAA, partial setup) and `dns_takeover_check` (dangling CNAMEs).

Example asks:
- "Why does https://example.com/login 403 for curl but not Chrome? Run the WAF matrix and tell me if it's the edge or the origin."
- "Review my last 10 runs in Rayscope and annotate anything suspicious."
- "A customer user was blocked with Ray ID 8f1a2b3c4d5e6f70-LHR on shop.example.com — why?"
- "Checkout started returning 403s an hour ago. What changed in the account, and which rule blocks POST /checkout from GB now?"
- "Write a Rayscope suite for example.com: HTTP→HTTPS redirect, home served by Cloudflare with cache HIT on /static, /admin challenged for bots. Then run it."

Claude can also call the CLI directly. Every command accepts `--json`:

```powershell
rayscope-cli request https://example.com -v                 # coloured, human-readable
rayscope-cli request https://example.com --resolve 203.0.113.10 -k --json
rayscope-cli request https://cloudflare-quic.com --http 3          # HTTP/3 over QUIC (JA4 q13d…)
rayscope-cli request https://shop.example.com -A chrome-full --tls-profile chrome   # browser ClientHello (active customer's zones only)
rayscope-cli matrix https://shop.example.com --uas chrome-full --tls-profile go,chrome   # UA or TLS fingerprint?
rayscope-cli curl "curl -sSI -A googlebot https://example.com"
rayscope-cli matrix https://example.com --uas all --methods GET,HEAD
rayscope-cli compare https://example.com --origin 203.0.113.10
rayscope-cli tls example.com --scan
rayscope-cli dns example.com -r system,cloudflare,authoritative -t A,AAAA,HTTPS
rayscope-cli dns example.com --checks                       # delegation, lame NS, DNSSEC, CAA, partial setup
rayscope-cli dns takeover --from-customer                   # dangling CNAMEs in the pulled DNS (or: dns takeover host ...)
rayscope-cli trace www.example.com
rayscope-cli cache https://example.com/app.js -n 3 --bust    # why is (or isn't) it cached
rayscope-cli expose www.example.com --from-customer           # or --ip 203.0.113.10
rayscope-cli diagnose www.example.com --origin 203.0.113.10 --ssl-mode strict --slow 60s   # why 52x? which SSL/TLS mode works?
rayscope-cli scan 203.0.113.10 origin.example.com --sV        # nmap TCP connect scan
rayscope-cli customer add "Acme" --profile acme --use         # cf auth profile = acme
rayscope-cli customer pull acme                               # pull zones + DNS + settings
rayscope-cli customer pull acme --full                        # + rules, certs, LB, Tunnels, custom hostnames, DNSSEC…
rayscope-cli customer audit acme                              # config audit of the pulled snapshot (--all for info details)
rayscope-cli customer diff acme                               # changes since the previous pull (--versions, --against)
rayscope-cli cf status | cf profiles | cf get zones list      # cf CLI helpers (read-only)
rayscope-cli cf ray 8f1a2b3c4d5e6f70-LHR --zone example.com   # what happened to this request, and why (--wait 120 for a fresh ray)
rayscope-cli cf ips [--refresh]                               # Cloudflare IP ranges in use (live / cached / built in)
rayscope-cli customer edit "Acme" --profile acme --edge-prefix 203.0.113.0/24   # BYOIP / Magic Transit / Spectrum = edge
rayscope-cli settings keep-secrets on|off | settings redact-history   # history redaction (default: redacted)
rayscope-cli cf ray 8f1a2b3c4d5e6f70-LHR --simulate --changes 6h  # + simulate it through today's rules; audit log 6h before
rayscope-cli cf ray <id> <id> … | cf ray --file rays.txt     # batch (max 25): one summary row per ray
rayscope-cli cf changes --zone example.com --since 24h        # what changed recently (account audit log)
rayscope-cli cf trace-request https://www.example.com/login -X POST -A chrome --country GB  # simulate through the rules
rayscope-cli history list | history show <id> | history note <id> "text"
rayscope-cli suite save suite.json | suite run <id>          # exit 3 on failures
rayscope-cli serve                                          # same UI in your browser
```

### HAR import, reports and suite CI

```powershell
rayscope-cli har recording.har [--slow 1000] [--all]       # blocks, 52x, slow, Ray IDs; secrets stripped
rayscope-cli report --customer acme --since 7d -o acme.html  # or --ids a,b · --format md|html · --save
rayscope-cli suite run edge-checks --junit junit.xml       # exit 3 on failures
rayscope-cli suite watch edge-checks --every 5m --until-fail
```

MCP: `har_import` (a `.har`/`.json` path, 50 MB max) and `build_report` (returns Markdown; `save: true` writes md or html into the data directory's `reports\` folder only — never another path; defaults to the active customer's last 7 days).

In the desktop app the HAR file is read by the page and passed to the backend in one call; in `serve` mode the loopback bridge accepts up to 80 MB for that one method (other calls stay at 10 MB) and answers 413 with a clear message above it.

## Data

History (last 1000 runs), suites and customers are plain JSON in `%APPDATA%\Rayscope` (`history\`, `suites\`, `customers\`; the active customer is in `state.json`). Each customer's last Cloudflare pull is cached in `customers\<id>.cf.json`, and `customers\<id>.cfhome\` is a private working directory for that customer's `cf` CLI calls (so cf's own per-project account cache can't leak between customers). Set `RAYSCOPE_HOME` to move it all. The app, CLI and MCP server share the same folder.

`settings.json` holds shared preferences (`keepSecrets`). `cf-ips.json` caches Cloudflare's public IP list (`https://api.cloudflare.com/client/v4/ips?networks=jdcloud`: IPv4, IPv6 and China Network ranges, with fetch time and ETag). It is refreshed in the background at most weekly, never blocking a command; offline, the cached list or the one built into Rayscope is used. `RAYSCOPE_CF_IPS=off` disables the refresh. Each customer can also list its own Cloudflare-served prefixes (BYOIP, Magic Transit, Spectrum); origin candidates, the exposure check's `cloudflare` verdict and port-scan risk tags treat those IPs as Cloudflare's edge.
When a pull replaces a customer's snapshot, the old one is kept in `customers\<id>.cfhist\<UTC time>.json` (the last five); the pull diff and `customer diff` compare against these.

## Security notes

- Response headers and bodies are treated as untrusted. The UI builds the DOM with text nodes only and never uses `innerHTML` with response data, so a malicious page can't script the WebView, which has access to the Go bindings.
- `rayscope-cli serve` binds to `127.0.0.1` only. It rejects non-loopback `Host` headers (DNS-rebinding guard), and every API call needs a random per-process token that's injected into the served page. Other local web pages can't drive it.
- The tool sends whatever requests you (or Claude) tell it to. Only point it at systems you're authorised to test.
- **History is redacted by default.** Before a run is written to disk, sensitive header values (`Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`, `X-Auth-*`, `CF-Access-Client-Id/Secret`, `Cf-Access-Jwt-Assertion`, and anything named like a token, secret, API key, password, session or auth) become `[redacted]`, keeping cookie names, cookie attributes and the auth scheme (`Bearer [redacted]`). Curl commands lose `-H` credentials, `-b`, `-u` passwords, `--oauth2-bearer` and password fields in `--data`; URLs lose sensitive query parameters (`token`, `access_token`, `key`, `api_key`, `sig`, `signature`, `code`, `password`, `secret`…) and userinfo passwords, in titles and summaries too. The live result on screen (and returned to Claude for that call) is unaffected; what `get_history` / History show later is the redacted copy. Response bodies and certificates are stored as received. Turn it off with `rayscope-cli settings keep-secrets on` or the toggle in the Claude Code view; `settings redact-history` (or **Redact existing history**) scrubs runs saved earlier. Re-running a redacted run from History sends the placeholder, so re-enter the credential.
- The `serve` bridge sends `Content-Security-Policy` (scripts only from itself, no framing, no plugins), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY` and `Referrer-Policy: no-referrer` on every response.
- Cloudflare access through `cf` is read-only. The only non-GET calls are the fixed Ray-lookup queries and request-tracer simulations; a simulation's body is built from typed, validated fields (host in the customer's zones, allow-listed headers, no cookies or credentials, never raw JSON), always skips the origin, and runs only after a `--dry-run` shows a POST to exactly `…/accounts/<id>/request-tracer/trace` with that body.

## Layout

```
main.go                 Wails desktop entry
cmd/rayscope-cli/       CLI, MCP server, terminal printer
internal/probe/         HTTP (httptrace), TLS, DNS (wire + DoH), detection, matrix, compare, trace
internal/cfcli/         drives the Cloudflare `cf` CLI (read-only), snapshot + origin-candidate analysis
internal/nmap/          nmap connect-scan runner, XML parse, port risk classification
internal/exposure/      origin-reachability (Cloudflare-bypass) analysis
internal/diagnose/      52x diagnosis + SSL/TLS mode prediction (embeds the Cloudflare Origin CA roots)
internal/procutil/      hide child-process console windows on Windows
internal/curlcmd/       curl parse/export
internal/redact/        strips credentials from results before they reach history
internal/cfips/         Cloudflare IP list: cache + weekly background refresh
internal/suite/         suites + assertions
internal/har/           HAR import: sanitise (secrets out) + per-request detection
internal/report/        customer-facing Markdown / HTML reports, origin-IP redaction
internal/store/         JSON history + suites + customers
internal/service/       runs probes, writes history (shared by all front ends)
internal/view/          compact result shapes for agents
internal/app/           methods bound to the UI + loopback HTTP bridge
frontend/dist/          vanilla JS/CSS UI (no build step)
```

## Contributing

Issues and pull requests are welcome at https://github.com/itsharryshelton/Rayscope. Before opening a pull request, run `.\build.ps1` (gofmt check, `go vet`, `go test`, then both builds). The UI has no build step: edit `frontend/dist/` and try it with `rayscope-cli serve --assets frontend/dist`. Set `RAYSCOPE_HOME` to a scratch folder while testing so your own history isn't touched. `CLAUDE.md` has the architecture rules (everything goes through `internal/service`; Cloudflare access stays read-only).

## License

Apache License 2.0. See [LICENSE](LICENSE).


[![M8ven Score](https://m8ven.ai/badge/mcp/itsharryshelton-rayscope-fmuuc6?v=f1de47c0b0261cfeb0fb77ed97bf79d6)](https://m8ven.ai/mcp/itsharryshelton-rayscope-fmuuc6?s=readme)
