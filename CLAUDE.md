# Rayscope — agent notes

Go 1.26 + Wails v2 desktop app with a CLI/MCP twin. See README.md for features and usage.

## Build / test
- `.\build.ps1` (vet, test, both exes) · `.\build.ps1 -CliOnly` · `go test ./...`
- Running exes are locked on Windows; build.ps1 stops them first. The MCP server is `rayscope-cli.exe mcp`.
- UI is plain ES modules in `frontend/dist/` — no npm. Syntax-check with `node --input-type=module --check < file.js` (plain `node --check` misses errors).
- Iterate on UI without rebuilding: `rayscope-cli serve --assets frontend/dist --port 47811`, open http://127.0.0.1:47811/ (deep links: `#request?url=…&send=1`, `#tls?host=…`, `#dns?name=…`).
- Use `RAYSCOPE_HOME=<scratch dir>` when testing so the user's real history isn't polluted.

## Architecture rules
- All front ends (Wails UI, bridge, CLI, MCP) go through `internal/service`, which records history. Don't call `probe` directly from a front end except for pure helpers.
- Exported methods on `internal/app.App` become JS functions (`window.go.app.App.X`) and bridge endpoints automatically — keep them JSON-friendly, and never export something that shouldn't be callable from the page.
- UI security: response data is untrusted. Build DOM with `h()` (text nodes); never `innerHTML` with response content.
- History is redacted in `Service.save` (`internal/redact`, generic over the result's JSON: `{name,value}` headers, `curl` strings, URLs) unless `settings.json` `keepSecrets` is on. Save runs only through `Service.save`; name credential headers/fields conventionally so the walker catches them. The bridge's CSP allows only same-origin scripts — no inline `<script>`.
- Browser TLS profiles (`tlsProfile` other than `go`, uTLS) are dual-use, so they are gated to the active customer's zones. The gate is installed per call by `Service.tlsGate` (`internal/service/tlsprofile.go`); `probe` refuses a browser profile when no gate is on the context, so any path that bypasses the service fails closed. New service methods that send requests should wrap their context with `s.tlsGate(ctx)` rather than loosen this.
- `go mod tidy` only after `main.go` exists (it imports Wails; tidying without it drops the dependency).
- Wails' WebView2 loader ignores `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS`, so CDP can't attach to the desktop app; test UI via `serve` + headless Edge instead.

## External tools (cf CLI, nmap)
- Customers link a session to a Cloudflare account. `internal/cfcli` shells out to the `cf` CLI; Rayscope stores **no credentials** — each customer names a `cf auth` profile, passed as `--profile`. Calls run in a per-customer dir (`customers/<id>.cfhome`) and the parent's `CLOUDFLARE_API_TOKEN` etc. are stripped when a profile is set (a token would override `--profile`).
- Everything through `cfcli` is read-only. Typed pulls only issue known GET endpoints; `Runner.Get` runs `--dry-run` first and refuses anything that isn't a `GET` to `api.cloudflare.com`, and blocks `--body`/`--force`/`auth`/etc. Keep it that way — don't add a cf path that writes.
- Only two exceptions to GET-only, both POSTs that change nothing:
  - `Runner.verifiedQuery`, used by the Ray ID lookup (`cfcli/ray.go`) for `cf sql query` (Analytics SQL, `events.httpRequests`) and `cf logs query` (Log Explorer), which send SQL as a POST body. SQL comes only from templates in ray.go (narrow charset check; Log Explorer SQL goes via a temp `--file` in the customer dir), and a dry-run must show a POST to exactly those query URLs. Never pass user-supplied SQL or other POSTs through it.
  - `Runner.verifiedTrace` (`cfcli/tracer.go`, approved by the maintainer for this endpoint only): `cf request-tracers traces create` → `POST /accounts/{id}/request-tracer/trace` (Cloudflare Trace). It is read-only in effect: it simulates a request against the zone's current rules and returns what matched; no config changes, `skip_response` is always set so nothing is sent to the origin, and Cloudflare grants it with Request Tracer Read. The body is built only from `TraceRequest`'s typed, validated fields (http(s) URL whose host is in the customer's zones, method from a fixed list, allow-listed header names with charset/length-checked values — no cookies/credentials, country code, bot score 1–99, skip-challenge; never raw JSON), written to a temp `trace-*.json` in the customer dir and passed as `--body=@file`, removed afterwards. A dry-run must show a POST to exactly `^https://api\.cloudflare\.com/client/v4/accounts/[a-f0-9]{32}/request-tracer/trace$` for the customer's account, with a body equal to the one built, or nothing runs. Tests cover each refusal (`cfcli/incident_test.go`). Don't widen it.
- Audit logs ("what changed", `cfcli/auditlog.go`) are GETs: `cf accounts logs audit list` (v2), falling back to `cf audit-logs list` (v1). cf prints only the result array (no cursor), so one page is read. Secret-looking keys in old/new values are redacted.
- Ray lookups degrade by plan: analytics works on Free (`SELECT *` returns only permitted columns); Logpull is Enterprise; Log Explorer is an add-on; GraphQL (Security Events / firewallEventsAdaptive) has no cf command, so without logs the rule is inferred as "candidates".
- `cf`/`nmap` are found via `RAYSCOPE_CF` / `RAYSCOPE_NMAP`, then PATH (`cloudflare` is preferred over `cf` — a bare `cf` may be Cloud Foundry), then Windows install dirs. `cf` is run through `node <bin/cf>` so npm `.cmd` shims and cancellation work.
- `internal/nmap` is `-sT -Pn --unprivileged` (no admin). Targets/ports/scripts are validated and passed as separate argv (never a shell); scripts are an allow-list. `internal/exposure` is defensive — "can the origin be reached directly" — and drives probes through the service so each shows in history.
- GUI-spawned children must use `procutil.Hide` or they flash a console window (the app has no console).

## Using the tool while working
The `rayscope` MCP server (project `.mcp.json`) exposes http_request, waf_matrix, compare_edge_origin, tls_inspect, dns_lookup (with `checks`), dns_takeover_check, cf_trace, cache_check, diagnose_origin, har_import, build_report, history and suite tools, plus customer/Cloudflare tools (list_customers, set_active_customer, cf_pull, cf_data, cf_get, cf_audit, cf_diff, cf_ray, cf_ray_batch, cf_changes, cf_request_trace), origin_exposure and port_scan. Set the active customer so your runs are tagged with it. Annotate history entries with findings via `annotate_history` so the user sees them in the app.
