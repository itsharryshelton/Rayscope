package cfcli

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/itsharryshelton/rayscope/internal/probe"
)

// RayVerdict is the short answer: what happened to the request, and why.
type RayVerdict struct {
	// blocked | challenged | challenge_failed | rate_limited | origin_error |
	// edge_error | edge_status | origin_status | redirect | ok | unknown |
	// not_found | error
	Outcome string `json:"outcome"`
	Level   string `json:"level"` // bad | warn | info | ok
	Title   string `json:"title"`
	Detail  string `json:"detail,omitempty"`
	By      string `json:"by,omitempty"` // edge | origin: who produced the response
}

// RayRequest is the request as the logs describe it, merged across sources
// (Log Explorer, then Logpull, then analytics; first non-empty value wins).
type RayRequest struct {
	Time            string `json:"time,omitempty"`
	Host            string `json:"host,omitempty"`
	Method          string `json:"method,omitempty"`
	Path            string `json:"path,omitempty"`
	Query           string `json:"query,omitempty"`
	Protocol        string `json:"protocol,omitempty"`
	UserAgent       string `json:"userAgent,omitempty"`
	ClientIP        string `json:"clientIp,omitempty"`
	ClientCountry   string `json:"clientCountry,omitempty"`
	ClientASN       string `json:"clientAsn,omitempty"`
	Colo            string `json:"colo,omitempty"`
	EdgeStatus      int    `json:"edgeStatus,omitempty"`
	OriginStatus    *int   `json:"originStatus,omitempty"` // 0 = origin not contacted
	CacheStatus     string `json:"cacheStatus,omitempty"`
	SecurityAction  string `json:"securityAction,omitempty"`
	SecuritySource  string `json:"securitySource,omitempty"`
	RuleID          string `json:"ruleId,omitempty"`
	RuleDescription string `json:"ruleDescription,omitempty"`
	BotScore        string `json:"botScore,omitempty"`
	VerifiedBot     string `json:"verifiedBot,omitempty"`
	WAFAttackScore  string `json:"wafAttackScore,omitempty"`
	JA4             string `json:"ja4,omitempty"`
	OriginIP        string `json:"originIp,omitempty"`
	OriginMs        string `json:"originMs,omitempty"`
	RequestSource   string `json:"requestSource,omitempty"`
	SampleInterval  int    `json:"sampleInterval,omitempty"`
	EdgePathing     string `json:"edgePathing,omitempty"` // Logpull EdgePathingOp/Src/Status
	WorkerStatus    string `json:"workerStatus,omitempty"`
	ParentRayID     string `json:"parentRayId,omitempty"`
}

// RayEvent is one security event recorded for the request.
type RayEvent struct {
	Time        string `json:"time,omitempty"`
	Action      string `json:"action"`
	Source      string `json:"source,omitempty"`
	SourceName  string `json:"sourceName,omitempty"`
	RuleID      string `json:"ruleId,omitempty"`
	RulesetID   string `json:"rulesetId,omitempty"`
	Description string `json:"description,omitempty"`
	Kind        string `json:"kind,omitempty"`
}

// RayRule is a ruleset rule involved in (or possibly behind) the outcome.
type RayRule struct {
	ID          string         `json:"id"`
	RulesetID   string         `json:"rulesetId,omitempty"`
	Ruleset     string         `json:"ruleset,omitempty"`
	Phase       string         `json:"phase,omitempty"`
	Kind        string         `json:"kind,omitempty"` // zone | managed | …
	Action      string         `json:"action,omitempty"`
	Description string         `json:"description,omitempty"`
	Expression  string         `json:"expression,omitempty"`
	Enabled     *bool          `json:"enabled,omitempty"`
	Categories  []string       `json:"categories,omitempty"`
	RateLimit   map[string]any `json:"ratelimit,omitempty"`
	Mentions    []string       `json:"mentions,omitempty"` // request values the expression mentions
	Matched     bool           `json:"matched,omitempty"`  // a log names this rule
}

// sourceNames describes security event sources (GraphQL/Logpush values).
var sourceNames = map[string]string{
	"firewallcustom":              "WAF custom rule",
	"firewallmanaged":             "WAF managed rule",
	"firewallrules":               "firewall rule (legacy)",
	"ratelimit":                   "rate limiting rule",
	"waf":                         "WAF managed rules (legacy)",
	"securitylevel":               "Security Level (IP reputation)",
	"bic":                         "Browser Integrity Check",
	"hot":                         "Hotlink Protection",
	"uablock":                     "User Agent Blocking rule",
	"zonelockdown":                "Zone Lockdown rule",
	"ip":                          "IP Access rule (IP)",
	"iprange":                     "IP Access rule (IP range)",
	"asn":                         "IP Access rule (ASN)",
	"country":                     "IP Access rule (country)",
	"l7ddos":                      "HTTP DDoS protection",
	"botfight":                    "Bot Fight Mode",
	"botmanagement":               "Bot Management",
	"apishield":                   "API Shield",
	"apishieldschemavalidation":   "API Shield schema validation",
	"apishieldtokenvalidation":    "API Shield JWT validation",
	"apishieldsequencemitigation": "API Shield sequence mitigation",
	"validation":                  "request validation (malformed request)",
	"sanitycheck":                 "sanity check (malformed request)",
	"dlp":                         "Data Loss Prevention",
}

// SourceName describes a security event source, e.g. firewallCustom.
func SourceName(src string) string {
	if n := sourceNames[strings.ToLower(strings.TrimSpace(src))]; n != "" {
		return n
	}
	return src
}

func lowerKeys(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[strings.ToLower(k)] = v
	}
	return out
}

// str renders a JSON value as text ("" for null/empty).
func str(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return strings.TrimSpace(x)
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(x)
	case []any:
		var parts []string
		for _, e := range x {
			if s := str(e); s != "" {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, ",")
	default:
		b, _ := json.Marshal(x)
		if s := string(b); s != "{}" && s != "null" {
			return s
		}
		return ""
	}
}

func atoi(s string) int {
	n, _ := strconv.Atoi(strings.TrimSpace(s))
	return n
}

// parseTime reads RFC3339, ClickHouse "2006-01-02 15:04:05" (UTC) or Unix
// seconds/nanoseconds.
func parseTime(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02 15:04:05", "2006-01-02T15:04:05"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil && n > 0 {
		if n > 1e15 {
			return time.Unix(0, n).UTC(), true
		}
		return time.Unix(n, 0).UTC(), true
	}
	return time.Time{}, false
}

// primaryRow picks the visitor request when a ray matches several rows.
func primaryRow(rows []map[string]any) map[string]any {
	for _, r := range rows {
		l := lowerKeys(r)
		if src := str(l["requestsource"]); src == "eyeball" || str(l["workersubrequest"]) == "false" {
			return l
		}
	}
	return lowerKeys(rows[0])
}

func mergeRequest(srcs ...*RaySource) *RayRequest {
	var rows []map[string]any
	for _, s := range srcs {
		if s.found() {
			rows = append(rows, primaryRow(s.Rows))
		}
	}
	if len(rows) == 0 {
		return nil
	}
	get := func(keys ...string) string {
		for _, row := range rows {
			for _, k := range keys {
				if v := str(row[k]); v != "" {
					return v
				}
			}
		}
		return ""
	}
	r := &RayRequest{
		Host:            get("clientrequesthost", "clientrequesthttphost"),
		Method:          get("clientrequestmethod", "clientrequesthttpmethodname"),
		Path:            get("clientrequestpath"),
		Query:           get("clientrequestquery"),
		Protocol:        get("clientrequestprotocol", "clientrequesthttpprotocol"),
		UserAgent:       get("clientrequestuseragent", "useragent"),
		ClientIP:        get("clientip"),
		ClientCountry:   strings.ToUpper(get("clientcountry", "clientcountryname")),
		ClientASN:       get("clientasn"),
		Colo:            strings.ToUpper(get("edgecolocode", "colocode")),
		EdgeStatus:      atoi(get("edgeresponsestatus")),
		CacheStatus:     get("cachecachestatus", "cachestatus"),
		SecurityAction:  get("securityaction", "wafaction"),
		SecuritySource:  get("securitysources", "securitysource"),
		RuleID:          get("securityruleid", "securityruleids", "wafruleid"),
		RuleDescription: get("securityruledescription", "wafrulemessage"),
		BotScore:        get("botscore"),
		VerifiedBot:     get("verifiedbotcategory"),
		WAFAttackScore:  get("wafattackscore"),
		JA4:             get("ja4"),
		OriginIP:        get("originip"),
		OriginMs:        get("originresponsedurationms"),
		RequestSource:   get("requestsource"),
		SampleInterval:  atoi(get("sampleinterval")),
		WorkerStatus:    get("workerstatus"),
		ParentRayID:     get("parentrayid"),
	}
	if strings.EqualFold(r.SecurityAction, "unknown") {
		r.SecurityAction = ""
	}
	if t, ok := parseTime(get("edgestarttimestamp", "timestamp", "datetime")); ok {
		r.Time = t.Format(time.RFC3339)
	}
	if uri := get("clientrequesturi"); uri != "" {
		p, q, _ := strings.Cut(uri, "?")
		if r.Path == "" {
			r.Path = p
		}
		if r.Query == "" {
			r.Query = q
		}
	}
	if s := get("originresponsestatus"); s != "" {
		n := atoi(s)
		r.OriginStatus = &n
	}
	var pathing []string
	for _, k := range []string{"edgepathingop", "edgepathingsrc", "edgepathingstatus"} {
		if v := get(k); v != "" {
			pathing = append(pathing, v)
		}
	}
	r.EdgePathing = strings.Join(pathing, "/")
	return r
}

func firewallEvents(src *RaySource) []RayEvent {
	if !src.found() {
		return nil
	}
	var out []RayEvent
	for _, row := range src.Rows {
		l := lowerKeys(row)
		e := RayEvent{Action: str(l["action"]), Source: str(l["source"]), RuleID: str(l["ruleid"]),
			RulesetID:   firstNonEmptyStr(str(l["rulesetid"]), metaValue(l["metadata"], "ruleset_id", "rulesetid", "ruleset")),
			Description: str(l["description"]), Kind: str(l["kind"])}
		e.SourceName = SourceName(e.Source)
		if t, ok := parseTime(str(l["datetime"])); ok {
			e.Time = t.Format(time.RFC3339)
		}
		out = append(out, e)
	}
	return out
}

// metaValue reads a key from firewall event metadata, which is either an
// object or a list of {key, value} pairs.
func metaValue(v any, keys ...string) string {
	want := map[string]bool{}
	for _, k := range keys {
		want[k] = true
	}
	switch m := v.(type) {
	case map[string]any:
		for k, val := range m {
			if want[strings.ToLower(k)] {
				return str(val)
			}
		}
	case []any:
		for _, it := range m {
			if kv, ok := it.(map[string]any); ok && want[strings.ToLower(str(kv["key"]))] {
				return str(kv["value"])
			}
		}
	}
	return ""
}

func firstNonEmptyStr(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

func toRayRule(rs apiRuleset, ru apiRule) RayRule {
	return RayRule{ID: ru.ID, RulesetID: rs.ID, Ruleset: rs.Name, Phase: rs.Phase, Kind: rs.Kind, Action: ru.Action,
		Description: ru.Description, Expression: ru.Expression, Enabled: ru.Enabled, Categories: ru.Categories, RateLimit: ru.Ratelimit}
}

// normAction lowercases an action and drops separators, so managed_challenge
// and managedChallenge compare equal.
func normAction(a string) string {
	return strings.NewReplacer("_", "", "-", "", " ", "").Replace(strings.ToLower(strings.TrimSpace(a)))
}

// actionFamily maps a security action (including outcomes such as
// managedChallengeInteractiveSolved) to the rule action that causes it.
func actionFamily(a string) string {
	a = normAction(a)
	switch {
	case a == "block" || a == "connectionclose" || a == "forceconnectionclose" || a == "drop":
		return "block"
	case strings.HasPrefix(a, "managedchallenge"):
		return "managedchallenge"
	case strings.HasPrefix(a, "jschallenge"):
		return "jschallenge"
	case strings.HasPrefix(a, "challenge"):
		return "challenge"
	}
	return ""
}

func actionRank(a string) int {
	a = normAction(a)
	switch f := actionFamily(a); {
	case f == "block":
		return 4
	case f != "" && strings.HasSuffix(a, "failed"):
		return 4
	case f != "" && (strings.HasSuffix(a, "solved") || strings.HasSuffix(a, "bypassed") || strings.HasSuffix(a, "skipped")):
		return 2
	case f != "":
		return 3
	case a != "" && a != "unknown":
		return 1
	}
	return 0
}

// terminatingAction is the request's security action, or the most decisive
// action among its security events.
func terminatingAction(req *RayRequest, events []RayEvent) string {
	if req != nil {
		if a := normAction(req.SecurityAction); a != "" && a != "unknown" {
			return a
		}
	}
	best := ""
	for _, e := range events {
		if actionRank(e.Action) > actionRank(best) {
			best = normAction(e.Action)
		}
	}
	return best
}

func ruleMatchesAction(phase, ruleAction, act string, req *RayRequest) bool {
	fam := actionFamily(act)
	if phase == "http_ratelimit" && req != nil && req.EdgeStatus == 429 {
		return true
	}
	return fam != "" && normAction(ruleAction) == fam
}

var quoted = regexp.MustCompile(`"([^"]{2,})"`)

// mentions lists request values an expression refers to — a hint (not an
// evaluation) for which rule could have matched.
func mentions(expr string, req *RayRequest) []string {
	if req == nil || expr == "" {
		return nil
	}
	e := strings.ToLower(expr)
	var out []string
	if req.Host != "" && strings.Contains(e, `"`+strings.ToLower(req.Host)+`"`) {
		out = append(out, "host "+req.Host)
	}
	if p := strings.ToLower(req.Path); p != "" && strings.Contains(e, "uri") {
		// Path literals ("/wp-login.php", r"/api/*") that this path equals,
		// starts with or contains — the forms eq/wildcard/contains test.
		best := ""
		for _, m := range quoted.FindAllStringSubmatch(e, -1) {
			lit := strings.TrimRight(m[1], "*")
			if len(lit) > 1 && lit[0] == '/' && strings.Contains(p, lit) && len(lit) > len(best) {
				best = lit
			}
		}
		switch {
		case best == p:
			out = append(out, "path "+req.Path)
		case best != "":
			out = append(out, "path contains "+best)
		}
	}
	if req.ClientIP != "" && regexp.MustCompile(`(^|[^0-9a-f.:])`+regexp.QuoteMeta(strings.ToLower(req.ClientIP))+`($|[^0-9a-f.:])`).MatchString(e) {
		out = append(out, "client IP "+req.ClientIP)
	}
	if c := strings.ToLower(req.ClientCountry); len(c) == 2 && strings.Contains(e, "country") && strings.Contains(e, `"`+c+`"`) {
		out = append(out, "country "+req.ClientCountry)
	}
	if req.ClientASN != "" && strings.Contains(e, "asnum") && regexp.MustCompile(`\b`+regexp.QuoteMeta(req.ClientASN)+`\b`).MatchString(e) {
		out = append(out, "ASN "+req.ClientASN)
	}
	if ua := strings.ToLower(req.UserAgent); ua != "" && strings.Contains(e, "user_agent") {
		for _, m := range quoted.FindAllStringSubmatch(e, -1) {
			if len(m[1]) >= 3 && strings.Contains(ua, m[1]) {
				out = append(out, fmt.Sprintf("user agent contains %q", m[1]))
				break
			}
		}
	}
	return out
}

// explain turns the merged request and security events into a verdict.
func explain(req *RayRequest, events []RayEvent, rules []RayRule) RayVerdict {
	if req == nil && len(events) == 0 {
		return RayVerdict{Outcome: "not_found", Level: "warn", Title: "Ray ID not found",
			Detail: "No source has a record of this request yet. Cloudflare analytics trails live traffic by about 30–90 seconds, so a request made moments ago won't show — look again in a minute. Otherwise check the zone (a Ray ID belongs to the zone that served it) and the time window; busy zones are sampled, so a single request can be missing."}
	}
	r := req
	if r == nil {
		r = &RayRequest{}
	}
	act := terminatingAction(req, events)
	fam := actionFamily(act)
	who := whoActed(r, events, rules, fam)
	dash := func(s string) string {
		if s == "" {
			return ""
		}
		return " — " + s
	}
	switch {
	case fam == "block" && r.EdgeStatus == 429:
		return RayVerdict{Outcome: "rate_limited", Level: "bad", By: "edge", Title: "Rate limited by Cloudflare (429)" + dash(who),
			Detail: sentences("Security action: "+act+" with status 429, which is how rate limiting rules respond by default.", statusText(r))}
	case fam == "block":
		return RayVerdict{Outcome: "blocked", Level: "bad", By: "edge", Title: "Blocked by Cloudflare" + dash(who),
			Detail: sentences("Security action: "+act+".", statusText(r))}
	case fam != "" && strings.HasSuffix(act, "failed"):
		return RayVerdict{Outcome: "challenge_failed", Level: "bad", By: "edge", Title: "Challenge failed" + dash(who),
			Detail: sentences("The visitor was challenged and did not pass ("+act+").", statusText(r))}
	case fam != "" && (strings.HasSuffix(act, "solved") || strings.HasSuffix(act, "bypassed") || strings.HasSuffix(act, "skipped")):
		v := statusVerdict(r)
		v.Detail = sentences("A challenge was involved and passed ("+act+")"+dash(who)+".", v.Detail)
		return v
	case fam != "":
		return RayVerdict{Outcome: "challenged", Level: "warn", By: "edge", Title: "Challenged by Cloudflare" + dash(who),
			Detail: sentences("The visitor was served a "+challengeName(fam)+" instead of the page ("+act+").", statusText(r))}
	}
	v := statusVerdict(r)
	if act == "log" {
		v.Detail = sentences(v.Detail, "A rule in Log mode matched; it took no action.")
	}
	return v
}

var phaseNames = map[string]string{
	"http_request_firewall_custom":  "WAF custom rule",
	"http_ratelimit":                "rate limiting rule",
	"http_request_sbfm":             "Super Bot Fight Mode rule",
	"http_request_firewall_managed": "WAF managed rule",
}

// likelyRule names the candidate rule that most plausibly acted when no log
// names one: the only candidate whose expression mentions this request, or
// the only candidate at all.
func likelyRule(cands []RayRule) string {
	var hit *RayRule
	n := 0
	for i := range cands {
		if len(cands[i].Mentions) > 0 {
			hit = &cands[i]
			n++
		}
	}
	name := func(c *RayRule) string {
		p := phaseNames[c.Phase]
		if p == "" {
			p = "rule"
		}
		return p + " “" + firstNonEmptyStr(c.Description, c.ID) + "”"
	}
	switch {
	case n == 1:
		return "Likely " + name(hit) + ": its expression mentions " + strings.Join(hit.Mentions, ", ") + "."
	case n == 0 && len(cands) == 1:
		return "The only candidate found is " + name(&cands[0]) + "."
	}
	return ""
}

// notFoundVerdict qualifies "not found" by what was actually searched: when
// no source could be read, the ray wasn't looked for, so say that instead.
func notFoundVerdict(v RayVerdict, sources []*RaySource) RayVerdict {
	var searched, failed []string
	var firstErr *RaySource
	for _, s := range sources {
		switch s.Status {
		case "not_found":
			searched = append(searched, s.Name)
		case "unavailable", "error":
			failed = append(failed, s.Name)
			if firstErr == nil {
				firstErr = s
			}
		}
	}
	if len(searched) == 0 {
		d := "No source could be read, so the Ray ID was not actually searched."
		if firstErr != nil {
			d = sentences(d, firstErr.Name+": "+firstErr.Detail, firstErr.Hint)
		}
		return RayVerdict{Outcome: "unavailable", Level: "warn", Title: "Couldn't search for this Ray ID", Detail: d}
	}
	v.Detail = sentences(v.Detail, "Searched: "+strings.Join(searched, ", ")+".")
	if len(failed) > 0 {
		v.Detail = sentences(v.Detail, "Not available: "+strings.Join(failed, ", ")+".")
	}
	return v
}

func challengeName(fam string) string {
	switch fam {
	case "managedchallenge":
		return "Managed Challenge"
	case "jschallenge":
		return "JS Challenge"
	}
	return "interactive challenge"
}

// whoActed names the feature/rule behind an action: "WAF custom rule “x”".
func whoActed(r *RayRequest, events []RayEvent, rules []RayRule, fam string) string {
	var src, desc, id string
	for _, e := range events {
		if fam != "" && actionFamily(e.Action) == fam {
			src, desc, id = e.Source, e.Description, e.RuleID
			break
		}
	}
	if src == "" {
		src, _, _ = strings.Cut(r.SecuritySource, ",")
	}
	if id == "" {
		id = r.RuleID
	}
	if desc == "" {
		for _, ru := range rules {
			if ru.Matched && ru.Description != "" && (id == "" || ru.ID == id) && !strings.HasPrefix(ru.Description, "(") {
				desc = ru.Description
				break
			}
		}
	}
	if desc == "" {
		desc = r.RuleDescription
	}
	name := ""
	if src != "" {
		name = SourceName(src)
	}
	switch {
	case name != "" && desc != "":
		return name + " “" + desc + "”"
	case name != "":
		return name
	case desc != "":
		return "rule “" + desc + "”"
	}
	return ""
}

func statusText(r *RayRequest) string {
	if r.EdgeStatus == 0 {
		return ""
	}
	s := fmt.Sprintf("Edge returned %d", r.EdgeStatus)
	switch {
	case r.OriginStatus == nil:
	case *r.OriginStatus == 0:
		s += "; the origin was not contacted"
	default:
		s += fmt.Sprintf("; origin returned %d", *r.OriginStatus)
	}
	return s + "."
}

var originErrors = map[int]string{
	520: "The origin sent an empty, unknown or malformed response (connection reset, invalid headers, or headers over the size limit).",
	521: "The origin refused the connection: the web server is down, or a firewall is rejecting Cloudflare's IP ranges.",
	522: "Cloudflare's TCP connection to the origin timed out: the origin is overloaded, offline, or silently dropping Cloudflare's IPs.",
	523: "Cloudflare could not reach the origin: the DNS record points at a wrong or unroutable address.",
	524: "Cloudflare connected, but the origin did not send a response before the read timeout (100 seconds by default).",
	525: "The TLS handshake between Cloudflare and the origin failed (SSL mode Full/Strict, but the origin's TLS is broken or missing).",
	526: "The origin's certificate is not valid for SSL mode Full (strict): expired, self-signed or for another hostname.",
	530: "Cloudflare returned an error with a 1xxx code; with a Tunnel this usually means the tunnel is down (1033).",
}

// statusVerdict explains a request no security action stopped.
func statusVerdict(r *RayRequest) RayVerdict {
	es := r.EdgeStatus
	os := -1 // unknown
	if r.OriginStatus != nil {
		os = *r.OriginStatus
	}
	cached := r.CacheStatus != "" && (strings.EqualFold(r.CacheStatus, "hit") || strings.EqualFold(r.CacheStatus, "stale") || strings.EqualFold(r.CacheStatus, "revalidated") || strings.EqualFold(r.CacheStatus, "updating"))
	switch {
	case es == 0:
		return RayVerdict{Outcome: "unknown", Level: "info", Title: "Request found", Detail: "The records found don't include the response status."}
	case es >= 520 && es <= 530: // always generated by Cloudflare
		title := fmt.Sprintf("Cloudflare error %d", es)
		if t := probe.CFErrorText(strconv.Itoa(es)); t != "" {
			title += " — " + t
		}
		d := originErrors[es]
		if d == "" {
			d = "Cloudflare generated this error page instead of an origin response."
		}
		return RayVerdict{Outcome: "origin_error", Level: "bad", By: "edge", Title: title, Detail: sentences(d, statusText(r))}
	case es >= 400 && r.OriginStatus == nil:
		lvl := "warn"
		if es >= 500 {
			lvl = "bad"
		}
		return RayVerdict{Outcome: "status", Level: lvl, Title: fmt.Sprintf("Returned %d (origin status not recorded)", es),
			Detail: fmt.Sprintf("The records found don't say whether the origin answered, so it isn't clear whether Cloudflare or the origin produced this %d, and no security action is recorded.", es)}
	case es == 429 && os == 0:
		return RayVerdict{Outcome: "rate_limited", Level: "bad", By: "edge", Title: "Rate limited by Cloudflare (429)",
			Detail: "Cloudflare answered 429 without the origin's response — usually a rate limiting rule. " + statusText(r)}
	case es >= 400 && os == es:
		lvl := "warn"
		if es >= 500 {
			lvl = "bad"
		}
		return RayVerdict{Outcome: "origin_status", Level: lvl, By: "origin", Title: fmt.Sprintf("Origin returned %d", es),
			Detail: fmt.Sprintf("Cloudflare passed the request through and relayed the origin's %d. Search the origin's logs for this cf-ray value.", es)}
	case es >= 400 && os == 0:
		lvl := "warn"
		if es == 403 {
			lvl = "bad"
		}
		d := "Cloudflare answered without an origin response, and no security rule is recorded as acting."
		if cached {
			d = "The response came from Cloudflare's cache (" + r.CacheStatus + "), so the origin was not asked."
		} else {
			d += " Possible causes: legacy IP Access, User Agent Blocking or Zone Lockdown rules, Browser Integrity Check, a Worker or Snippet, Cloudflare Access, or a 1xxx error."
		}
		return RayVerdict{Outcome: "edge_error", Level: lvl, By: "edge", Title: fmt.Sprintf("Cloudflare returned %d itself", es), Detail: sentences(d, statusText(r))}
	case es >= 400:
		return RayVerdict{Outcome: "edge_status", Level: "warn", By: "edge", Title: fmt.Sprintf("Edge returned %d, origin %d", es, os),
			Detail: "The status changed between origin and visitor — e.g. a Worker, Snippet, custom error page or response rule."}
	case es >= 300:
		by := "edge"
		d := "Cloudflare issued the redirect (redirect rule, Always Use HTTPS, page rule or a Worker)."
		switch {
		case r.OriginStatus == nil:
			by, d = "", "The records found don't say whether the origin or Cloudflare issued it."
		case os == es:
			by, d = "origin", "The origin issued the redirect."
		}
		return RayVerdict{Outcome: "redirect", Level: "info", By: by, Title: fmt.Sprintf("Redirect (%d)", es), Detail: d}
	}
	d := statusText(r)
	if cached {
		d = sentences("Served from cache ("+r.CacheStatus+").", d)
	}
	return RayVerdict{Outcome: "ok", Level: "ok", Title: fmt.Sprintf("Served normally (%d)", es), Detail: d}
}

func sentences(parts ...string) string {
	var out []string
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return strings.Join(out, " ")
}

// rayFlags lists the notable facts about a lookup as chips.
func rayFlags(res *RayResult) []probe.Flag {
	var fs []probe.Flag
	add := func(level, text string) { fs = append(fs, probe.Flag{Level: level, Text: text}) }
	r := res.Request
	colo := res.Colo
	if r != nil && r.Colo != "" {
		colo = r.Colo
	}
	if colo != "" {
		if n := probe.ColoName(colo); n != "" {
			add("info", "Data centre "+colo+" ("+n+")")
		} else {
			add("info", "Data centre "+colo)
		}
	}
	if r != nil {
		if r.SampleInterval > 1 {
			add("warn", fmt.Sprintf("Analytics sampled 1 in %d around this request", r.SampleInterval))
		}
		if r.RequestSource != "" && r.RequestSource != "eyeball" {
			add("info", "Request source "+r.RequestSource+" (not a visitor request)")
		}
		if n, err := strconv.Atoi(r.BotScore); err == nil && n > 0 && n < 30 {
			lbl := "likely automated"
			if n == 1 {
				lbl = "automated"
			}
			add("warn", fmt.Sprintf("Bot score %d (%s)", n, lbl))
		}
		if r.VerifiedBot != "" {
			add("info", "Verified bot: "+r.VerifiedBot)
		}
		if n, err := strconv.Atoi(r.WAFAttackScore); err == nil && n > 0 && n <= 20 {
			add("warn", fmt.Sprintf("WAF attack score %d (likely attack)", n))
		}
	}
	switch res.Settings["security_level"] {
	case "under_attack":
		add("warn", "Under Attack Mode is on: every visitor gets a challenge")
	case "high":
		add("info", "Security Level high: more IPs are challenged on reputation")
	}
	if res.Settings["browser_check"] == "on" && res.Verdict.Outcome == "edge_error" {
		add("info", "Browser Integrity Check is on: it blocks requests with missing or abusive headers (error 1010)")
	}
	if res.Settings["bot_management.fight_mode"] == "on" {
		add("info", "Bot Fight Mode is on: it challenges automated traffic and can't be skipped with WAF custom rules")
	}
	for _, s := range res.Sources {
		if s.found() && len(s.Rows) > 1 {
			add("info", fmt.Sprintf("%d records share this Ray ID in %s", len(s.Rows), s.Name))
		}
	}
	return fs
}

// rayNotes explains gaps: what couldn't be read, and where to look instead.
func rayNotes(res *RayResult) []string {
	var notes []string
	detail := false
	for _, s := range res.Sources {
		if s.found() && (s.Key == "logpull" || s.Key == "logExplorer" || s.Key == "firewallEvents") {
			detail = true
		}
	}
	switch res.Verdict.Outcome {
	case "blocked", "challenged", "challenge_failed", "edge_error", "rate_limited":
		if !detail && len(res.Rules) == 0 {
			n := "Which rule acted is recorded in Security Events, which the dashboard reads from the GraphQL Analytics API. The cf CLI has no GraphQL command, so here that detail only comes from Log Explorer or Logpull — neither has this request."
			if res.DashboardURL != "" {
				n += " Open Security Events and filter on Ray ID " + res.RayID + "."
			}
			notes = append(notes, n)
			if len(res.Candidates) > 0 {
				notes = append(notes, "Candidates are this zone's enabled rules with the same action, not a confirmed match; ones whose expression mentions this request's host, path, IP or user agent are listed first.")
			}
		}
	}
	if r := res.Request; r != nil && res.Colo != "" && r.Colo != "" && !strings.EqualFold(res.Colo, r.Colo) {
		notes = append(notes, "The Ray ID suffix says "+res.Colo+" but the logs say "+r.Colo+".")
	}
	return notes
}
