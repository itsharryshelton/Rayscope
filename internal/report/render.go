package report

import (
	"bytes"
	"fmt"
	"html/template"
	"strings"
	"time"
)

// Times are shown in UTC: the reader may be in another time zone.
const dateFmt = "2 Jan 2006 15:04 UTC"

func fmtTime(t time.Time) string {
	if t.IsZero() {
		return "—"
	}
	return t.UTC().Format(dateFmt)
}

func period(r *Report) string {
	if r.From.IsZero() && r.To.IsZero() {
		return "—"
	}
	return fmtTime(r.From) + " → " + fmtTime(r.To)
}

const redactionNote = "Origin IP addresses are replaced with placeholders (origin-1, origin-2…); the same address keeps the same placeholder throughout. Cloudflare edge IPs are shown as they are."

// ---- Markdown ----

// mdEscape makes untrusted text inert in Markdown: no raw HTML, no links,
// no code spans or emphasis, one line. Underscores are left alone (GFM does
// not emphasise inside words, and ciphers / header names are full of them).
func mdEscape(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	return strings.NewReplacer(`\`, `\\`, "<", "&lt;", ">", "&gt;", "[", `\[`, "]", `\]`, "`", "\\`", "*", `\*`).Replace(s)
}

func mdCell(s string) string {
	if strings.TrimSpace(s) == "" {
		return " "
	}
	return strings.ReplaceAll(mdEscape(s), "|", `\|`)
}

// Markdown renders the report as GitHub-flavoured Markdown.
func Markdown(r *Report) string {
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format, a...) }
	w("# %s\n\n", mdEscape(r.Title))
	if r.Customer != "" {
		w("**Customer:** %s  \n", mdEscape(r.Customer))
	}
	w("**Period:** %s  \n**Generated:** %s by Rayscope\n\n", period(r), fmtTime(r.GeneratedAt))
	if r.Redacted {
		w("> %s\n\n", redactionNote)
	}
	w("## Overview\n\n")
	for _, f := range r.Overview {
		w("- **%s:** %s\n", mdEscape(f.Label), mdEscape(f.Value))
	}
	w("\n")
	if len(r.Sections) == 0 {
		w("_No history entries matched._\n\n")
	}
	for i, s := range r.Sections {
		w("## %d. %s — %s\n\n", i+1, mdEscape(s.KindLabel), mdEscape(s.Title))
		meta := []string{fmtTime(s.CreatedAt), "status " + statusWord(s.Status)}
		if s.Source != "" {
			meta = append(meta, "run from "+mdEscape(s.Source))
		}
		w("_%s_\n\n", strings.Join(meta, " · "))
		if s.Summary != "" {
			w("%s\n\n", mdEscape(s.Summary))
		}
		for _, f := range s.Facts {
			w("- **%s:** %s%s\n", mdEscape(f.Label), mdEscape(f.Value), levelMark(f.Level))
		}
		if len(s.Facts) > 0 {
			w("\n")
		}
		if len(s.Lines) > 0 {
			quoted := make([]string, len(s.Lines))
			for k, l := range s.Lines {
				quoted[k] = "> " + mdEscape(l)
			}
			w("%s\n\n", strings.Join(quoted, "\n>\n"))
		}
		for _, t := range s.Tables {
			writeMDTable(&b, t)
		}
		if len(s.Notes) > 0 {
			w("**Notes**\n\n")
			for _, n := range s.Notes {
				w("- %s — _%s, %s_\n", mdEscape(n.Text), mdEscape(n.Author), fmtTime(n.CreatedAt))
			}
			w("\n")
		}
	}
	if len(r.Rays) > 0 {
		w("## Appendix: Cloudflare Ray IDs\n\n")
		w("Quote these to Cloudflare support or search them in Security Events.\n\n")
		w("| Ray ID | Colo | Seen in |\n|---|---|---|\n")
		for _, ray := range r.Rays {
			w("| %s | %s | %s |\n", mdCell(ray.RayID), mdCell(ray.Colo), mdCell(strings.Join(ray.Sections, "; ")))
		}
		w("\n")
	}
	return b.String()
}

func writeMDTable(b *strings.Builder, t Table) {
	fmt.Fprintf(b, "**%s**\n\n", mdEscape(t.Title))
	if len(t.Rows) > 0 {
		cols := make([]string, len(t.Columns))
		seps := make([]string, len(t.Columns))
		for i, c := range t.Columns {
			cols[i], seps[i] = mdCell(c), "---"
		}
		fmt.Fprintf(b, "| %s |\n| %s |\n", strings.Join(cols, " | "), strings.Join(seps, " | "))
		for _, row := range t.Rows {
			cells := make([]string, len(t.Columns))
			for i := range cells {
				if i < len(row) {
					cells[i] = mdCell(row[i])
				} else {
					cells[i] = " "
				}
			}
			fmt.Fprintf(b, "| %s |\n", strings.Join(cells, " | "))
		}
		b.WriteString("\n")
	}
	if t.Note != "" {
		fmt.Fprintf(b, "_%s_\n\n", mdEscape(t.Note))
	}
}

func statusWord(s string) string {
	switch s {
	case "ok":
		return "OK"
	case "warn":
		return "warning"
	case "bad":
		return "problem"
	}
	return "info"
}

func levelMark(l string) string {
	switch l {
	case "bad":
		return " ⚠"
	}
	return ""
}

// ---- HTML ----

func cssClass(s string) string {
	switch s {
	case "ok", "warn", "bad", "info":
		return s
	}
	return ""
}

var htmlTmpl = template.Must(template.New("report").Funcs(template.FuncMap{
	"time": fmtTime, "period": period, "cls": cssClass, "word": statusWord, "inc": func(i int) int { return i + 1 },
	"join": strings.Join,
}).Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="generator" content="Rayscope">
<title>{{.Title}}</title>
<style>
:root { --fg: #1d2330; --muted: #5b6475; --line: #dde1e8; --bg: #ffffff; --panel: #f6f7f9; --ok: #1a7f45; --warn: #a15c00; --bad: #c0262d; --info: #2f5fb3; --cf: #f38020; }
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--fg); font: 14px/1.5 -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }
main { max-width: 980px; margin: 0 auto; padding: 32px 24px 64px; }
h1 { font-size: 26px; margin: 0 0 6px; }
h1 small { display: block; font-size: 13px; color: var(--cf); font-weight: 600; letter-spacing: .04em; text-transform: uppercase; }
h2 { font-size: 18px; margin: 0 0 4px; word-break: break-word; }
h3 { font-size: 14px; margin: 16px 0 6px; }
.meta { display: grid; grid-template-columns: max-content 1fr; gap: 2px 16px; margin: 12px 0; color: var(--muted); }
.meta dt { font-weight: 600; color: var(--fg); }
.meta dd { margin: 0; }
.note { background: #fff6ec; border-left: 3px solid var(--cf); padding: 8px 12px; margin: 12px 0; }
section.entry { border: 1px solid var(--line); border-left: 4px solid var(--info); border-radius: 6px; padding: 16px 18px; margin: 18px 0; page-break-inside: avoid; }
section.entry.ok { border-left-color: var(--ok); } section.entry.warn { border-left-color: var(--warn); } section.entry.bad { border-left-color: var(--bad); }
.badge { display: inline-block; font-size: 11px; font-weight: 600; padding: 1px 8px; border-radius: 10px; background: var(--panel); color: var(--muted); vertical-align: middle; margin-right: 6px; }
.sub { color: var(--muted); margin: 0 0 10px; font-size: 12px; }
.summary { margin: 0 0 10px; }
dl.facts { display: grid; grid-template-columns: max-content 1fr; gap: 3px 16px; margin: 8px 0; }
dl.facts dt { color: var(--muted); }
dl.facts dd { margin: 0; word-break: break-word; }
dd.ok { color: var(--ok); } dd.warn { color: var(--warn); } dd.bad { color: var(--bad); font-weight: 600; }
.lines { margin: 8px 0; padding: 8px 12px; background: var(--panel); border-radius: 4px; }
.lines p { margin: 4px 0; }
.table-wrap { overflow-x: auto; }
table { border-collapse: collapse; width: 100%; font-size: 12.5px; margin: 4px 0 8px; }
th, td { border-bottom: 1px solid var(--line); padding: 5px 8px; text-align: left; vertical-align: top; word-break: break-word; }
th { background: var(--panel); font-weight: 600; }
.tnote { color: var(--muted); font-size: 12px; font-style: italic; }
blockquote { margin: 6px 0; padding: 6px 12px; border-left: 3px solid var(--line); }
blockquote p { margin: 0; white-space: pre-wrap; }
blockquote cite { color: var(--muted); font-size: 12px; font-style: normal; }
.mono { font-family: Consolas, "SF Mono", Menlo, monospace; }
footer { color: var(--muted); font-size: 12px; margin-top: 32px; border-top: 1px solid var(--line); padding-top: 12px; }
@media print { main { padding: 0; } section.entry { border-left-width: 3px; } }
</style>
</head>
<body>
<main>
<header>
<h1><small>Edge review</small>{{.Title}}</h1>
<dl class="meta">
{{if .Customer}}<dt>Customer</dt><dd>{{.Customer}}</dd>{{end}}
<dt>Period</dt><dd>{{period .}}</dd>
<dt>Generated</dt><dd>{{time .GeneratedAt}}</dd>
</dl>
{{if .Redacted}}<p class="note">` + redactionNote + `</p>{{end}}
</header>
<section>
<h2>Overview</h2>
<dl class="facts">{{range .Overview}}<dt>{{.Label}}</dt><dd class="{{cls .Level}}">{{.Value}}</dd>{{end}}</dl>
{{if not .Sections}}<p>No history entries matched.</p>{{end}}
</section>
{{range $i, $s := .Sections}}
<section class="entry {{cls $s.Status}}" id="{{$s.Anchor}}">
<h2><span class="badge">{{$s.KindLabel}}</span>{{inc $i}}. {{$s.Title}}</h2>
<p class="sub">{{time $s.CreatedAt}} · status {{word $s.Status}}{{if $s.Source}} · run from {{$s.Source}}{{end}}</p>
{{if $s.Summary}}<p class="summary">{{$s.Summary}}</p>{{end}}
{{if $s.Facts}}<dl class="facts">{{range $s.Facts}}<dt>{{.Label}}</dt><dd class="{{cls .Level}}">{{.Value}}</dd>{{end}}</dl>{{end}}
{{if $s.Lines}}<div class="lines">{{range $s.Lines}}<p>{{.}}</p>{{end}}</div>{{end}}
{{range $s.Tables}}<h3>{{.Title}}</h3>
{{if .Rows}}<div class="table-wrap"><table><thead><tr>{{range .Columns}}<th>{{.}}</th>{{end}}</tr></thead>
<tbody>{{range .Rows}}<tr>{{range .}}<td>{{.}}</td>{{end}}</tr>{{end}}</tbody></table></div>{{end}}
{{if .Note}}<p class="tnote">{{.Note}}</p>{{end}}
{{end}}
{{if $s.Notes}}<h3>Notes</h3>{{range $s.Notes}}<blockquote><p>{{.Text}}</p><cite>{{.Author}} · {{time .CreatedAt}}</cite></blockquote>{{end}}{{end}}
</section>
{{end}}
{{if .Rays}}
<section>
<h2>Appendix: Cloudflare Ray IDs</h2>
<p class="sub">Quote these to Cloudflare support or search them in Security Events.</p>
<div class="table-wrap"><table><thead><tr><th>Ray ID</th><th>Colo</th><th>Seen in</th></tr></thead>
<tbody>{{range .Rays}}<tr><td class="mono">{{.RayID}}</td><td>{{.Colo}}</td><td>{{join .Sections "; "}}</td></tr>{{end}}</tbody></table></div>
</section>
{{end}}
<footer>Generated by Rayscope. Results reflect the time of each run and the network location it was made from.</footer>
</main>
</body>
</html>
`))

// HTML renders the report as a standalone page: inline CSS, no scripts, all
// text escaped by html/template.
func HTML(r *Report) (string, error) {
	var b bytes.Buffer
	if err := htmlTmpl.Execute(&b, r); err != nil {
		return "", err
	}
	return b.String(), nil
}

// Render produces the report in "md" (default) or "html".
func Render(r *Report, format string) (string, error) {
	switch NormaliseFormat(format) {
	case "html":
		return HTML(r)
	default:
		return Markdown(r), nil
	}
}

// NormaliseFormat maps user input to "md" or "html".
func NormaliseFormat(f string) string {
	switch strings.ToLower(strings.TrimPrefix(strings.TrimSpace(f), ".")) {
	case "html", "htm":
		return "html"
	}
	return "md"
}
