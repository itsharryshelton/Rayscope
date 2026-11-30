package suite

import (
	"encoding/xml"
	"fmt"
	"strings"
)

// JUnit XML (the de-facto schema read by Jenkins, GitHub Actions reporters,
// GitLab and Azure DevOps). A test whose request never completed is an
// <error>; a test with failed assertions is a <failure>.

type junitSuites struct {
	XMLName  xml.Name     `xml:"testsuites"`
	Name     string       `xml:"name,attr"`
	Tests    int          `xml:"tests,attr"`
	Failures int          `xml:"failures,attr"`
	Errors   int          `xml:"errors,attr"`
	Skipped  int          `xml:"skipped,attr"`
	Time     string       `xml:"time,attr"`
	Suites   []junitSuite `xml:"testsuite"`
}

type junitSuite struct {
	Name      string      `xml:"name,attr"`
	ID        string      `xml:"id,attr,omitempty"`
	Tests     int         `xml:"tests,attr"`
	Failures  int         `xml:"failures,attr"`
	Errors    int         `xml:"errors,attr"`
	Skipped   int         `xml:"skipped,attr"`
	Time      string      `xml:"time,attr"`
	Timestamp string      `xml:"timestamp,attr,omitempty"`
	Cases     []junitCase `xml:"testcase"`
}

type junitCase struct {
	Name      string     `xml:"name,attr"`
	Classname string     `xml:"classname,attr"`
	Time      string     `xml:"time,attr"`
	Failure   *junitMsg  `xml:"failure,omitempty"`
	Error     *junitMsg  `xml:"error,omitempty"`
	Skipped   *junitSkip `xml:"skipped,omitempty"`
	SystemOut string     `xml:"system-out,omitempty"`
}

type junitMsg struct {
	Message string `xml:"message,attr"`
	Type    string `xml:"type,attr"`
	Body    string `xml:",chardata"`
}

type junitSkip struct {
	Message string `xml:"message,attr,omitempty"`
}

func secs(ms float64) string { return fmt.Sprintf("%.3f", ms/1000) }

// JUnit renders a suite run as JUnit XML.
func JUnit(run *Run) ([]byte, error) {
	class := "rayscope." + strings.Trim(strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' {
			return r
		}
		return '_'
	}, firstSet(run.SuiteID, run.SuiteName, "suite")), "_")
	js := junitSuite{Name: firstSet(run.SuiteName, run.SuiteID, "suite"), ID: run.SuiteID, Time: secs(run.DurationMs)}
	if !run.StartedAt.IsZero() {
		js.Timestamp = run.StartedAt.UTC().Format("2006-01-02T15:04:05")
	}
	for _, t := range run.Results {
		c := junitCase{Name: t.Name, Classname: class, Time: secs(t.TotalMs), SystemOut: testSummary(t)}
		js.Tests++
		switch {
		case t.Skipped:
			js.Skipped++
			c.Skipped = &junitSkip{Message: "skip: true in the suite"}
		case !t.Pass && t.Error != "" && t.Status == 0:
			js.Errors++
			c.Error = &junitMsg{Message: t.Error, Type: "RequestError", Body: checksText(t.Checks)}
		case !t.Pass:
			js.Failures++
			failed := 0
			first := ""
			for _, ch := range t.Checks {
				if !ch.Pass {
					if failed == 0 {
						first = ch.Desc
						if ch.Actual != "" {
							first += " (got " + ch.Actual + ")"
						}
					}
					failed++
				}
			}
			c.Failure = &junitMsg{Message: fmt.Sprintf("%d of %d checks failed: %s", failed, len(t.Checks), first), Type: "AssertionFailure", Body: checksText(t.Checks)}
		}
		js.Cases = append(js.Cases, c)
	}
	doc := junitSuites{Name: "Rayscope", Tests: js.Tests, Failures: js.Failures, Errors: js.Errors, Skipped: js.Skipped, Time: js.Time, Suites: []junitSuite{js}}
	out, err := xml.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append([]byte(xml.Header), append(out, '\n')...), nil
}

func checksText(cs []Check) string {
	var b strings.Builder
	for _, c := range cs {
		mark := "PASS"
		if !c.Pass {
			mark = "FAIL"
		}
		b.WriteString(mark + "  " + c.Desc)
		if !c.Pass && c.Actual != "" {
			b.WriteString(" — got: " + c.Actual)
		}
		b.WriteByte('\n')
	}
	return b.String()
}

// testSummary is one line of context for CI logs: request, status, edge, ray.
func testSummary(t TestResult) string {
	if t.Skipped {
		return ""
	}
	var parts []string
	if t.Result != nil {
		parts = append(parts, strings.TrimSpace(firstSet(t.Result.Spec.Method, "GET")+" "+t.Result.Spec.URL))
	}
	if t.Status > 0 {
		parts = append(parts, fmt.Sprintf("status %d", t.Status))
	}
	if t.CDN != "" {
		parts = append(parts, strings.TrimSpace(t.CDN+" "+t.Colo))
	}
	if t.RayID != "" {
		parts = append(parts, "cf-ray "+t.RayID)
	}
	parts = append(parts, fmt.Sprintf("%.0fms", t.TotalMs))
	if t.Error != "" {
		parts = append(parts, "error: "+t.Error)
	}
	return strings.Join(parts, " · ")
}

func firstSet(v ...string) string {
	for _, s := range v {
		if strings.TrimSpace(s) != "" {
			return s
		}
	}
	return ""
}
