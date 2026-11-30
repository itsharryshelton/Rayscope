package report

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// ParseWhen reads a report period bound: a duration back from now ("7d",
// "24h", "90m", "2w"), "now", a date ("2026-11-01", local midnight) or an
// RFC 3339 time. "" returns the zero time.
func ParseWhen(s string, now time.Time) (time.Time, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, nil
	}
	if strings.EqualFold(s, "now") {
		return now, nil
	}
	if n := len(s); n >= 2 {
		unit := strings.ToLower(s[n-1:])
		if v, err := strconv.Atoi(s[:n-1]); err == nil && v >= 0 {
			switch unit {
			case "w":
				return now.AddDate(0, 0, -7*v), nil
			case "d":
				return now.AddDate(0, 0, -v), nil
			case "h":
				return now.Add(-time.Duration(v) * time.Hour), nil
			case "m":
				return now.Add(-time.Duration(v) * time.Minute), nil
			}
		}
	}
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04", "2006-01-02 15:04", "2006-01-02"} {
		if t, err := time.ParseInLocation(layout, s, now.Location()); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("can't read %q as a time: use 7d, 24h, 90m, a date like 2026-11-01 or an RFC 3339 time", s)
}
