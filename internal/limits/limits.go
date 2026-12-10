// Package limits holds the size limits a token is checked against. Every
// value is a documented default and carries a short source note. Operators
// can often raise these; the point is to know where they are.
package limits

import (
	"fmt"
	"strings"
)

// ResearchURL is the cited research behind every limit and size.
const ResearchURL = "https://github.com/flatanimals/pqtoken/blob/main/research/sizes-and-limits.md"

// Example strings used to count the bytes around the token.
const (
	AuthorizationPrefix = "Authorization: Bearer "
	SetCookiePrefix     = "Set-Cookie: "
	RedirectQueryPrefix = "https://app.example.com/callback?id_token="
	QueryParamPrefix    = "id_token="
)

// Options carries the knobs that change how a token is counted.
type Options struct {
	CookieName string
}

// Limit is one documented size limit.
type Limit struct {
	ID      string // stable name for --fail-on and JSON
	Max     int    // largest size that still passes
	Counted string // what the measured size includes
	Source  string // short citation
	Ref     string // link to the section of the research that cites the primary documents

	measure func(tokenChars int, o Options) int
}

// Measure returns the size this limit counts for a token of tokenChars.
func (l Limit) Measure(tokenChars int, o Options) int { return l.measure(tokenChars, o) }

// Result is one token measured against one limit.
type Result struct {
	ID       string `json:"-"`
	Max      int    `json:"limit"`
	Measured int    `json:"measured"`
	OK       bool   `json:"ok"`
}

var all = []Limit{
	{
		ID:      "cookie",
		Max:     4096,
		Counted: "cookie name + token (attributes not counted)",
		Source:  "Chrome kMaxCookieNamePlusValueSize and Firefox kMaxBytesPerCookie are 4096; RFC 6265 s6.1",
		Ref:     ResearchURL + "#31-cookies-and-the-cookie-header",
		measure: func(n int, o Options) int { return len(o.CookieName) + n },
	},
	{
		ID:      "set-cookie",
		Max:     8192,
		Counted: `"Set-Cookie: name=token" response header field (attributes not counted)`,
		Source:  "Tomcat 11 maxHttpHeaderSize default 8192 applies to responses too; attributes only add to this",
		Ref:     ResearchURL + "#32-http-servers-language-runtimes-and-proxies",
		measure: func(n int, o Options) int { return len(SetCookiePrefix) + len(o.CookieName) + 1 + n },
	},
	{
		ID:      "bearer",
		Max:     8192,
		Counted: `"Authorization: Bearer token" request header field`,
		Source:  "nginx large_client_header_buffers 8k; Tomcat maxHttpHeaderSize 8192; Apache LimitRequestFieldSize is 8190",
		Ref:     ResearchURL + "#32-http-servers-language-runtimes-and-proxies",
		measure: func(n int, _ Options) int { return len(AuthorizationPrefix) + n },
	},
	{
		ID:      "url",
		Max:     8192,
		Counted: `full URL "https://app.example.com/callback?id_token=token"`,
		Source:  "CloudFront, Azure Front Door and API Gateway (edge) cap URLs at 8,192; nginx and Apache request lines are about 8K",
		Ref:     ResearchURL + "#34-url-length-tokens-in-redirects-query-or-fragment",
		measure: func(n int, _ Options) int { return len(RedirectQueryPrefix) + n },
	},
	{
		ID:      "query",
		Max:     4096,
		Counted: `query string "id_token=token"`,
		Source:  "Azure Front Door max query string is 4,096 bytes",
		Ref:     ResearchURL + "#34-url-length-tokens-in-redirects-query-or-fragment",
		measure: func(n int, _ Options) int { return len(QueryParamPrefix) + n },
	},
}

// All returns every limit in display order.
func All() []Limit { return append([]Limit(nil), all...) }

// IDs returns every limit ID in display order.
func IDs() []string {
	ids := make([]string, len(all))
	for i, l := range all {
		ids[i] = l.ID
	}
	return ids
}

// Evaluate measures a token of tokenChars against every limit. A token passes
// when its measured size is at or under the limit.
func Evaluate(tokenChars int, o Options) []Result {
	out := make([]Result, len(all))
	for i, l := range all {
		m := l.Measure(tokenChars, o)
		out[i] = Result{ID: l.ID, Max: l.Max, Measured: m, OK: m <= l.Max}
	}
	return out
}

// ValidCookieName reports whether name is usable as a cookie name.
func ValidCookieName(name string) error {
	if name == "" {
		return fmt.Errorf("cookie name must not be empty")
	}
	if strings.ContainsAny(name, "=;, \t\r\n\"\\") || strings.IndexFunc(name, func(r rune) bool { return r < 0x21 || r > 0x7e }) >= 0 {
		return fmt.Errorf("cookie name contains characters that are not allowed in a cookie name")
	}
	return nil
}

// ParseIDs expands a --fail-on value list ("cookie,url", repeated, or "any")
// into validated limit IDs.
func ParseIDs(values []string) ([]string, error) {
	valid := map[string]bool{}
	for _, id := range IDs() {
		valid[id] = true
	}
	seen := map[string]bool{}
	var ids []string
	add := func(id string) {
		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	for _, v := range values {
		for _, id := range strings.Split(v, ",") {
			id = strings.ToLower(strings.TrimSpace(id))
			switch {
			case id == "":
			case id == "any":
				for _, all := range IDs() {
					add(all)
				}
			case valid[id]:
				add(id)
			default:
				return nil, fmt.Errorf("unknown limit %q (choose from: %s, any)", id, strings.Join(IDs(), ", "))
			}
		}
	}
	return ids, nil
}
