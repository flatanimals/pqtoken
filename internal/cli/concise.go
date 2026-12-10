package cli

import (
	"fmt"
	"io"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/flatanimals/pqtoken/internal/limits"
)

// humanLimit names each limit the way people talk about where a token travels.
var humanLimit = map[string]string{
	"cookie":     "a single cookie",
	"set-cookie": "a Set-Cookie header",
	"bearer":     "a bearer header",
	"url":        "a full URL",
	"query":      "a 4 KB query string",
}

// verdictWidth is where verdict text wraps. Tests lower it to exercise wrapping.
var verdictWidth = 100

// writeConcise prints the short default report: one header line, a compact
// pass/fail table, a generated verdict, and the research link.
func writeConcise(w io.Writer, rep *Report) error {
	var sb strings.Builder
	p := func(format string, a ...any) { fmt.Fprintf(&sb, format+"\n", a...) }

	p("pqtoken: %s, %s-byte payload, %s baseline %s chars", inputLabel(rep), comma(rep.Input.PayloadBytes), baselineLabel(rep), comma(rep.Baseline.TokenChars))
	p("")

	tw := tabwriter.NewWriter(&sb, 0, 0, 2, ' ', 0)
	head := []string{"ALG", "TOKEN", "VS BASE"}
	for _, l := range rep.Limits {
		head = append(head, strings.ToUpper(l.ID))
	}
	fmt.Fprintln(tw, strings.Join(head, "\t"))
	// Right-align the number columns to their widest entry.
	tokenW, multW := len("TOKEN"), len("VS BASE")
	tokens := make([]string, len(rep.Results))
	mults := make([]string, len(rep.Results))
	for i, r := range rep.Results {
		tokens[i] = comma(r.TokenChars)
		mults[i] = fmt.Sprintf("%.1fx", r.Multiple)
		tokenW, multW = max(tokenW, len(tokens[i])), max(multW, len(mults[i]))
	}
	for i, r := range rep.Results {
		row := []string{r.Alg, padLeft(tokens[i], tokenW), padLeft(mults[i], multW)}
		for _, l := range rep.Limits {
			if r.Limits[l.ID].OK {
				row = append(row, "ok")
			} else {
				row = append(row, "FAIL")
			}
		}
		fmt.Fprintln(tw, strings.Join(row, "\t"))
	}
	// tabwriter only fails if its underlying writer fails; here that is a
	// strings.Builder, which never fails.
	_ = tw.Flush()
	p("")

	for _, line := range wrapVerdict(verdictSentences(rep)) {
		p("%s", line)
	}

	for _, wmsg := range rep.Warnings {
		p("")
		p("warning: %s", wmsg)
	}
	if gate := gateLine(rep); gate != "" {
		p("")
		p("%s", gate)
	}

	p("")
	p("Sources: %s  (run with -v for limits and details)", limits.ResearchURL)
	_, err := io.WriteString(w, sb.String())
	return err
}

func inputLabel(rep *Report) string {
	switch rep.Input.Source {
	case "sample":
		return "sample ID token"
	case "payload-file":
		return "payload file"
	default:
		return "provided JWT"
	}
}

func baselineLabel(rep *Report) string {
	if rep.Input.Source == "jwt" {
		return "input token"
	}
	return "ES256"
}

func padLeft(s string, w int) string {
	if len(s) >= w {
		return s
	}
	return strings.Repeat(" ", w-len(s)) + s
}

// comma formats n with thousands separators: 10704 -> "10,704".
func comma(n int) string {
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// breakGroup is a set of limits with the same pass/fail pattern across the
// rows of the table.
type breakGroup struct {
	pattern string // one byte per row: 'F' fails, '.' passes
	first   int    // index of the first row that fails these limits
	limits  []string
}

// verdict summarizes, in plain words, which limits hold for all chosen
// algorithms and where each failing limit first breaks. "First" means first
// in display order. When a later row passes a limit again (possible when
// --algs lists a larger algorithm before a smaller one), the sentence names
// the failing algorithms ("with A and C") instead of saying "from A up".
func verdictSentences(rep *Report) []string {
	n := len(rep.Results)
	var holds []string
	var groups []*breakGroup
	for _, l := range rep.Limits {
		pattern := []byte(strings.Repeat(".", n))
		first := -1
		for i, r := range rep.Results {
			if !r.Limits[l.ID].OK {
				pattern[i] = 'F'
				if first < 0 {
					first = i
				}
			}
		}
		if first < 0 {
			holds = append(holds, humanLimit[l.ID])
			continue
		}
		var g *breakGroup
		for _, c := range groups {
			if c.pattern == string(pattern) {
				g = c
				break
			}
		}
		if g == nil {
			g = &breakGroup{pattern: string(pattern), first: first}
			groups = append(groups, g)
		}
		g.limits = append(g.limits, humanLimit[l.ID])
	}

	chosen := "for every chosen algorithm"
	if n == 1 {
		chosen = "for the chosen algorithm"
	}
	if len(groups) == 0 {
		return []string{"Fits every limit checked " + chosen + "."}
	}

	var sentences []string
	if len(holds) > 0 {
		sentences = append(sentences, "Fits "+joinList(holds)+" "+chosen+".")
	}
	for _, g := range groups {
		subject := "Breaks " + joinList(g.limits)
		if len(g.limits) == len(rep.Limits) {
			subject = "Breaks every limit checked"
		}
		where := "from " + rep.Results[g.first].Alg + " up"
		switch {
		case strings.Contains(g.pattern[g.first:], "."):
			// Some later row passes again, so name only the rows that fail.
			var failing []string
			for i, c := range g.pattern {
				if c == 'F' {
					failing = append(failing, rep.Results[i].Alg)
				}
			}
			where = "with " + joinList(failing)
		case g.first == 0 && n == 1:
			where = "with " + rep.Results[0].Alg
		case g.first == 0:
			where = "for every chosen algorithm"
		}
		sentences = append(sentences, subject+" "+where+".")
	}
	return sentences
}

// joinList joins items with commas and "and": "a", "a and b", "a, b, and c".
func joinList(items []string) string {
	switch len(items) {
	case 1:
		return items[0]
	case 2:
		return items[0] + " and " + items[1]
	}
	return strings.Join(items[:len(items)-1], ", ") + ", and " + items[len(items)-1]
}

// wrapVerdict lays out the verdict one sentence per line, prefixing the first
// with "Verdict: ". A sentence longer than verdictWidth wraps at spaces.
func wrapVerdict(sentences []string) []string {
	var lines []string
	for i, s := range sentences {
		for j, part := range wrap(s, verdictWidth) {
			if i == 0 && j == 0 {
				part = "Verdict: " + part
			}
			lines = append(lines, part)
		}
	}
	return lines
}

// wrap splits s into lines of at most width characters, at spaces. A single
// word longer than width gets its own line.
func wrap(s string, width int) []string {
	var lines []string
	line := ""
	for _, word := range strings.Fields(s) {
		switch {
		case line == "":
			line = word
		case len(line)+1+len(word) <= width:
			line += " " + word
		default:
			lines = append(lines, line)
			line = word
		}
	}
	return append(lines, line)
}
