package main

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"unicode"

	"github.com/flatanimals/pqtoken/internal/cli"
	"github.com/flatanimals/pqtoken/internal/limits"
)

var (
	linkRe    = regexp.MustCompile(`\]\(([^)\s]+)\)`)
	headingRe = regexp.MustCompile(`(?m)^#{1,6} +(.+?) *$`)
)

// slug mimics GitHub's heading anchors: letters, digits, "-" and "_" are
// kept, spaces become "-", everything else is dropped.
func slug(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	h = strings.NewReplacer("`", "", "*", "").Replace(h)
	var b strings.Builder
	for _, r := range h {
		switch {
		case r == ' ':
			b.WriteByte('-')
		case r == '-' || r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r):
			b.WriteRune(r)
		}
	}
	return b.String()
}

func anchors(t *testing.T, path string) map[string]bool {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	inFence := false
	var lines []string
	for _, l := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(l, "```") {
			inFence = !inFence
		}
		if !inFence {
			lines = append(lines, l)
		}
	}
	set := map[string]bool{}
	for _, m := range headingRe.FindAllStringSubmatch(strings.Join(lines, "\n"), -1) {
		set[slug(m[1])] = true
	}
	return set
}

// TestMarkdownLinks makes sure every relative link and section anchor in the
// README and research notes points at something that exists.
func TestMarkdownLinks(t *testing.T) {
	files := []string{"README.md", "research/sizes-and-limits.md", "research/pq-migration-cheatsheet.md"}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range linkRe.FindAllStringSubmatch(string(raw), -1) {
			target := m[1]
			if strings.Contains(target, "://") || strings.HasPrefix(target, "mailto:") {
				continue
			}
			file, frag, _ := strings.Cut(target, "#")
			path := f
			if file != "" {
				path = filepath.Join(filepath.Dir(f), file)
				if _, err := os.Stat(path); err != nil {
					t.Errorf("%s: link %q: %v", f, target, err)
					continue
				}
			}
			if frag != "" && strings.HasSuffix(path, ".md") && !anchors(t, path)[frag] {
				t.Errorf("%s: link %q: no heading with anchor #%s in %s", f, target, frag, path)
			}
		}
	}
}

// TestLimitRefsResolve checks the research links the CLI prints.
func TestLimitRefsResolve(t *testing.T) {
	have := anchors(t, "research/sizes-and-limits.md")
	for _, l := range limits.All() {
		url, frag, ok := strings.Cut(l.Ref, "#")
		if !ok || url != limits.ResearchURL || !have[frag] {
			t.Errorf("limit %s: ref %q does not resolve to a section of the research", l.ID, l.Ref)
		}
	}
	if !have["1-signature-algorithms"] || !have["7-unverified--open-questions"] {
		t.Error("expected research sections are missing")
	}
}

// TestNoPrivateDetails guards the public files against email addresses,
// and the current user's home and working directories.
func TestNoPrivateDetails(t *testing.T) {
	banned := []string{`\b403\b`}
	email := regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)
	if home, err := os.UserHomeDir(); err == nil && len(home) > 1 {
		banned = append(banned, regexp.QuoteMeta(home))
	}
	if wd, err := os.Getwd(); err == nil && len(wd) > 1 {
		banned = append(banned, regexp.QuoteMeta(filepath.Dir(wd)))
	}
	re := regexp.MustCompile(strings.Join(banned, "|"))
	_ = filepath.WalkDir(".", func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(p, "go.sum") || p == "docs_test.go" {
			return nil
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		if m := re.FindString(string(raw)); m != "" {
			t.Errorf("%s mentions %q", p, m)
		}
		for _, e := range email.FindAllString(string(raw), -1) {
			if !regexp.MustCompile(`@example\.(com|org|test)$`).MatchString(e) {
				t.Errorf("%s contains a real-looking email address %q", p, e)
			}
		}
		return nil
	})
}

// TestReadmeSampleOutput keeps the sample outputs in the README identical to
// what `pqtoken inspect --sample` and `pqtoken inspect --sample -v` print.
func TestReadmeSampleOutput(t *testing.T) {
	var out, errb bytes.Buffer
	if code := cli.Run([]string{"inspect", "--sample"}, strings.NewReader(""), &out, &errb, "test"); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	var verbose bytes.Buffer
	if code := cli.Run([]string{"inspect", "--sample", "-v"}, strings.NewReader(""), &verbose, &errb, "test"); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	raw, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ name, want, cmd string }{
		{"default", out.String(), "pqtoken inspect --sample"},
		{"verbose", verbose.String(), "pqtoken inspect --sample -v"},
	} {
		if !strings.Contains(string(raw), "```\n"+c.want+"```") {
			t.Errorf("README %s sample output is out of date; regenerate it with: %s", c.name, c.cmd)
		}
	}
}
