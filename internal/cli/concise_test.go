package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/flatanimals/pqtoken/internal/limits"
)

const conciseSample = `pqtoken: sample ID token, 131-byte payload, ES256 baseline 299 chars

ALG                TOKEN   VS BASE  COOKIE  SET-COOKIE  BEARER  URL   QUERY
ES256                 299     1.0x  ok      ok          ok      ok    ok
RS256                 555     1.9x  ok      ok          ok      ok    ok
ML-DSA-44           3,446    11.5x  ok      ok          ok      ok    ok
ML-DSA-65           4,631    15.5x  FAIL    ok          ok      ok    FAIL
ML-DSA-87           6,389    21.4x  FAIL    ok          ok      ok    FAIL
SLH-DSA-SHA2-128s  10,704    35.8x  FAIL    FAIL        FAIL    FAIL  FAIL

Verdict: Breaks a single cookie and a 4 KB query string from ML-DSA-65 up.
Breaks a Set-Cookie header, a bearer header, and a full URL from SLH-DSA-SHA2-128s up.

Sources: https://github.com/flatanimals/pqtoken/blob/main/research/sizes-and-limits.md  (run with -v for limits and details)
`

func TestConciseDefaultOutput(t *testing.T) {
	code, out, errs := run(t, "", "inspect", "--sample")
	if code != ExitOK {
		t.Fatalf("exit %d: %s", code, errs)
	}
	if out != conciseSample {
		t.Errorf("default output differs:\n--- got ---\n%s\n--- want ---\n%s", out, conciseSample)
	}
	if n := strings.Count(out, "\n"); n > 14 {
		t.Errorf("default output is %d lines, want at most 14", n)
	}
	for _, absent := range []string{"SIG BYTES", "ok 306", "FAIL 4638", "Limits\n", "Algorithm names", "harvest-now-decrypt-later"} {
		if strings.Contains(out, absent) {
			t.Errorf("default output should not contain %q", absent)
		}
	}
}

func TestVerboseMatchesPreviousFullReport(t *testing.T) {
	_, short, _ := run(t, "", "inspect", "--sample")
	for _, flag := range []string{"-v", "--verbose", "-verbose"} {
		code, out, errs := run(t, "", "inspect", "--sample", flag)
		if code != ExitOK {
			t.Fatalf("%s: exit %d: %s", flag, code, errs)
		}
		for _, want := range []string{
			"pqtoken: how a JWT grows under post-quantum signatures",
			"input     built-in sample ID token",
			"SIG BYTES  TOKEN CHARS",
			"FAIL 4638",
			"Limits\n",
			"Algorithm names",
			"harvest-now-decrypt-later",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("%s: verbose output missing %q", flag, want)
			}
		}
		if out == short || strings.Contains(out, "Verdict:") {
			t.Errorf("%s: verbose output should be the previous full report without a verdict", flag)
		}
	}
}

func TestVerboseFlagParsing(t *testing.T) {
	for _, args := range [][]string{
		{"inspect", "--sample", "-v"},
		{"inspect", "-v", "--sample"},
		{"inspect", "--sample", "--verbose"},
		{"inspect", "--sample", "-v=true"},
	} {
		o, err := parseFlags(args[1:], nil)
		if err != nil || !o.verbose {
			t.Errorf("%v: verbose=%v err=%v", args, o != nil && o.verbose, err)
		}
	}
	o, err := parseFlags([]string{"--sample", "-v=false"}, nil)
	if err != nil || o.verbose {
		t.Errorf("-v=false: verbose=%v err=%v", o.verbose, err)
	}
	o, _ = parseFlags([]string{"--sample"}, nil)
	if o.verbose {
		t.Error("verbose should default to false")
	}
	_, help, _ := run(t, "", "--help")
	if !strings.Contains(help, "-v, --verbose") {
		t.Errorf("help does not mention -v, --verbose:\n%s", help)
	}
}

func TestJSONIgnoresVerbose(t *testing.T) {
	_, plain, _ := run(t, "", "inspect", "--sample", "--json")
	_, verbose, _ := run(t, "", "inspect", "--sample", "--json", "-v")
	if plain != verbose {
		t.Error("--json output changed with -v")
	}
	if strings.Contains(plain, "verdict") {
		t.Error("--json should not gain a verdict field")
	}
}

func TestConciseGateAndExitCodes(t *testing.T) {
	code, out, _ := run(t, "", "inspect", "--sample", "--fail-on", "cookie")
	if code != ExitGate || !strings.Contains(out, "gate: FAILED: cookie (ML-DSA-65, ML-DSA-87, SLH-DSA-SHA2-128s)") {
		t.Errorf("exit %d\n%s", code, out)
	}
	code, out, _ = run(t, "", "inspect", "--sample", "--algs", "ES256", "--fail-on", "any")
	if code != ExitOK || !strings.Contains(out, "gate: passed (checked cookie, set-cookie, bearer, url, query)") {
		t.Errorf("exit %d\n%s", code, out)
	}
	// The gate line comes after the verdict and before the sources line.
	v, g, s := strings.Index(out, "Verdict:"), strings.Index(out, "gate:"), strings.Index(out, "Sources:")
	if !(v < g && g < s) {
		t.Errorf("order verdict=%d gate=%d sources=%d\n%s", v, g, s, out)
	}
}

func TestConciseHeaderForEachInput(t *testing.T) {
	path := filepath.Join(t.TempDir(), "claims.json")
	if err := os.WriteFile(path, []byte(SamplePayload), 0o600); err != nil {
		t.Fatal(err)
	}
	_, out, _ := run(t, "", "inspect", "--payload", path, "--algs", "ES256")
	if !strings.HasPrefix(out, "pqtoken: payload file, 131-byte payload, ES256 baseline 299 chars\n") {
		t.Errorf("payload-file header:\n%s", out)
	}

	token := b64(`{"alg":"RS256","typ":"JWT","x5c":["AAAA"]}`) + "." + b64(SamplePayload) + "." + b64("x")
	_, out, _ = run(t, token, "inspect", "-", "--algs", "ES256")
	if !strings.HasPrefix(out, "pqtoken: provided JWT, 131-byte payload, input token baseline ") {
		t.Errorf("jwt header:\n%s", out)
	}
	if !strings.Contains(out, "\nwarning: header carries \"x5c\"") {
		t.Errorf("concise output dropped the x5c warning:\n%s", out)
	}
	if strings.Contains(out, token) {
		t.Error("concise output leaks the input token")
	}
}

// fakeReport builds a report from rows of pass/fail patterns. Each pattern
// has one character per limit, in limits.All() order: '.' passes, 'F' fails.
func fakeReport(rows map[string]string, order []string) *Report {
	rep := &Report{Input: InputInfo{Source: "sample", PayloadBytes: 131}, Baseline: Baseline{Label: "ES256 token", TokenChars: 299}}
	for _, l := range limits.All() {
		rep.Limits = append(rep.Limits, LimitInfo{ID: l.ID})
	}
	for _, alg := range order {
		res := AlgResult{Alg: alg, TokenChars: 1000, Multiple: 3.3, Limits: map[string]limits.Result{}}
		for i, l := range rep.Limits {
			res.Limits[l.ID] = limits.Result{ID: l.ID, OK: rows[alg][i] == '.'}
		}
		rep.Results = append(rep.Results, res)
	}
	return rep
}

func TestVerdictSentences(t *testing.T) {
	// Limit order: cookie, set-cookie, bearer, url, query.
	cases := []struct {
		name  string
		order []string
		rows  map[string]string
		want  []string
	}{
		{
			name:  "sample",
			order: []string{"ES256", "RS256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128s"},
			rows: map[string]string{
				"ES256": ".....", "RS256": ".....", "ML-DSA-44": ".....",
				"ML-DSA-65": "F...F", "ML-DSA-87": "F...F", "SLH-DSA-SHA2-128s": "FFFFF",
			},
			want: []string{
				"Breaks a single cookie and a 4 KB query string from ML-DSA-65 up.",
				"Breaks a Set-Cookie header, a bearer header, and a full URL from SLH-DSA-SHA2-128s up.",
			},
		},
		{
			name:  "all pass, several algorithms",
			order: []string{"ES256", "RS256"},
			rows:  map[string]string{"ES256": ".....", "RS256": "....."},
			want:  []string{"Fits every limit checked for every chosen algorithm."},
		},
		{
			name:  "all pass, one algorithm",
			order: []string{"ES256"},
			rows:  map[string]string{"ES256": "....."},
			want:  []string{"Fits every limit checked for the chosen algorithm."},
		},
		{
			name:  "one algorithm, some limits fail",
			order: []string{"ML-DSA-65"},
			rows:  map[string]string{"ML-DSA-65": "F...F"},
			want: []string{
				"Fits a Set-Cookie header, a bearer header, and a full URL for the chosen algorithm.",
				"Breaks a single cookie and a 4 KB query string with ML-DSA-65.",
			},
		},
		{
			name:  "one algorithm, every limit fails",
			order: []string{"SLH-DSA-SHA2-128s"},
			rows:  map[string]string{"SLH-DSA-SHA2-128s": "FFFFF"},
			want:  []string{"Breaks every limit checked with SLH-DSA-SHA2-128s."},
		},
		{
			name:  "every limit fails for every algorithm",
			order: []string{"ES256", "ML-DSA-44"},
			rows:  map[string]string{"ES256": "FFFFF", "ML-DSA-44": "FFFFF"},
			want:  []string{"Breaks every limit checked for every chosen algorithm."},
		},
		{
			name:  "some limits hold, others break from the first row",
			order: []string{"ES256", "ML-DSA-44"},
			rows:  map[string]string{"ES256": "F...F", "ML-DSA-44": "F...F"},
			want: []string{
				"Fits a Set-Cookie header, a bearer header, and a full URL for every chosen algorithm.",
				"Breaks a single cookie and a 4 KB query string for every chosen algorithm.",
			},
		},
		{
			name:  "three groups of failing limits",
			order: []string{"ES256", "ML-DSA-44", "ML-DSA-87", "SLH-DSA-SHA2-128s"},
			rows: map[string]string{
				"ES256": ".....", "ML-DSA-44": "F....", "ML-DSA-87": "F...F", "SLH-DSA-SHA2-128s": "FFFFF",
			},
			want: []string{
				"Breaks a single cookie from ML-DSA-44 up.",
				"Breaks a Set-Cookie header, a bearer header, and a full URL from SLH-DSA-SHA2-128s up.",
				"Breaks a 4 KB query string from ML-DSA-87 up.",
			},
		},
		{
			name:  "larger algorithm listed first, later row passes again",
			order: []string{"SLH-DSA-SHA2-128s", "ES256", "ML-DSA-87"},
			rows: map[string]string{
				"SLH-DSA-SHA2-128s": "FFFFF", "ES256": ".....", "ML-DSA-87": "F...F",
			},
			want: []string{
				"Breaks a single cookie and a 4 KB query string with SLH-DSA-SHA2-128s and ML-DSA-87.",
				"Breaks a Set-Cookie header, a bearer header, and a full URL with SLH-DSA-SHA2-128s.",
			},
		},
		{
			name:  "fail, pass, fail on one limit only",
			order: []string{"ML-DSA-87", "ES256", "SLH-DSA-SHA2-128s"},
			rows: map[string]string{
				"ML-DSA-87": "F....", "ES256": ".....", "SLH-DSA-SHA2-128s": "F....",
			},
			want: []string{
				"Fits a Set-Cookie header, a bearer header, a full URL, and a 4 KB query string for every chosen algorithm.",
				"Breaks a single cookie with ML-DSA-87 and SLH-DSA-SHA2-128s.",
			},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := verdictSentences(fakeReport(c.rows, c.order))
			if strings.Join(got, "\n") != strings.Join(c.want, "\n") {
				t.Errorf("verdict =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(c.want, "\n"))
			}
		})
	}
}

func TestJoinListAndComma(t *testing.T) {
	for _, c := range []struct {
		in   []string
		want string
	}{
		{[]string{"a"}, "a"},
		{[]string{"a", "b"}, "a and b"},
		{[]string{"a", "b", "c"}, "a, b, and c"},
	} {
		if got := joinList(c.in); got != c.want {
			t.Errorf("joinList(%v) = %q, want %q", c.in, got, c.want)
		}
	}
	for n, want := range map[int]string{0: "0", 299: "299", 3446: "3,446", 10704: "10,704", 1234567: "1,234,567"} {
		if got := comma(n); got != want {
			t.Errorf("comma(%d) = %q, want %q", n, got, want)
		}
	}
	if got := padLeft("299", 3); got != "299" {
		t.Errorf("padLeft no-op = %q", got)
	}
}

func TestWrapVerdict(t *testing.T) {
	old := verdictWidth
	verdictWidth = 42
	defer func() { verdictWidth = old }()
	got := wrapVerdict([]string{
		"Breaks a single cookie and a 4 KB query string from ML-DSA-65 up.",
		"Breaks a bearer header from SLH-DSA-SHA2-128s up.",
		"SLH-DSA-SHA2-128s-is-one-very-long-unbreakable-word-for-testing",
	})
	want := []string{
		"Verdict: Breaks a single cookie and a 4 KB query",
		"string from ML-DSA-65 up.",
		"Breaks a bearer header from",
		"SLH-DSA-SHA2-128s up.",
		"SLH-DSA-SHA2-128s-is-one-very-long-unbreakable-word-for-testing",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("wrapVerdict =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if got := wrapVerdict(nil); len(got) != 0 {
		t.Errorf("wrapVerdict(nil) = %q", got)
	}
}

func TestConciseWriteFailure(t *testing.T) {
	rep := fakeReport(map[string]string{"ES256": "....."}, []string{"ES256"})
	if err := writeConcise(errWriter{}, rep); err == nil {
		t.Error("expected write error")
	}
}
