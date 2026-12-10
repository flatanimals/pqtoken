package cli

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func run(t *testing.T, stdin string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errb bytes.Buffer
	code = Run(args, strings.NewReader(stdin), &out, &errb, "test")
	return code, out.String(), errb.String()
}

func b64(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

// Reference compact-token lengths for the 131-byte sample payload, from the
// research script (computed-example.txt).
var referenceChars = map[string]int{
	"ES256":             299,
	"RS256":             555,
	"ML-DSA-44":         3446,
	"ML-DSA-65":         4631,
	"ML-DSA-87":         6389,
	"SLH-DSA-SHA2-128s": 10704,
}

func decode(t *testing.T, stdout string) Report {
	t.Helper()
	var rep Report
	if err := json.Unmarshal([]byte(stdout), &rep); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, stdout)
	}
	return rep
}

func TestSampleMatchesReferenceNumbers(t *testing.T) {
	code, out, errs := run(t, "", "inspect", "--sample", "--json", "--cookie-name", "id_token")
	if code != ExitOK {
		t.Fatalf("exit %d: %s", code, errs)
	}
	rep := decode(t, out)
	if len(rep.Results) != len(referenceChars) {
		t.Fatalf("got %d results", len(rep.Results))
	}
	for _, r := range rep.Results {
		if want := referenceChars[r.Alg]; r.TokenChars != want {
			t.Errorf("%s: token chars %d, want %d", r.Alg, r.TokenChars, want)
		}
	}
	if rep.Baseline.TokenChars != 299 || rep.Baseline.Label != "ES256 token" {
		t.Errorf("baseline = %+v", rep.Baseline)
	}
	if rep.Input.PayloadBytes != 131 {
		t.Errorf("payload bytes = %d", rep.Input.PayloadBytes)
	}

	// Limit table from the research doc (cookie name "id_token", 8 bytes).
	failing := map[string][]string{
		"cookie":     {"ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128s"},
		"query":      {"ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128s"},
		"bearer":     {"SLH-DSA-SHA2-128s"},
		"url":        {"SLH-DSA-SHA2-128s"},
		"set-cookie": {"SLH-DSA-SHA2-128s"},
	}
	for limit, algs := range failing {
		want := map[string]bool{}
		for _, a := range algs {
			want[a] = true
		}
		for _, r := range rep.Results {
			if got := !r.Limits[limit].OK; got != want[r.Alg] {
				t.Errorf("%s/%s: fail=%v, want %v (measured %d)", limit, r.Alg, got, want[r.Alg], r.Limits[limit].Measured)
			}
		}
	}
	for _, r := range rep.Results {
		if r.Alg == "ML-DSA-44" && r.Limits["cookie"].Measured != 3454 {
			t.Errorf("ML-DSA-44 cookie measured %d, want 3454", r.Limits["cookie"].Measured)
		}
	}
}

func TestMultiples(t *testing.T) {
	_, out, _ := run(t, "", "inspect", "--sample", "--json", "--algs", "ES256,ML-DSA-44")
	rep := decode(t, out)
	if rep.Results[0].Multiple != 1 || rep.Results[1].Multiple != 11.53 {
		t.Errorf("multiples = %v, %v", rep.Results[0].Multiple, rep.Results[1].Multiple)
	}
}

func TestJSONShape(t *testing.T) {
	_, out, _ := run(t, "", "inspect", "--sample", "--json", "--algs", "ES256,ML-DSA-65", "--fail-on", "cookie")
	var top map[string]json.RawMessage
	if err := json.Unmarshal([]byte(out), &top); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"tool", "version", "input", "baseline", "cookie_name", "limits", "results", "gate", "warnings"} {
		if _, ok := top[k]; !ok {
			t.Errorf("missing top-level key %q", k)
		}
	}
	var results []map[string]json.RawMessage
	if err := json.Unmarshal(top["results"], &results); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"alg", "standard", "signature_bytes", "token_chars", "multiple", "limits"} {
		if _, ok := results[0][k]; !ok {
			t.Errorf("results[0] missing %q", k)
		}
	}
	var lim map[string]map[string]any
	if err := json.Unmarshal(results[1]["limits"], &lim); err != nil {
		t.Fatal(err)
	}
	c := lim["cookie"]
	if c["limit"] != float64(4096) || c["ok"] != false || c["measured"] != float64(4638) {
		t.Errorf("cookie result = %v", c)
	}
	rep := decode(t, out)
	if rep.Gate.Passed || len(rep.Gate.Failed["cookie"]) != 1 || rep.Gate.Failed["cookie"][0] != "ML-DSA-65" {
		t.Errorf("gate = %+v", rep.Gate)
	}
	if rep.Input.TokenChars != nil || rep.Input.Alg != nil {
		t.Error("sample input should have null token_chars and alg")
	}
}

func TestExitCodes(t *testing.T) {
	dir := t.TempDir()
	badFile := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(badFile, []byte("[1,2]"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		args []string
		want int
	}{
		{"no fail-on never gates", []string{"inspect", "--sample", "--algs", "ML-DSA-87"}, ExitOK},
		{"gate passes", []string{"inspect", "--sample", "--algs", "ES256,ML-DSA-44", "--fail-on", "cookie,bearer"}, ExitOK},
		{"cookie gate fails", []string{"inspect", "--sample", "--algs", "ML-DSA-65", "--fail-on", "cookie"}, ExitGate},
		{"query gate fails", []string{"inspect", "--sample", "--algs", "ML-DSA-65", "--fail-on", "query"}, ExitGate},
		{"unrelated limit passes", []string{"inspect", "--sample", "--algs", "ML-DSA-65", "--fail-on", "bearer,url"}, ExitOK},
		{"any includes cookie", []string{"inspect", "--sample", "--algs", "ML-DSA-65", "--fail-on", "any"}, ExitGate},
		{"repeated fail-on", []string{"inspect", "--sample", "--algs", "ML-DSA-65", "--fail-on", "url", "--fail-on", "cookie"}, ExitGate},
		{"gate only checks chosen algs", []string{"inspect", "--sample", "--algs", "ES256", "--fail-on", "any"}, ExitOK},
		{"long cookie name tips the gate", []string{"inspect", "--sample", "--algs", "ML-DSA-44", "--fail-on", "cookie", "--cookie-name", strings.Repeat("c", 700)}, ExitGate},
		{"unknown limit", []string{"inspect", "--sample", "--fail-on", "nope"}, ExitUsage},
		{"unknown alg", []string{"inspect", "--sample", "--algs", "HS256"}, ExitUsage},
		{"no input", []string{"inspect"}, ExitUsage},
		{"two inputs", []string{"inspect", "--sample", "--payload", "x.json"}, ExitUsage},
		{"bad token", []string{"inspect", "not-a-jwt"}, ExitUsage},
		{"missing payload file", []string{"inspect", "--payload", filepath.Join(dir, "none.json")}, ExitUsage},
		{"non-object payload", []string{"inspect", "--payload", badFile}, ExitUsage},
		{"bad cookie name", []string{"inspect", "--sample", "--cookie-name", "a b"}, ExitUsage},
		{"unknown flag", []string{"inspect", "--sample", "--nope"}, ExitUsage},
		{"unknown command", []string{"frobnicate"}, ExitUsage},
		{"no command", nil, ExitUsage},
		{"help", []string{"help"}, ExitOK},
		{"version", []string{"version"}, ExitOK},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if code, _, errs := run(t, "", c.args...); code != c.want {
				t.Errorf("exit %d, want %d (stderr: %s)", code, c.want, errs)
			}
		})
	}
}

func TestRealTokenViaStdinArgAndNoLeaks(t *testing.T) {
	const email, name, sub = "jane.doe@example.org", "Jane Q. Doe", "user-8675309"
	header := b64(`{"alg":"RS256","typ":"JWT","kid":"key-2026-secret-kid"}`)
	payload := b64(`{"sub":"` + sub + `","email":"` + email + `","name":"` + name + `","groups":["a","b"]}`)
	sig := b64(strings.Repeat("S", 256))
	token := header + "." + payload + "." + sig

	for label, do := range map[string]func() (int, string, string){
		"stdin": func() (int, string, string) { return run(t, token+"\n", "inspect", "-", "--algs", "ES256,ML-DSA-44") },
		"arg":   func() (int, string, string) { return run(t, "", "inspect", token, "--algs", "ES256,ML-DSA-44") },
		"stdin verbose": func() (int, string, string) {
			return run(t, token+"\n", "inspect", "-", "-v", "--algs", "ES256,ML-DSA-44")
		},
		"arg verbose": func() (int, string, string) {
			return run(t, "", "inspect", token, "--verbose", "--algs", "ES256,ML-DSA-44")
		},
		"json": func() (int, string, string) {
			return run(t, token, "inspect", "-", "--json", "--algs", "ES256,ML-DSA-44")
		},
	} {
		code, out, errs := do()
		if code != ExitOK {
			t.Fatalf("%s: exit %d: %s", label, code, errs)
		}
		for _, secret := range []string{token, header, payload, sig, email, name, sub, "key-2026-secret-kid", "Jane"} {
			if strings.Contains(out, secret) || strings.Contains(errs, secret) {
				t.Errorf("%s: output leaks %q", label, secret)
			}
		}
		// Only the verbose report and JSON list claim names.
		if !strings.Contains(label, "verbose") && label != "json" {
			continue
		}
		for _, claim := range []string{"sub", "email", "name", "groups"} {
			if !strings.Contains(out, claim) {
				t.Errorf("%s: claim name %q not shown", label, claim)
			}
		}
	}

	_, out, _ := run(t, token, "inspect", "-", "--json", "--algs", "ES256")
	rep := decode(t, out)
	if rep.Baseline.Label != "input token" || rep.Baseline.TokenChars != len(token) {
		t.Errorf("baseline = %+v, want input token of %d", rep.Baseline, len(token))
	}
	if rep.Input.Source != "jwt" || *rep.Input.TokenChars != len(token) || *rep.Input.Alg != "RS256" {
		t.Errorf("input = %+v", rep.Input)
	}
	if strings.Join(rep.Input.HeaderClaims, ",") != "alg,typ,kid" {
		t.Errorf("header claims = %v", rep.Input.HeaderClaims)
	}
	// Same header claims (alg swapped) + same payload: ES256 token is
	// header' + payload + 86-char signature.
	hdr := b64(`{"alg":"ES256","typ":"JWT","kid":"key-2026-secret-kid"}`)
	if want := len(hdr) + 1 + len(payload) + 1 + 86; rep.Results[0].TokenChars != want {
		t.Errorf("ES256 chars = %d, want %d", rep.Results[0].TokenChars, want)
	}
}

func TestFlagsAfterToken(t *testing.T) {
	token := b64(`{"alg":"ES256"}`) + "." + b64(`{"a":1}`) + "." + b64("x")
	code, out, errs := run(t, "", "inspect", token, "--json", "--algs", "Ed25519", "--cookie-name", "sid")
	if code != ExitOK {
		t.Fatalf("exit %d: %s", code, errs)
	}
	rep := decode(t, out)
	if rep.CookieName != "sid" || rep.Results[0].Alg != "Ed25519" || rep.Results[0].SignatureBytes != 64 {
		t.Errorf("unexpected report: %+v", rep.Results)
	}
}

func TestPayloadFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "claims.json")
	if err := os.WriteFile(path, []byte("{\n  \"sub\": \"x\",\n  \"scope\": \"read write\"\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errs := run(t, "", "inspect", "--payload", path, "--json", "--algs", "ES256")
	if code != ExitOK {
		t.Fatalf("exit %d: %s", code, errs)
	}
	rep := decode(t, out)
	if rep.Input.Source != "payload-file" || rep.Input.PayloadBytes != len(`{"sub":"x","scope":"read write"}`) {
		t.Errorf("input = %+v", rep.Input)
	}
	if strings.Contains(out, "read write") {
		t.Error("claim values must not be printed")
	}
}

func TestHeaderKeyMaterialWarning(t *testing.T) {
	token := b64(`{"alg":"RS256","x5c":["AAAA"]}`) + "." + b64(`{"a":1}`) + "." + b64("x")
	_, out, _ := run(t, "", "inspect", token, "--json", "--algs", "ES256")
	if w := decode(t, out).Warnings; len(w) != 1 || !strings.Contains(w[0], "x5c") {
		t.Errorf("warnings = %v", w)
	}
	if strings.Contains(out, "AAAA") {
		t.Error("header values must not be printed")
	}
}

func TestTextOutput(t *testing.T) {
	code, out, _ := run(t, "", "inspect", "--sample", "-v", "--algs", "ES256,ML-DSA-65", "--fail-on", "cookie")
	if code != ExitGate {
		t.Fatalf("exit %d", code)
	}
	for _, want := range []string{"ML-DSA-65", "4631", "15.5x", "FAIL 4638", "ok 306", "gate: FAILED: cookie (ML-DSA-65)", "RFC 9964", "harvest-now-decrypt-later"} {
		if !strings.Contains(out, want) {
			t.Errorf("text output missing %q\n%s", want, out)
		}
	}
}

func TestNoPrivateKeyMaterialOrIdentifiers(t *testing.T) {
	_, out, errs := run(t, "", "inspect", "--sample", "--algs", "all")
	all := strings.ToLower(out + errs)
	for _, bad := range []string{"private key", "secret key"} {
		if strings.Contains(all, bad) {
			t.Errorf("output mentions %q", bad)
		}
	}
}
