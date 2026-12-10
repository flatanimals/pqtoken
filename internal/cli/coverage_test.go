package cli

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/flatanimals/pqtoken/internal/algs"
	"github.com/flatanimals/pqtoken/internal/jws"
)

var errBoom = errors.New("boom")

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errBoom }

type errWriter struct{}

func (errWriter) Write([]byte) (int, error) { return 0, errBoom }

func TestInspectHelpFlag(t *testing.T) {
	for _, h := range []string{"-h", "--help"} {
		code, out, errs := run(t, "", "inspect", h)
		if code != ExitOK || !strings.Contains(out, "Usage:") || errs != "" {
			t.Errorf("%s: exit %d, stdout has usage=%v, stderr=%q", h, code, strings.Contains(out, "Usage:"), errs)
		}
	}
}

func TestInspectFlagAndArgumentErrors(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"two tokens", []string{"inspect", "a.b.c", "d.e.f"}, "expected at most one token argument"},
		{"flag after two tokens", []string{"inspect", "a.b.c", "--json", "d.e.f"}, "expected at most one token argument"},
		{"empty algs", []string{"inspect", "--sample", "--algs", ""}, "--algs: no algorithms given"},
		{"only commas", []string{"inspect", "--sample", "--algs", " , ,"}, "--algs: no algorithms given"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			code, out, errs := run(t, "", c.args...)
			if code != ExitUsage || out != "" || !strings.Contains(errs, c.want) {
				t.Errorf("exit %d, stdout %q, stderr %q; want exit 2 and %q", code, out, errs, c.want)
			}
		})
	}
}

func TestAlgsListSkipsEmptyEntriesAndDeduplicates(t *testing.T) {
	code, out, errs := run(t, "", "inspect", "--sample", "--json", "--algs", "ES256,,es256, RS256 ,all,all")
	if code != ExitOK {
		t.Fatalf("exit %d: %s", code, errs)
	}
	var got []string
	for _, r := range decode(t, out).Results {
		got = append(got, r.Alg)
	}
	if want := strings.Join(algs.Names(), ","); strings.Join(got, ",") != want {
		t.Errorf("results = %v, want %s", got, want)
	}
}

func TestUnreadableAndOversizedInput(t *testing.T) {
	big := strings.Repeat("a", maxInput+1)

	var out, errb bytes.Buffer
	if code := Run([]string{"inspect", "-"}, errReader{}, &out, &errb, "test"); code != ExitUsage || !strings.Contains(errb.String(), "cannot read stdin") {
		t.Errorf("stdin error: exit %d, stderr %q", code, errb.String())
	}
	if code, _, errs := run(t, big, "inspect", "-"); code != ExitUsage || !strings.Contains(errs, "cannot read stdin") {
		t.Errorf("stdin over 1 MiB: exit %d, stderr %q", code, errs)
	}

	dir := t.TempDir()
	if code, _, errs := run(t, "", "inspect", "--payload", dir); code != ExitUsage || !strings.Contains(errs, "cannot read the --payload file") {
		t.Errorf("payload is a directory: exit %d, stderr %q", code, errs)
	}
	bigFile := filepath.Join(dir, "big.json")
	if err := os.WriteFile(bigFile, []byte(`{"a":"`+big+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errs := run(t, "", "inspect", "--payload", bigFile); code != ExitUsage || !strings.Contains(errs, "over 1 MiB") {
		t.Errorf("payload over 1 MiB: exit %d, stderr %q", code, errs)
	}
}

func TestOutputWriteFailure(t *testing.T) {
	for _, extra := range [][]string{nil, {"--json"}} {
		var errb bytes.Buffer
		args := append([]string{"inspect", "--sample", "--algs", "ES256"}, extra...)
		code := Run(args, strings.NewReader(""), errWriter{}, &errb, "test")
		if code != ExitUsage || !strings.Contains(errb.String(), "writing output: boom") {
			t.Errorf("%v: exit %d, stderr %q", extra, code, errb.String())
		}
	}
}

// fakeSigner fails on demand to exercise buildReport's error paths.
func fakeSigner(inner *algs.Signer, signErr error, verifyOK bool) *algs.Signer {
	return &algs.Signer{
		Standard: "test",
		Sign: func(msg []byte) ([]byte, error) {
			if signErr != nil {
				return nil, signErr
			}
			return inner.Sign(msg)
		},
		Verify: func(msg, sig []byte) bool {
			return verifyOK && inner.Verify(msg, sig)
		},
	}
}

func withSigner(t *testing.T, fn func(name string) (*algs.Signer, error)) {
	t.Helper()
	old := newSigner
	newSigner = fn
	t.Cleanup(func() { newSigner = old })
}

func TestReportSigningFailures(t *testing.T) {
	es, err := algs.New("ES256")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name     string
		newErr   error
		signErr  error
		verifyOK bool
		want     string
	}{
		{"key generation fails", errBoom, nil, false, "boom"},
		{"signing fails", nil, errBoom, true, "ES256: signing failed: boom"},
		{"self-check fails", nil, nil, false, "ES256: self-check failed"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			withSigner(t, func(string) (*algs.Signer, error) {
				if c.newErr != nil {
					return nil, c.newErr
				}
				return fakeSigner(es, c.signErr, c.verifyOK), nil
			})
			code, out, errs := run(t, "", "inspect", "--sample", "--algs", "ES256")
			if code != ExitUsage || out != "" || !strings.Contains(errs, c.want) {
				t.Errorf("exit %d, stdout %q, stderr %q; want exit 2 and %q", code, out, errs, c.want)
			}
		})
	}
}

func TestBaselineES256Failure(t *testing.T) {
	// Without ES256 in --algs, the ES256 baseline is measured separately.
	withSigner(t, func(name string) (*algs.Signer, error) {
		if name == "ES256" {
			return nil, errBoom
		}
		return algs.New(name)
	})
	code, _, errs := run(t, "", "inspect", "--sample", "--algs", "ML-DSA-44")
	if code != ExitUsage || !strings.Contains(errs, "boom") {
		t.Errorf("exit %d, stderr %q", code, errs)
	}
	code, _, errs = run(t, "", "inspect", "--sample", "--algs", "ES256,ML-DSA-44")
	if code != ExitUsage {
		t.Errorf("explicit ES256: exit %d, stderr %q", code, errs)
	}
}

func TestTextOutputForJWTInputAndWarnings(t *testing.T) {
	token := b64(`{"alg":"RS256","x5c":["AAAA"]}`) + "." + b64(`{"sub":"1"}`) + "." + b64("x")
	code, out, errs := run(t, "", "inspect", token, "-v", "--algs", "ES256")
	if code != ExitOK {
		t.Fatalf("exit %d: %s", code, errs)
	}
	for _, want := range []string{"input     JWT, ", "alg RS256 (signature not verified, token not shown)", "warning: header carries \"x5c\""} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}

	noAlg := b64(`{"typ":"JWT"}`) + "." + b64(`{}`) + "." + b64("x")
	_, out, _ = run(t, "", "inspect", noAlg, "-v", "--algs", "RS256")
	for _, want := range []string{"alg unknown", "header    typ", "payload   2 bytes; claims: (none)"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
}

func TestSampleClaimsMatchParser(t *testing.T) {
	_, claims, err := jws.PayloadFromJSON([]byte(SamplePayload))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(claims, ",") != strings.Join(sampleClaims, ",") {
		t.Errorf("sampleClaims = %v, parser says %v", sampleClaims, claims)
	}
}

func TestTextOutputForPayloadFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "claims.json")
	if err := os.WriteFile(path, []byte(`{"sub":"x"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errs := run(t, "", "inspect", "--payload", path, "-v", "--algs", "ES256")
	if code != ExitOK || !strings.Contains(out, "input     claims from a --payload file, signed with a fresh header") {
		t.Errorf("exit %d, stderr %q\n%s", code, errs, out)
	}
}
