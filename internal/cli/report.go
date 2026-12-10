package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"strings"
	"text/tabwriter"

	"github.com/flatanimals/pqtoken/internal/algs"
	"github.com/flatanimals/pqtoken/internal/jws"
	"github.com/flatanimals/pqtoken/internal/limits"
)

// newSigner creates a signer for an algorithm. Tests replace it to simulate
// key generation, signing, and self-check failures.
var newSigner = algs.New

// Report is the full result of one inspect run; it is also the JSON shape.
type Report struct {
	Tool       string      `json:"tool"`
	Version    string      `json:"version"`
	Input      InputInfo   `json:"input"`
	Baseline   Baseline    `json:"baseline"`
	CookieName string      `json:"cookie_name"`
	Limits     []LimitInfo `json:"limits"`
	Results    []AlgResult `json:"results"`
	Gate       Gate        `json:"gate"`
	Warnings   []string    `json:"warnings"`
}

// InputInfo describes the input without echoing it: lengths and names only.
type InputInfo struct {
	Source        string   `json:"source"`
	TokenChars    *int     `json:"token_chars"`
	Alg           *string  `json:"alg"`
	HeaderClaims  []string `json:"header_claims"`
	PayloadBytes  int      `json:"payload_bytes"`
	PayloadClaims []string `json:"payload_claims"`
}

// Baseline is what size multiples are measured against.
type Baseline struct {
	Label      string `json:"label"`
	TokenChars int    `json:"token_chars"`
}

// LimitInfo documents one limit.
type LimitInfo struct {
	ID      string `json:"id"`
	Max     int    `json:"max"`
	Counted string `json:"counted"`
	Source  string `json:"source"`
	Ref     string `json:"ref"`
}

// AlgResult is one algorithm's measured token.
type AlgResult struct {
	Alg            string                   `json:"alg"`
	Standard       string                   `json:"standard"`
	SignatureBytes int                      `json:"signature_bytes"`
	TokenChars     int                      `json:"token_chars"`
	Multiple       float64                  `json:"multiple"`
	Limits         map[string]limits.Result `json:"limits"`
}

// Gate is the --fail-on verdict.
type Gate struct {
	FailOn []string            `json:"fail_on"`
	Failed map[string][]string `json:"failed"` // limit ID -> algorithms over it
	Passed bool                `json:"passed"`
}

func buildReport(in *input, names []string, lo limits.Options, failOn []string, version string) (*Report, error) {
	rep := &Report{
		Tool:       "pqtoken",
		Version:    version,
		CookieName: lo.CookieName,
		Warnings:   []string{},
		Input: InputInfo{
			Source:        in.source,
			HeaderClaims:  in.header.Names(),
			PayloadBytes:  len(in.payload),
			PayloadClaims: in.payloadClaims,
		},
	}
	if in.source == "jwt" {
		n := in.inputChars
		rep.Input.TokenChars = &n
		if in.inputAlg != "" {
			a := in.inputAlg
			rep.Input.Alg = &a
		}
		for _, h := range []string{"x5c", "jwk", "jku", "x5u"} {
			if in.header.Has(h) {
				rep.Warnings = append(rep.Warnings, fmt.Sprintf("header carries %q; it is copied as-is, but a post-quantum token would need a post-quantum key or certificate there, which is far larger. Prefer kid plus a JWKS.", h))
			}
		}
	}
	for _, l := range limits.All() {
		rep.Limits = append(rep.Limits, LimitInfo{ID: l.ID, Max: l.Max, Counted: l.Counted, Source: l.Source, Ref: l.Ref})
	}

	type measured struct {
		sigBytes, chars int
		std             string
	}
	measure := func(name string) (*measured, error) {
		s, err := newSigner(name)
		if err != nil {
			return nil, err
		}
		si := jws.SigningInput(in.header.WithAlg(name), in.payload)
		sig, err := s.Sign([]byte(si))
		if err != nil {
			return nil, fmt.Errorf("%s: signing failed: %w", name, err)
		}
		if !s.Verify([]byte(si), sig) {
			return nil, fmt.Errorf("%s: self-check failed: the new signature did not verify", name)
		}
		return &measured{len(sig), len(jws.Compact(si, sig)), s.Standard}, nil
	}

	byAlg := map[string]*measured{}
	for _, n := range names {
		m, err := measure(n)
		if err != nil {
			return nil, err
		}
		byAlg[n] = m
	}

	if in.source == "jwt" {
		rep.Baseline = Baseline{Label: "input token", TokenChars: in.inputChars}
	} else {
		m, ok := byAlg["ES256"]
		if !ok {
			var err error
			if m, err = measure("ES256"); err != nil {
				return nil, err
			}
		}
		rep.Baseline = Baseline{Label: "ES256 token", TokenChars: m.chars}
	}

	rep.Gate = Gate{FailOn: append([]string{}, failOn...), Failed: map[string][]string{}, Passed: true}
	for _, n := range names {
		m := byAlg[n]
		res := AlgResult{
			Alg:            n,
			Standard:       m.std,
			SignatureBytes: m.sigBytes,
			TokenChars:     m.chars,
			Multiple:       math.Round(float64(m.chars)/float64(rep.Baseline.TokenChars)*100) / 100,
			Limits:         map[string]limits.Result{},
		}
		for _, r := range limits.Evaluate(m.chars, lo) {
			res.Limits[r.ID] = r
		}
		rep.Results = append(rep.Results, res)
		for _, id := range failOn {
			if !res.Limits[id].OK {
				rep.Gate.Failed[id] = append(rep.Gate.Failed[id], n)
				rep.Gate.Passed = false
			}
		}
	}
	return rep, nil
}

func writeJSON(w io.Writer, rep *Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(rep)
}

// writeVerbose prints the full report: the header block, signature bytes and
// measured sizes, the limit table with sources, algorithm notes, and the
// "signatures are not urgent" footer.
func writeVerbose(w io.Writer, rep *Report) error {
	var sb strings.Builder
	p := func(format string, a ...any) { fmt.Fprintf(&sb, format+"\n", a...) }

	p("pqtoken: how a JWT grows under post-quantum signatures")
	p("")
	switch rep.Input.Source {
	case "sample":
		p("input     built-in sample ID token")
	case "payload-file":
		p("input     claims from a --payload file, signed with a fresh header")
	default:
		alg := "unknown"
		if rep.Input.Alg != nil {
			alg = *rep.Input.Alg
		}
		p("input     JWT, %d chars, alg %s (signature not verified, token not shown)", *rep.Input.TokenChars, alg)
	}
	p("header    %s", names(rep.Input.HeaderClaims))
	p("payload   %d bytes; claims: %s", rep.Input.PayloadBytes, names(rep.Input.PayloadClaims))
	p("baseline  %s, %d chars (multiples are against this)", rep.Baseline.Label, rep.Baseline.TokenChars)
	p("cookie    name %q (%d bytes)", rep.CookieName, len(rep.CookieName))
	p("")

	tw := tabwriter.NewWriter(&sb, 0, 0, 2, ' ', 0)
	head := []string{"ALG", "SIG BYTES", "TOKEN CHARS", "VS BASE"}
	for _, l := range rep.Limits {
		head = append(head, strings.ToUpper(l.ID))
	}
	fmt.Fprintln(tw, strings.Join(head, "\t"))
	for _, r := range rep.Results {
		row := []string{r.Alg, fmt.Sprint(r.SignatureBytes), fmt.Sprint(r.TokenChars), fmt.Sprintf("%.1fx", r.Multiple)}
		for _, l := range rep.Limits {
			lr := r.Limits[l.ID]
			if lr.OK {
				row = append(row, fmt.Sprintf("ok %d", lr.Measured))
			} else {
				row = append(row, fmt.Sprintf("FAIL %d", lr.Measured))
			}
		}
		fmt.Fprintln(tw, strings.Join(row, "\t"))
	}
	// tabwriter only fails if its underlying writer fails; here that is a
	// strings.Builder, which never fails.
	_ = tw.Flush()
	p("")
	p("A limit passes when the measured size is at or under it. Sizes are bytes.")
	p("")
	p("Limits")
	for _, l := range rep.Limits {
		p("  %-10s %5d  %s", l.ID, l.Max, l.Counted)
		p("  %-10s        source: %s", "", l.Source)
		p("  %-10s        ref:    %s", "", l.Ref)
	}

	p("")
	p("Algorithm names (sizes cited in %s)", limits.ResearchURL+"#1-signature-algorithms")
	for _, r := range rep.Results {
		p("  %-18s %s", r.Alg, r.Standard)
	}
	for _, r := range rep.Results {
		switch r.Alg {
		case "RS256":
			p("  RS256 is measured with a fresh RSA-2048 key (256-byte signature).")
		case "ES256":
			p("  ES256 is measured with P-256 and a raw R||S signature (64 bytes).")
		}
	}

	p("")
	p("Every size and limit above is cited in %s", limits.ResearchURL)
	p("Items the research could not confirm (Safari caps, PQ certificate sizes, CNSA 2.0 dates) are listed under its section 7 and are not used here.")

	for _, wmsg := range rep.Warnings {
		p("")
		p("warning: %s", wmsg)
	}

	if gate := gateLine(rep); gate != "" {
		p("")
		p("%s", gate)
	}
	p("")
	p("Signatures are not urgent the way key exchange is: harvest-now-decrypt-later does")
	p("not apply to them. The practical risk is infrastructure limits breaking during migration.")
	_, err := io.WriteString(w, sb.String())
	return err
}

func names(n []string) string {
	if len(n) == 0 {
		return "(none)"
	}
	return strings.Join(n, ", ")
}

// gateLine is the --fail-on result, or "" when --fail-on was not given.
func gateLine(rep *Report) string {
	if len(rep.Gate.FailOn) == 0 {
		return ""
	}
	if rep.Gate.Passed {
		return fmt.Sprintf("gate: passed (checked %s)", strings.Join(rep.Gate.FailOn, ", "))
	}
	var ids []string
	for _, id := range rep.Gate.FailOn {
		if a := rep.Gate.Failed[id]; len(a) > 0 {
			ids = append(ids, fmt.Sprintf("%s (%s)", id, strings.Join(a, ", ")))
		}
	}
	return "gate: FAILED: " + strings.Join(ids, "; ")
}
