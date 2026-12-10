// Package cli implements the pqtoken command line.
package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/flatanimals/pqtoken/internal/algs"
	"github.com/flatanimals/pqtoken/internal/jws"
	"github.com/flatanimals/pqtoken/internal/limits"
)

// Exit codes.
const (
	ExitOK    = 0
	ExitGate  = 1 // a --fail-on limit was exceeded
	ExitUsage = 2 // bad flags or unreadable input
)

const maxInput = 1 << 20

// SamplePayload is the built-in example ID token payload (131 bytes).
const SamplePayload = `{"iss":"https://auth.example.com","sub":"248289761001","aud":"s6BhdRkqt3","exp":1733400000,"iat":1733396400,"nonce":"n-0S6_WzA2Mj"}`

// sampleClaims are the top-level claim names of SamplePayload, in order.
// TestSampleClaimsMatchParser keeps this list in sync with the payload.
var sampleClaims = []string{"iss", "sub", "aud", "exp", "iat", "nonce"}

const usage = `pqtoken shows how a JWT grows under post-quantum signatures and which
real-world size limits it would break.

Usage:
  pqtoken inspect [flags] <jwt>
  pqtoken inspect [flags] -            read the JWT from stdin
  pqtoken inspect [flags] --payload claims.json
  pqtoken inspect [flags] --sample
  pqtoken version

Flags for inspect:
  --sample             use a built-in example ID token
  --payload FILE       use the claims in a JSON file
  --algs LIST          comma-separated algorithms, or "all" (default: ` + "%s" + `)
                       supported: %s
  --cookie-name NAME   cookie name used for the cookie limits (default: session)
  -v, --verbose        show the full report: signature bytes, measured sizes,
                       limits with sources, and algorithm notes
  --json               print machine-readable JSON (always complete; -v has no
                       effect on it)
  --fail-on LIST       exit 1 if any chosen algorithm exceeds one of these limits
                       (comma-separated or repeated; "any" for all)
                       limits: %s

The input signature is never verified. Keys are generated fresh on every run
and are never printed. The input token is never printed back; only lengths and
claim names are shown. Prefer stdin over an argument so the token stays out of
shell history and process lists.

Exit codes: 0 ok, 1 a --fail-on limit was exceeded, 2 usage or input error.
`

// Run executes pqtoken and returns the process exit code.
func Run(args []string, stdin io.Reader, stdout, stderr io.Writer, version string) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, helpText())
		return ExitUsage
	}
	switch args[0] {
	case "inspect":
		return inspect(args[1:], stdin, stdout, stderr, version)
	case "version", "--version", "-version":
		fmt.Fprintf(stdout, "pqtoken %s\n", version)
		return ExitOK
	case "help", "-h", "--help", "-help":
		fmt.Fprint(stdout, helpText())
		return ExitOK
	default:
		fmt.Fprintf(stderr, "pqtoken: unknown command %q\n\n%s", args[0], helpText())
		return ExitUsage
	}
}

func helpText() string {
	return fmt.Sprintf(usage, strings.Join(algs.Default, ","), strings.Join(algs.Names(), ", "), strings.Join(limits.IDs(), ", "))
}

type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error { *l = append(*l, v); return nil }

type options struct {
	sample     bool
	payload    string
	asJSON     bool
	verbose    bool
	cookieName string
	algs       listFlag
	failOn     listFlag
	positional string
}

func parseFlags(args []string, stderr io.Writer) (*options, error) {
	o := &options{}
	fs := flag.NewFlagSet("inspect", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.BoolVar(&o.sample, "sample", false, "")
	fs.StringVar(&o.payload, "payload", "", "")
	fs.BoolVar(&o.asJSON, "json", false, "")
	fs.BoolVar(&o.verbose, "verbose", false, "")
	fs.BoolVar(&o.verbose, "v", false, "")
	fs.StringVar(&o.cookieName, "cookie-name", "session", "")
	fs.Var(&o.algs, "algs", "")
	fs.Var(&o.failOn, "fail-on", "")
	// Allow flags before and after the positional token.
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			break
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
	if len(pos) > 1 {
		return nil, errors.New("expected at most one token argument")
	}
	if len(pos) == 1 {
		o.positional = pos[0]
	}
	return o, nil
}

func inspect(args []string, stdin io.Reader, stdout, stderr io.Writer, version string) int {
	fail := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "pqtoken: "+format+"\n", a...)
		return ExitUsage
	}
	o, err := parseFlags(args, stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stdout, helpText())
			return ExitOK
		}
		return fail("%v (see pqtoken help)", err)
	}

	sources := 0
	for _, set := range []bool{o.sample, o.payload != "", o.positional != ""} {
		if set {
			sources++
		}
	}
	if sources != 1 {
		return fail("give exactly one input: a JWT argument, '-' for stdin, --payload FILE, or --sample")
	}
	if err := limits.ValidCookieName(o.cookieName); err != nil {
		return fail("%v", err)
	}
	failOn, err := limits.ParseIDs(o.failOn)
	if err != nil {
		return fail("--fail-on: %v", err)
	}
	names, err := resolveAlgs(o.algs)
	if err != nil {
		return fail("--algs: %v", err)
	}

	in, err := loadInput(o, stdin)
	if err != nil {
		return fail("%v", err)
	}

	rep, err := buildReport(in, names, limits.Options{CookieName: o.cookieName}, failOn, version)
	if err != nil {
		fmt.Fprintf(stderr, "pqtoken: %v\n", err)
		return ExitUsage
	}

	if o.asJSON {
		err = writeJSON(stdout, rep)
	} else if o.verbose {
		err = writeVerbose(stdout, rep)
	} else {
		err = writeConcise(stdout, rep)
	}
	if err != nil {
		return fail("writing output: %v", err)
	}
	if !rep.Gate.Passed {
		return ExitGate
	}
	return ExitOK
}

func resolveAlgs(values []string) ([]string, error) {
	if len(values) == 0 {
		return append([]string(nil), algs.Default...), nil
	}
	seen := map[string]bool{}
	var out []string
	add := func(n string) {
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	for _, v := range values {
		for _, raw := range strings.Split(v, ",") {
			raw = strings.TrimSpace(raw)
			if raw == "" {
				continue
			}
			if strings.EqualFold(raw, "all") {
				for _, n := range algs.Names() {
					add(n)
				}
				continue
			}
			n, ok := algs.Canonical(raw)
			if !ok {
				return nil, fmt.Errorf("unknown algorithm %q (supported: %s)", raw, strings.Join(algs.Names(), ", "))
			}
			add(n)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no algorithms given")
	}
	return out, nil
}

// input is the unsigned material every algorithm re-signs.
type input struct {
	source         string // "sample", "payload-file" or "jwt"
	header         *jws.Header
	payload        []byte
	payloadClaims  []string
	inputAlg       string
	inputChars     int // 0 unless source is "jwt"
	headerOriginal bool
}

func loadInput(o *options, stdin io.Reader) (*input, error) {
	switch {
	case o.sample:
		return &input{source: "sample", header: jws.NewHeader("ES256"), payload: []byte(SamplePayload), payloadClaims: append([]string(nil), sampleClaims...)}, nil
	case o.payload != "":
		f, err := os.Open(o.payload)
		if err != nil {
			return nil, errors.New("cannot read the --payload file")
		}
		defer f.Close()
		raw, err := io.ReadAll(io.LimitReader(f, maxInput+1))
		if err != nil || len(raw) > maxInput {
			return nil, errors.New("cannot read the --payload file (unreadable or over 1 MiB)")
		}
		p, claims, err := jws.PayloadFromJSON(raw)
		if err != nil {
			return nil, err
		}
		return &input{source: "payload-file", header: jws.NewHeader("ES256"), payload: p, payloadClaims: claims}, nil
	}
	tok := o.positional
	if tok == "-" {
		raw, err := io.ReadAll(io.LimitReader(stdin, maxInput+1))
		if err != nil || len(raw) > maxInput {
			return nil, errors.New("cannot read stdin (unreadable or over 1 MiB)")
		}
		tok = string(raw)
	}
	t, err := jws.Parse(tok)
	if err != nil {
		return nil, err
	}
	return &input{source: "jwt", header: t.Header, payload: t.Payload, payloadClaims: t.PayloadClaims, inputAlg: t.Header.Alg(), inputChars: t.Chars}, nil
}
