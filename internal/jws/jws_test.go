package jws

import (
	"encoding/base64"
	"strings"
	"testing"
)

func b64(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

func TestParseKeepsOrderAndSwapsAlg(t *testing.T) {
	tok := b64(`{"kid":"abc","alg":"RS256","typ":"JWT"}`) + "." + b64(`{"b":1,"a":{"x": 2}}`) + "." + b64("sig")
	p, err := Parse(tok)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(p.Header.Names(), ","); got != "kid,alg,typ" {
		t.Errorf("header names = %s", got)
	}
	if got := strings.Join(p.PayloadClaims, ","); got != "b,a" {
		t.Errorf("payload claims = %s", got)
	}
	if got, want := string(p.Header.WithAlg("ML-DSA-44")), `{"kid":"abc","alg":"ML-DSA-44","typ":"JWT"}`; got != want {
		t.Errorf("WithAlg = %s, want %s", got, want)
	}
	if p.Chars != len(tok) {
		t.Errorf("Chars = %d, want %d", p.Chars, len(tok))
	}
	if p.Header.Alg() != "RS256" {
		t.Errorf("Alg = %q", p.Header.Alg())
	}
}

func TestWithAlgInsertsMissingAlgFirst(t *testing.T) {
	p, err := Parse(b64(`{"typ":"JWT"}`) + "." + b64(`{}`) + ".")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(p.Header.WithAlg("ES256")), `{"alg":"ES256","typ":"JWT"}`; got != want {
		t.Errorf("got %s want %s", got, want)
	}
}

func TestNewHeaderMatchesReferenceBytes(t *testing.T) {
	// The research script encodes {"alg":"ML-DSA-44","typ":"JWT"} (31 bytes).
	if got := string(NewHeader("x").WithAlg("ML-DSA-44")); got != `{"alg":"ML-DSA-44","typ":"JWT"}` || len(got) != 31 {
		t.Errorf("header = %s (%d bytes)", got, len(got))
	}
}

func TestParseErrorsDoNotEchoInput(t *testing.T) {
	secret := "jane.doe@example.com"
	cases := map[string]string{
		"two parts":    b64(`{"alg":"x"}`) + "." + b64(`{"email":"`+secret+`"}`),
		"jwe":          "a.b.c.d.e",
		"bad base64":   "!!!." + b64(`{"email":"`+secret+`"}`) + ".x",
		"array header": b64(`[1]`) + "." + b64(`{"email":"`+secret+`"}`) + ".x",
		"bad payload":  b64(`{"alg":"x"}`) + "." + b64(`not json `+secret) + ".x",
	}
	for name, in := range cases {
		_, err := Parse(in)
		if err == nil {
			t.Errorf("%s: expected an error", name)
			continue
		}
		if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), in) {
			t.Errorf("%s: error echoes input: %v", name, err)
		}
	}
}

func TestPayloadFromJSON(t *testing.T) {
	p, claims, err := PayloadFromJSON([]byte("{\n  \"sub\": \"1\",\n  \"n\": [1, 2]\n}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if string(p) != `{"sub":"1","n":[1,2]}` || strings.Join(claims, ",") != "sub,n" {
		t.Errorf("got %s %v", p, claims)
	}
	for _, bad := range []string{``, `[]`, `"x"`, `{"a":1} {"b":2}`, `{"a":`} {
		if _, _, err := PayloadFromJSON([]byte(bad)); err == nil {
			t.Errorf("%q should be rejected", bad)
		}
	}
}

func TestCompactLengthMath(t *testing.T) {
	// 31-byte header -> 42 chars, 131-byte payload -> 175 chars, 2420-byte sig -> 3227 chars.
	h := []byte(strings.Repeat("h", 31))
	p := []byte(strings.Repeat("p", 131))
	tok := Compact(SigningInput(h, p), make([]byte, 2420))
	if want := 42 + 1 + 175 + 1 + 3227; len(tok) != want {
		t.Errorf("len = %d, want %d", len(tok), want)
	}
}

func TestParseObjectErrorPaths(t *testing.T) {
	cases := []struct {
		name    string
		payload string
		want    string
	}{
		{"bad key syntax", `{,}`, "JWT payload: not valid JSON"},
		{"non-string key", `{1:2}`, "JWT payload: not valid JSON"},
		{"truncated before value", `{"a":`, "JWT payload: not valid JSON"},
		{"truncated after value", `{"a":1`, "JWT payload: not valid JSON"},
		{"mismatched closing bracket", `{]`, "JWT payload: not valid JSON"},
		{"trailing object", `{}{}`, "JWT payload: trailing data after JSON object"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := Parse(b64(`{"alg":"ES256"}`) + "." + b64(c.payload) + ".sig")
			if err == nil || err.Error() != c.want {
				t.Errorf("Parse error = %v, want %q", err, c.want)
			}
			_, _, err = PayloadFromJSON([]byte(c.payload))
			want := "payload: " + strings.TrimPrefix(c.want, "JWT payload: ")
			if err == nil || err.Error() != want {
				t.Errorf("PayloadFromJSON error = %v, want %q", err, want)
			}
		})
	}
}

func TestParseBadPayloadBase64(t *testing.T) {
	_, err := Parse(b64(`{"alg":"ES256"}`) + ".!!!.sig")
	if err == nil || err.Error() != "JWT payload is not valid base64url" {
		t.Errorf("error = %v", err)
	}
}

func TestAlgMissingOrNotString(t *testing.T) {
	for _, h := range []string{`{"typ":"JWT"}`, `{"alg":5}`, `{"alg":null}`, `{"alg":["ES256"]}`} {
		p, err := Parse(b64(h) + "." + b64(`{}`) + ".sig")
		if err != nil {
			t.Fatal(err)
		}
		if got := p.Header.Alg(); got != "" {
			t.Errorf("%s: Alg = %q, want empty", h, got)
		}
	}
}

func TestDuplicateKeysKeepFirstPositionAndLastValue(t *testing.T) {
	p, err := Parse(b64(`{"alg":"RS256","kid":"k","alg":"ES256"}`) + "." + b64(`{}`) + ".sig")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(p.Header.Names(), ","); got != "alg,kid" {
		t.Errorf("names = %s", got)
	}
	if got, want := string(p.Header.WithAlg("ML-DSA-44")), `{"alg":"ML-DSA-44","kid":"k"}`; got != want {
		t.Errorf("WithAlg = %s, want %s", got, want)
	}
}
