package algs

import "testing"

// Raw signature sizes from FIPS 204 Table 2, FIPS 205 Table 2, RFC 7518
// section 3.4, RFC 8017 (2048-bit modulus) and RFC 8032.
var wantSigBytes = map[string]int{
	"ES256":             64,
	"RS256":             256,
	"Ed25519":           64,
	"ML-DSA-44":         2420,
	"ML-DSA-65":         3309,
	"ML-DSA-87":         4627,
	"SLH-DSA-SHA2-128s": 7856,
}

func TestSignatureSizesAndVerify(t *testing.T) {
	msg := []byte("eyJhbGciOiJFUzI1NiJ9.e30")
	for _, name := range Names() {
		t.Run(name, func(t *testing.T) {
			want, ok := wantSigBytes[name]
			if !ok {
				t.Fatalf("no reference size for %s", name)
			}
			s, err := New(name)
			if err != nil {
				t.Fatal(err)
			}
			sig, err := s.Sign(msg)
			if err != nil {
				t.Fatal(err)
			}
			if len(sig) != want {
				t.Errorf("signature is %d bytes, want %d", len(sig), want)
			}
			if !s.Verify(msg, sig) {
				t.Error("fresh signature does not verify")
			}
			if s.Verify([]byte("different message"), sig) {
				t.Error("signature verified for a different message")
			}
		})
	}
}

func TestCanonical(t *testing.T) {
	for in, want := range map[string]string{
		"es256": "ES256", "ML-DSA-65": "ML-DSA-65", "ml-dsa-87": "ML-DSA-87",
		"EdDSA": "Ed25519", "ed25519": "Ed25519", " rs256 ": "RS256",
		"slh-dsa-sha2-128s": "SLH-DSA-SHA2-128s",
	} {
		got, ok := Canonical(in)
		if !ok || got != want {
			t.Errorf("Canonical(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
	if _, ok := Canonical("HS256"); ok {
		t.Error("HS256 should not be supported")
	}
	if _, err := New("HS256"); err == nil {
		t.Error("New(HS256) should fail")
	}
}

func TestDefaultsAreSupported(t *testing.T) {
	for _, n := range Default {
		if _, ok := wantSigBytes[n]; !ok {
			t.Errorf("default alg %q is not supported", n)
		}
	}
}
