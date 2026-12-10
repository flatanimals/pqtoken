// Package algs signs JWS signing inputs with freshly generated keys so that
// signature sizes are measured, not assumed. Keys never leave this package.
package algs

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/asn1"
	"fmt"
	"io"
	"math/big"
	"strings"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"github.com/cloudflare/circl/sign/slhdsa"
)

// randReader is the entropy source for key generation and randomized
// signing. Tests replace it to exercise entropy failures.
var randReader io.Reader = rand.Reader

// Signer signs and verifies with one generated key pair.
type Signer struct {
	Name     string // JOSE "alg" value
	Standard string // where the JOSE name is defined
	Sign     func(msg []byte) ([]byte, error)
	Verify   func(msg, sig []byte) bool
}

type spec struct {
	standard string
	make     func() (*Signer, error)
}

const (
	stdRFC7518  = "RFC 7518"
	stdRFC9864  = "RFC 9864"
	stdRFC9964  = "RFC 9964"
	stdSLHDraft = "draft-ietf-cose-sphincs-plus-11 (Internet-Draft)"
)

// Default is the set shown when --algs is not given.
var Default = []string{"ES256", "RS256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128s"}

var order = []string{"ES256", "RS256", "Ed25519", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128s"}

var registry = map[string]spec{
	"ES256":             {stdRFC7518, newES256},
	"RS256":             {stdRFC7518, newRS256},
	"Ed25519":           {stdRFC9864, newEd25519},
	"ML-DSA-44":         {stdRFC9964, newMLDSA44},
	"ML-DSA-65":         {stdRFC9964, newMLDSA65},
	"ML-DSA-87":         {stdRFC9964, newMLDSA87},
	"SLH-DSA-SHA2-128s": {stdSLHDraft, newSLH128s},
}

// Names lists every supported algorithm.
func Names() []string { return append([]string(nil), order...) }

// Canonical maps user input to a supported JOSE alg name. Matching ignores
// case. "EdDSA" is accepted as an alias for Ed25519, the fully specified name
// registered by RFC 9864.
func Canonical(in string) (string, bool) {
	in = strings.TrimSpace(in)
	if strings.EqualFold(in, "EdDSA") {
		return "Ed25519", true
	}
	for _, n := range order {
		if strings.EqualFold(in, n) {
			return n, true
		}
	}
	return "", false
}

// New generates a fresh key pair for the named algorithm.
func New(name string) (*Signer, error) {
	s, ok := registry[name]
	if !ok {
		return nil, fmt.Errorf("unsupported algorithm %q", name)
	}
	sg, err := s.make()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	sg.Name, sg.Standard = name, s.standard
	return sg, nil
}

func newES256() (*Signer, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), randReader)
	if err != nil {
		return nil, err
	}
	type rs struct{ R, S *big.Int }
	return &Signer{
		Sign: func(msg []byte) ([]byte, error) {
			h := sha256.Sum256(msg)
			der, err := ecdsa.SignASN1(randReader, k, h[:])
			if err != nil {
				return nil, err
			}
			// SignASN1 returns a well-formed DER SEQUENCE of two INTEGERs,
			// so decoding it cannot fail.
			var v rs
			_, _ = asn1.Unmarshal(der, &v)
			// RFC 7518 section 3.4: R || S, each a fixed 32 octets.
			out := make([]byte, 64)
			v.R.FillBytes(out[:32])
			v.S.FillBytes(out[32:])
			return out, nil
		},
		Verify: func(msg, sig []byte) bool {
			if len(sig) != 64 {
				return false
			}
			h := sha256.Sum256(msg)
			return ecdsa.Verify(&k.PublicKey, h[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
		},
	}, nil
}

func newRS256() (*Signer, error) {
	k, err := rsa.GenerateKey(randReader, 2048)
	if err != nil {
		return nil, err
	}
	return &Signer{
		Sign: func(msg []byte) ([]byte, error) {
			h := sha256.Sum256(msg)
			return rsa.SignPKCS1v15(randReader, k, crypto.SHA256, h[:])
		},
		Verify: func(msg, sig []byte) bool {
			h := sha256.Sum256(msg)
			return rsa.VerifyPKCS1v15(&k.PublicKey, crypto.SHA256, h[:], sig) == nil
		},
	}, nil
}

func newEd25519() (*Signer, error) {
	pub, priv, err := ed25519.GenerateKey(randReader)
	if err != nil {
		return nil, err
	}
	return &Signer{
		Sign:   func(msg []byte) ([]byte, error) { return ed25519.Sign(priv, msg), nil },
		Verify: func(msg, sig []byte) bool { return ed25519.Verify(pub, msg, sig) },
	}, nil
}

func newMLDSA44() (*Signer, error) {
	pk, sk, err := mldsa44.GenerateKey(randReader)
	if err != nil {
		return nil, err
	}
	return &Signer{
		Sign: func(msg []byte) ([]byte, error) {
			sig := make([]byte, mldsa44.SignatureSize)
			return sig, mldsa44.SignTo(sk, msg, nil, true, sig)
		},
		Verify: func(msg, sig []byte) bool { return mldsa44.Verify(pk, msg, nil, sig) },
	}, nil
}

func newMLDSA65() (*Signer, error) {
	pk, sk, err := mldsa65.GenerateKey(randReader)
	if err != nil {
		return nil, err
	}
	return &Signer{
		Sign: func(msg []byte) ([]byte, error) {
			sig := make([]byte, mldsa65.SignatureSize)
			return sig, mldsa65.SignTo(sk, msg, nil, true, sig)
		},
		Verify: func(msg, sig []byte) bool { return mldsa65.Verify(pk, msg, nil, sig) },
	}, nil
}

func newMLDSA87() (*Signer, error) {
	pk, sk, err := mldsa87.GenerateKey(randReader)
	if err != nil {
		return nil, err
	}
	return &Signer{
		Sign: func(msg []byte) ([]byte, error) {
			sig := make([]byte, mldsa87.SignatureSize)
			return sig, mldsa87.SignTo(sk, msg, nil, true, sig)
		},
		Verify: func(msg, sig []byte) bool { return mldsa87.Verify(pk, msg, nil, sig) },
	}, nil
}

func newSLH128s() (*Signer, error) {
	pk, sk, err := slhdsa.GenerateKey(randReader, slhdsa.SHA2_128s)
	if err != nil {
		return nil, err
	}
	return &Signer{
		Sign: func(msg []byte) ([]byte, error) {
			return slhdsa.SignRandomized(&sk, randReader, slhdsa.NewMessage(msg), nil)
		},
		Verify: func(msg, sig []byte) bool {
			return slhdsa.Verify(&pk, slhdsa.NewMessage(msg), sig, nil)
		},
	}, nil
}
