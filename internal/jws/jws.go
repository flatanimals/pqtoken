// Package jws parses and builds compact JWS strings (the JWT wire format)
// without verifying anything. Parsing keeps the original key order so a
// re-encoded header differs from the input only in its "alg" value.
package jws

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

var enc = base64.RawURLEncoding

// object is a JSON object that remembers key order.
type object struct {
	keys []string
	vals map[string]json.RawMessage
}

func parseObject(raw []byte) (*object, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return nil, errors.New("not valid JSON")
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return nil, errors.New("not a JSON object")
	}
	o := &object{vals: map[string]json.RawMessage{}}
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return nil, errors.New("not valid JSON")
		}
		key, ok := kt.(string)
		if !ok {
			return nil, errors.New("not valid JSON")
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, errors.New("not valid JSON")
		}
		if _, dup := o.vals[key]; !dup {
			o.keys = append(o.keys, key)
		}
		o.vals[key] = v
	}
	if _, err := dec.Token(); err != nil {
		return nil, errors.New("not valid JSON")
	}
	if _, err := dec.Token(); err == nil {
		return nil, errors.New("trailing data after JSON object")
	}
	return o, nil
}

// Header is a JOSE protected header.
type Header struct{ obj *object }

// NewHeader returns {"alg":alg,"typ":"JWT"}.
func NewHeader(alg string) *Header {
	h := &Header{obj: &object{vals: map[string]json.RawMessage{}}}
	h.obj.keys = []string{"alg", "typ"}
	h.obj.vals["alg"] = mustMarshal(alg)
	h.obj.vals["typ"] = mustMarshal("JWT")
	return h
}

func mustMarshal(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

// Names lists the header parameter names in their original order.
func (h *Header) Names() []string { return append([]string(nil), h.obj.keys...) }

// Has reports whether the header carries the named parameter.
func (h *Header) Has(name string) bool { _, ok := h.obj.vals[name]; return ok }

// Alg returns the "alg" value, or "" when absent or not a string.
func (h *Header) Alg() string {
	var s string
	if raw, ok := h.obj.vals["alg"]; ok && json.Unmarshal(raw, &s) == nil {
		return s
	}
	return ""
}

// WithAlg returns compact header JSON with "alg" set to alg. Every other
// parameter keeps its value and position; a missing "alg" is put first.
func (h *Header) WithAlg(alg string) []byte {
	var b bytes.Buffer
	b.WriteByte('{')
	write := func(k string, v []byte) {
		if b.Len() > 1 {
			b.WriteByte(',')
		}
		b.Write(mustMarshal(k))
		b.WriteByte(':')
		b.Write(v)
	}
	if !h.Has("alg") {
		write("alg", mustMarshal(alg))
	}
	for _, k := range h.obj.keys {
		if k == "alg" {
			write(k, mustMarshal(alg))
			continue
		}
		var c bytes.Buffer
		if err := json.Compact(&c, h.obj.vals[k]); err != nil {
			c.Reset()
			c.Write(h.obj.vals[k])
		}
		write(k, c.Bytes())
	}
	b.WriteByte('}')
	return b.Bytes()
}

// Token is a parsed, unverified compact JWS.
type Token struct {
	Header        *Header
	Payload       []byte
	PayloadClaims []string
	Chars         int // length of the compact serialization
}

// Parse decodes a compact JWS. It never checks the signature. Errors do not
// quote the input, because tokens can carry personal data.
func Parse(compact string) (*Token, error) {
	compact = strings.TrimSpace(compact)
	parts := strings.Split(compact, ".")
	switch len(parts) {
	case 3:
	case 5:
		return nil, errors.New("input looks like an encrypted JWT (JWE); only signed JWTs (JWS) are supported")
	default:
		return nil, fmt.Errorf("input is not a compact JWT: expected 3 dot-separated parts, found %d", len(parts))
	}
	hRaw, err := enc.DecodeString(strings.TrimRight(parts[0], "="))
	if err != nil {
		return nil, errors.New("JWT header is not valid base64url")
	}
	pRaw, err := enc.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return nil, errors.New("JWT payload is not valid base64url")
	}
	ho, err := parseObject(hRaw)
	if err != nil {
		return nil, fmt.Errorf("JWT header: %w", err)
	}
	po, err := parseObject(pRaw)
	if err != nil {
		return nil, fmt.Errorf("JWT payload: %w", err)
	}
	return &Token{Header: &Header{obj: ho}, Payload: pRaw, PayloadClaims: po.keys, Chars: len(compact)}, nil
}

// PayloadFromJSON validates a claims object (for example a file) and returns
// it as compact JSON, the form a real token carries, plus its claim names.
func PayloadFromJSON(raw []byte) ([]byte, []string, error) {
	o, err := parseObject(bytes.TrimSpace(raw))
	if err != nil {
		return nil, nil, fmt.Errorf("payload: %w", err)
	}
	var c bytes.Buffer
	if err := json.Compact(&c, bytes.TrimSpace(raw)); err != nil {
		return nil, nil, errors.New("payload: not valid JSON")
	}
	return c.Bytes(), o.keys, nil
}

// SigningInput is BASE64URL(header) "." BASE64URL(payload).
func SigningInput(headerJSON, payload []byte) string {
	return enc.EncodeToString(headerJSON) + "." + enc.EncodeToString(payload)
}

// Compact appends the encoded signature to a signing input.
func Compact(signingInput string, sig []byte) string {
	return signingInput + "." + enc.EncodeToString(sig)
}
