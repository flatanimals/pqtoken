package cli

import (
	"encoding/base64"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/flatanimals/pqtoken/internal/jws"
)

// TestWorkedExample parses the table in research/sizes-and-limits.md section
// 4.2 and checks every row against what the tool measures, so the published
// numbers cannot drift from the code. The RSA-3072 row is arithmetic only:
// the tool signs with RSA-2048.
func TestWorkedExample(t *testing.T) {
	raw, err := os.ReadFile("../../research/sizes-and-limits.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	start := strings.Index(doc, "### 4.2 Compact lengths")
	end := strings.Index(doc, "### 4.3")
	if start < 0 || end < start {
		t.Fatal("section 4.2 not found")
	}

	_, out, errs := run(t, "", "inspect", "--sample", "--json", "--cookie-name", "id_token", "--algs", "ES256,RS256,ML-DSA-44,ML-DSA-65,ML-DSA-87,SLH-DSA-SHA2-128s")
	if errs != "" {
		t.Fatal(errs)
	}
	rep := decode(t, out)
	byAlg := map[string]AlgResult{}
	for _, r := range rep.Results {
		byAlg[r.Alg] = r
	}

	label := regexp.MustCompile(`^(ES256|RS256|ML-DSA-\d+|SLH-DSA-SHA2-128s)(, RSA-(\d+))?$`)
	checked := 0
	for _, line := range strings.Split(doc[start:end], "\n") {
		if !strings.HasPrefix(line, "| ") {
			continue
		}
		cells := strings.Split(strings.Trim(line, "| "), " | ")
		if len(cells) != 8 {
			continue
		}
		m := label.FindStringSubmatch(strings.TrimSpace(cells[0]))
		if m == nil {
			continue
		}
		if m[3] == "3072" {
			continue
		}
		nums := make([]int, 7)
		for i := range nums {
			n, err := strconv.Atoi(strings.ReplaceAll(strings.TrimSpace(cells[i+1]), "*", ""))
			if err != nil {
				t.Fatalf("row %q cell %d: %v", cells[0], i+1, err)
			}
			nums[i] = n
		}
		res, ok := byAlg[m[1]]
		if !ok {
			t.Fatalf("no result for %s", m[1])
		}
		hdr := jws.NewHeader(m[1]).WithAlg(m[1])
		hdrB64 := len(base64.RawURLEncoding.EncodeToString(hdr))
		sigB64 := base64.RawURLEncoding.EncodedLen(res.SignatureBytes)
		got := []int{
			len(hdr), hdrB64, sigB64, res.TokenChars,
			res.Limits["bearer"].Measured, res.Limits["cookie"].Measured, res.Limits["url"].Measured,
		}
		names := []string{"header JSON bytes", "header b64url", "signature b64url", "compact JWS", "Authorization field", "cookie name+value", "redirect URL"}
		for i := range got {
			if got[i] != nums[i] {
				t.Errorf("%s %s: tool measured %d, research table says %d", m[1], names[i], got[i], nums[i])
			}
		}
		if res.TokenChars != hdrB64+1+175+1+sigB64 {
			t.Errorf("%s: compact length %d is not header+payload+signature (%d+1+175+1+%d)", m[1], res.TokenChars, hdrB64, sigB64)
		}
		checked++
	}
	if checked != 6 {
		t.Errorf("checked %d rows of the section 4.2 table, want 6", checked)
	}
}
