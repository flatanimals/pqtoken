package limits

import (
	"reflect"
	"testing"
)

func TestBoundaries(t *testing.T) {
	o := Options{CookieName: "session"} // 7 bytes
	// Largest token that still passes each limit, given the bytes around it.
	fits := map[string]int{
		"cookie":     4096 - 7,
		"set-cookie": 8192 - len("Set-Cookie: ") - 7 - 1,
		"bearer":     8192 - len("Authorization: Bearer "),
		"url":        8192 - len("https://app.example.com/callback?id_token="),
		"query":      4096 - len("id_token="),
	}
	for _, l := range All() {
		n, ok := fits[l.ID]
		if !ok {
			t.Fatalf("no boundary for %s", l.ID)
		}
		if got := l.Measure(n, o); got != l.Max {
			t.Errorf("%s: token of %d measures %d, want exactly %d", l.ID, n, got, l.Max)
		}
		at := map[string]Result{}
		for _, r := range Evaluate(n, o) {
			at[r.ID] = r
		}
		if !at[l.ID].OK {
			t.Errorf("%s: a token exactly at the limit should pass", l.ID)
		}
		over := map[string]Result{}
		for _, r := range Evaluate(n+1, o) {
			over[r.ID] = r
		}
		if over[l.ID].OK {
			t.Errorf("%s: one byte over should fail", l.ID)
		}
	}
}

func TestReferencePrefixLengths(t *testing.T) {
	// Prefix sizes from the research script.
	if len(AuthorizationPrefix) != 22 || len(RedirectQueryPrefix) != 42 || len(QueryParamPrefix) != 9 {
		t.Errorf("prefix lengths: %d %d %d", len(AuthorizationPrefix), len(RedirectQueryPrefix), len(QueryParamPrefix))
	}
}

func TestCookieNameChangesCookieBudget(t *testing.T) {
	short := Evaluate(4000, Options{CookieName: "a"})[0]
	long := Evaluate(4000, Options{CookieName: "a_much_longer_cookie_name_for_the_session_token_that_goes_on_and_on_and_on_and_on_xxxxxxxxxxxxxxxxxxxxxxxxxx"})[0]
	if !short.OK || long.OK {
		t.Errorf("short ok=%v long ok=%v", short.OK, long.OK)
	}
}

func TestValidCookieName(t *testing.T) {
	for _, ok := range []string{"session", "__Host-id", "id_token"} {
		if err := ValidCookieName(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "a b", "a=b", "a;b", "é", "a\"b"} {
		if err := ValidCookieName(bad); err == nil {
			t.Errorf("%q should be invalid", bad)
		}
	}
}

func TestParseIDs(t *testing.T) {
	got, err := ParseIDs([]string{"cookie, URL", "cookie", "query"})
	if err != nil || !reflect.DeepEqual(got, []string{"cookie", "url", "query"}) {
		t.Errorf("got %v, %v", got, err)
	}
	all, err := ParseIDs([]string{"any"})
	if err != nil || !reflect.DeepEqual(all, IDs()) {
		t.Errorf("any: %v, %v", all, err)
	}
	if none, err := ParseIDs(nil); err != nil || len(none) != 0 {
		t.Errorf("nil: %v, %v", none, err)
	}
	if _, err := ParseIDs([]string{"cookies"}); err == nil {
		t.Error("unknown id should fail")
	}
}
