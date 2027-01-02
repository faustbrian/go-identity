package oauth

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// compactJWT refuses an empty segment; queryDecode refuses control and
// non-ASCII bytes and malformed escapes; queryHex maps only hex digits.
func TestQueryReadersRefuseMalformedInput(t *testing.T) {
	for _, token := range []string{".a.b", "a..b", "a.b.", "a.b", "a.b.c.d", "a.b=.c"} {
		if compactJWT([]byte(token)) {
			t.Fatal(token, "was accepted as a compact JWT")
		}
	}
	if !compactJWT([]byte("a.b.c")) {
		t.Fatal("a compact JWT was refused")
	}
	for _, raw := range []string{"tab\tin", "caf\xc3\xa9", "%zz", "%4", "%c3%28"} {
		if _, ok := queryDecode(raw, 64); ok {
			t.Fatalf("%q was decoded", raw)
		}
	}
	if value, ok := queryDecode("a+b%2Fc", 64); !ok || string(value) != "a b/c" {
		t.Fatal("a form value was not decoded", string(value))
	}
	for _, b := range []byte{'g', 'G', ' ', '%'} {
		if queryHex(b) != 0xff {
			t.Fatalf("%q was read as a nibble", b)
		}
	}
}

// queryErrorURI applies the URI-reference grammar: escapes must be
// complete, brackets belong only to an IP-literal authority, and userinfo
// is skipped when locating it.
func TestQueryErrorURIAppliesTheReferenceGrammar(t *testing.T) {
	for _, uri := range []string{"https://user@[::1]/doc", "https://provider.example/doc%20x", "https://[2001:db8::1]:8443/e"} {
		if !queryErrorURI([]byte(uri)) {
			t.Fatal(uri, "was refused")
		}
	}
	for _, uri := range []string{"https://provider.example/doc%2", "https://provider.example/doc%zz", "https://provider.example/[x]", "https://user@provider.example/a[b]"} {
		if queryErrorURI([]byte(uri)) {
			t.Fatal(uri, "was accepted")
		}
	}
}

// readJSON refuses object keys that are oversized or carry the replacement
// character.
func TestReadJSONRefusesUnsafeKeys(t *testing.T) {
	for _, raw := range []string{`{"` + strings.Repeat("k", 16<<10+1) + `":1}`, `{"\ufffd":1}`} {
		d := json.NewDecoder(bytes.NewReader([]byte(raw)))
		budget := 0
		if _, err := readJSON(d, 0, &budget); err == nil {
			t.Fatal("an unsafe key was read")
		}
	}
}

// refreshRevocationRefusal is Refused only for a closed, exact RFC 7009
// error presentation; everything else stays Unknown.
func TestRefreshRevocationRefusalIsExact(t *testing.T) {
	for name, tc := range map[string]struct {
		status      int
		contentType string
		body        string
	}{
		"bad media type":     {400, "text/plain", `{"error":"invalid_grant"}`},
		"invalid utf-8":      {400, "application/json", "{\"error\":\"\xff\"}"},
		"broken json":        {400, "application/json", `{"error":`},
		"trailing value":     {400, "application/json", `{"error":"invalid_grant"} {}`},
		"not an object":      {400, "application/json", `["invalid_grant"]`},
		"unknown code":       {400, "application/json", `{"error":"server_error"}`},
		"wrong status":       {500, "application/json", `{"error":"invalid_grant"}`},
		"token member":       {400, "application/json", `{"error":"invalid_grant","access_token":"x"}`},
		"non-string detail":  {400, "application/json", `{"error":"invalid_grant","error_description":1}`},
		"unsafe description": {400, "application/json", `{"error":"invalid_grant","error_description":"\"quoted\""}`},
		"unsafe uri":         {400, "application/json", `{"error":"invalid_grant","error_uri":"https://p.example/[x]"}`},
	} {
		if kind := refreshRevocationRefusal(tc.status, tc.contentType, []byte(tc.body)); kind != Unknown {
			t.Fatal(name, "was", kind)
		}
	}
	for name, tc := range map[string]struct {
		status int
		body   string
	}{
		"bad request":         {400, `{"error":"unsupported_token_type","error_description":"","error_uri":"https://p.example/e"}`},
		"unauthorized client": {401, `{"error":"invalid_client"}`},
	} {
		if kind := refreshRevocationRefusal(tc.status, "application/json", []byte(tc.body)); kind != Refused {
			t.Fatal(name, "was", kind)
		}
	}
}

// singleAudience reads only a well-formed payload.
func TestSingleAudienceRefusesMalformedTokens(t *testing.T) {
	seg := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	for name, token := range map[string]string{
		"two segments":   "h." + seg(`{"aud":"a"}`),
		"padded payload": "h." + base64.URLEncoding.EncodeToString([]byte(`{"aud":"abc"}`)) + ".s",
		"non-json":       "h." + seg("not json") + ".s",
		"two audiences":  "h." + seg(`{"aud":["a","b"]}`) + ".s",
	} {
		if singleAudience([]byte(token)) {
			t.Fatal(name, "was read as a single audience")
		}
	}
	if !singleAudience([]byte("h." + seg(`{"aud":"a"}`) + ".s")) {
		t.Fatal("a single audience was refused")
	}
}

// PKCE custody refuses non-unreserved bytes, and zero or destroyed custody
// yields no challenge and cannot be used, twice over.
func TestPKCEVerifierCustodyBoundaries(t *testing.T) {
	if _, err := NewPKCEVerifier([]byte(strings.Repeat("v", 42) + "!")); err == nil {
		t.Fatal("a reserved byte was admitted")
	}
	var zero PKCEVerifier
	zero.Destroy()
	if zero.Challenge() != "" || zero.use(context.Background(), func([]byte) error { return nil }) == nil {
		t.Fatal("zero custody was usable")
	}
	v, err := NewPKCEVerifier([]byte(strings.Repeat("v", 43)))
	if err != nil {
		t.Fatal(err)
	}
	inner := errors.New("inner")
	if err := v.use(context.Background(), func([]byte) error {
		if v.use(context.Background(), func([]byte) error { return nil }) == nil {
			t.Fatal("custody in use was borrowed again")
		}
		return inner
	}); !errors.Is(err, inner) {
		t.Fatal("the borrower's error was lost", err)
	}
	v.Destroy()
	if v.Challenge() != "" {
		t.Fatal("destroyed custody produced a challenge")
	}
}
