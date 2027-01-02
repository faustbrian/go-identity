package oauth

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

// refreshRefusal is a definite refusal only for an exact RFC 6749 error
// presentation; anything else keeps the grant Unknown.
func TestRefreshRefusalIsExact(t *testing.T) {
	for name, tc := range map[string]struct {
		status int
		body   string
	}{
		"not json":          {400, `not json`},
		"non-string error":  {400, `{"error":1}`},
		"non-string detail": {400, `{"error":"invalid_grant","error_description":1}`},
		"unsafe uri":        {400, `{"error":"invalid_grant","error_uri":"https://p.example/[x]"}`},
	} {
		if kind := refreshRefusal(tc.status, []byte(tc.body)); kind != Unknown {
			t.Fatal(name, "was", kind)
		}
	}
	if kind := refreshRefusal(400, []byte(`{"error":"invalid_grant","error_description":"","error_uri":"https://p.example/e"}`)); kind != RefreshGrantRejected {
		t.Fatal("an exact invalid_grant was", kind)
	}
}

// The token response parser refuses a policy it does not serve and a
// non-string error detail in a refusal.
func TestParseTokenResponseRefusesUnservedPolicyAndDetail(t *testing.T) {
	c := OIDCConfig{MaxResponseBytes: 1 << 10, MaxTokenBytes: 1 << 10}
	if _, kind := parseTokenResponseWithPolicy(200, "application/json", []byte(`{}`), c, false, true, OAuth2GitHubOAuthAppPolicy); kind != Unknown {
		t.Fatal("a GitHub policy requiring an ID token was", kind)
	}
	if _, kind := parseTokenResponseWithPolicy(200, "application/json", []byte(`{}`), c, false, false, "vendor-x"); kind != Unknown {
		t.Fatal("an unknown policy was", kind)
	}
	if _, kind := parseTokenResponseWithPolicy(400, "application/json", []byte(`{"error":"invalid_grant","error_description":1}`), c, false, false, ""); kind != Unknown {
		t.Fatal("a non-string refusal detail was", kind)
	}
}

// The selected-claim projectors refuse malformed payloads and oversized
// string values.
func TestClaimProjectorsRefuseMalformedInput(t *testing.T) {
	seg := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	names := []string{"email"}
	for name, token := range map[string]string{
		"two segments":   "h." + seg(`{"email":"a"}`),
		"padded payload": "h." + base64.URLEncoding.EncodeToString([]byte(`{"email":"a"}`)) + ".s",
		"not an object":  "h." + seg(`["email"]`) + ".s",
		"truncated":      "h." + seg(`{"email":`) + ".s",
		"bad value":      "h." + seg(`{"email":tru}`) + ".s",
	} {
		if _, ok := projectValidatedOIDCClaims([]byte(token), names); ok {
			t.Fatal(name, "was projected")
		}
	}
	if _, ok := projectOAuth2UserInfoClaims(map[string]any{"email": strings.Repeat("x", 4097)}, names); ok {
		t.Fatal("an oversized claim was projected")
	}
}

// A zero-length read returns nothing without consuming the body.
func TestTokenRequestBodyZeroLengthRead(t *testing.T) {
	body := newTokenRequestBody([]byte("grant"))
	defer body.Close()
	if n, err := body.Read(nil); n != 0 || err != nil {
		t.Fatal("a zero-length read consumed or failed", n, err)
	}
	buffer := make([]byte, 8)
	if n, _ := body.Read(buffer); string(buffer[:n]) != "grant" {
		t.Fatal("the body lost bytes after a zero-length read")
	}
}

// A custody cause reports a fixed message and unwraps its source.
func TestCustodyCauseUnwraps(t *testing.T) {
	source := errors.New("source")
	cause := custodyCause(func() error { return source })
	if cause.Error() != "oauth: token borrow failed" || !errors.Is(cause, source) {
		t.Fatal("custody cause lost its text or source")
	}
}
