package oauth

import (
	"encoding/base64"
	"testing"
)

// The unverified header and azp readers refuse every malformed token shape
// on their own; the strict validator then decides authenticity.
func TestFormPostTokenReadersRefuseMalformedTokens(t *testing.T) {
	seg := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	for name, token := range map[string]string{
		"no separator":  seg(`{"alg":"ES256"}`),
		"padded header": base64.URLEncoding.EncodeToString([]byte(`{"alg":"ES2"}`)) + ".p.s",
		"non-json":      seg("not json") + ".p.s",
	} {
		if _, ok := formPostTokenAlgorithm([]byte(token)); ok {
			t.Fatal(name, "header was read")
		}
	}
	if alg, ok := formPostTokenAlgorithm([]byte(seg(`{"alg":"ES256"}`) + ".p.s")); !ok || alg != "ES256" {
		t.Fatal("a well-formed header was refused")
	}
	for name, token := range map[string]string{
		"two segments":   "h." + seg(`{}`),
		"padded payload": "h." + base64.URLEncoding.EncodeToString([]byte(`{"azp":"c12"}`)) + ".s",
		"non-json":       "h." + seg("not json") + ".s",
		"another party":  "h." + seg(`{"azp":"other"}`) + ".s",
	} {
		if formPostAuthorizedParty([]byte(token), "client") {
			t.Fatal(name, "was accepted as the authorized party")
		}
	}
	for name, token := range map[string]string{
		"absent azp": "h." + seg(`{}`) + ".s",
		"own azp":    "h." + seg(`{"azp":"client"}`) + ".s",
	} {
		if !formPostAuthorizedParty([]byte(token), "client") {
			t.Fatal(name, "was refused")
		}
	}
}

// The proxy evidence validators refuse unbounded or control-bearing global
// authorities and non-HTTPS preview targets.
func TestProxyOIDCEvidenceValidatorsRefuseOpenShapes(t *testing.T) {
	for _, raw := range []string{"", string(make([]byte, 129)), "\xff", "with space", "tab\tin", "del\x7f"} {
		if proxyOIDCGlobalAuthority(raw) {
			t.Fatalf("%q was accepted as a global authority", raw)
		}
	}
	if !proxyOIDCGlobalAuthority("global-authority-1") {
		t.Fatal("a canonical global authority was refused")
	}
	for _, pair := range [][2]string{{"http://preview.example", "https://preview.example/callback"}, {"https://preview.example", "http://preview.example/callback"}} {
		if proxyOIDCPreviewTarget(pair[0], pair[1]) {
			t.Fatal("a non-HTTPS preview target was accepted", pair)
		}
	}
}
