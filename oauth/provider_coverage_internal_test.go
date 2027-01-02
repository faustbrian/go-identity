package oauth

import (
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"
)

// validatedMetadata and validatedNumericDate run only on tokens the strict
// validator admitted; they still refuse every malformed shape on their own.
func TestValidatedMetadataRefusesMalformedTokens(t *testing.T) {
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"iat":1,"exp":2}`))
	for name, token := range map[string]string{
		"two segments":     "header." + payload,
		"padded payload":   "header." + base64.URLEncoding.EncodeToString([]byte(`{"iat":12}`)) + ".sig",
		"non-json payload": "header." + base64.RawURLEncoding.EncodeToString([]byte("not json")) + ".sig",
		"four segments":    "a.b.c.d",
	} {
		if _, ok := validatedMetadata([]byte(token)); ok {
			t.Fatal(name, "was admitted")
		}
	}
	if metadata, ok := validatedMetadata([]byte("header." + payload + ".sig")); !ok || string(metadata.IssuedAt) != "1" {
		t.Fatal("a well-formed payload was refused")
	}
}

func TestValidatedNumericDateRefusesOutOfRangeAndNonNumbers(t *testing.T) {
	for _, raw := range []string{`"not-a-number"`, `true`, `253402300800`, `-62135596801`, `1e400x`} {
		if _, ok := validatedNumericDate(json.RawMessage(raw)); ok {
			t.Fatal(raw, "was admitted")
		}
	}
	if when, ok := validatedNumericDate(json.RawMessage(`1700000000.5`)); !ok || when.Unix() != 1700000000 || when.Nanosecond() != 500000000 {
		t.Fatal("a fractional date lost its exact value", when)
	}
}

// projectValidatedIdentity refuses metadata whose dates do not convert.
func TestProjectValidatedIdentityRefusesUnconvertibleDates(t *testing.T) {
	p := &OIDCProvider{}
	var principal fixedPrincipal
	for _, m := range []validatedTokenMetadata{
		{IssuedAt: json.RawMessage(`"x"`), ExpiresAt: json.RawMessage(`2`)},
		{IssuedAt: json.RawMessage(`1`), ExpiresAt: json.RawMessage(`"x"`)},
	} {
		if _, ok := p.projectValidatedIdentity([]byte{}, principal, m); ok {
			t.Fatal("unconvertible dates were projected")
		}
	}
}

// fixedPrincipal is a validated principal with fixed facts.
type fixedPrincipal struct{}

func (fixedPrincipal) Issuer() string             { return "https://issuer.example" }
func (fixedPrincipal) Subject() string            { return "subject" }
func (fixedPrincipal) AuthenticatedAt() time.Time { return time.Time{} }
