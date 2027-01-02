package oauth_test

import (
	"encoding"
	"encoding/json"
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"testing"

	oauth "github.com/faustbrian/go-identity/oauth"
)

// Every custody-bearing type refuses implicit disclosure through each
// interface it implements: fmt redacts, slog redacts, and JSON and text
// marshalling refuse. The zero value is enough, since the methods never
// read their receiver.
func TestCustodyTypesRefuseImplicitDisclosure(t *testing.T) {
	for _, value := range []any{
		oauth.AccessTokenRequest{},
		oauth.AuthorizationParameters{},
		oauth.CallbackRequest{},
		oauth.CallbackResult{},
		oauth.FormPostCallbackRequest{},
		oauth.FormPostLinkCompleteRequest{},
		oauth.GoogleHostedDomain{},
		oauth.IdentityDeliveryResult{},
		oauth.IdentityResult{},
		oauth.LinkStartRequest{},
		oauth.LinkStartResult{},
		oauth.LinkTokenRequest{},
		oauth.LogoutRequest{},
		oauth.OAuth2RoleSnapshotEvidence{},
		oauth.OAuth2RoleSnapshotEvidenceSpec{},
		oauth.OAuth2RoleSnapshotPolicy{},
		oauth.OAuth2RoleSnapshotPolicySpec{},
		oauth.OAuth2UserInfoConfig{},
		oauth.ObservedOAuth2Claim{},
		oauth.PopupCompleteRequest{},
		oauth.ProxyOIDCEvidenceBinding{},
		&oauth.ProxyOIDCEvidenceCodec{},
		oauth.RefreshResult{},
		oauth.RefreshToken{},
		oauth.ScopeSet{},
		oauth.SignedAssertion{},
		oauth.SignedAssertionNonce{},
		oauth.SigninCallbackRequest{},
		oauth.SigninStartRequest{},
		oauth.SigninStartResult{},
		oauth.SigninTokenRequest{},
		oauth.TokenCredential{},
		oauth.ValidatedCallbackURL{},
	} {
		name := reflect.TypeOf(value).String()
		t.Run(name, func(t *testing.T) {
			checked := 0
			if _, ok := value.(fmt.Formatter); ok {
				checked++
				if got := fmt.Sprintf("%v|%+v|%#v|%s", value, value, value, value); strings.Count(got, "redacted") != 4 {
					t.Fatal("fmt did not redact every verb", got)
				}
			}
			if v, ok := value.(slog.LogValuer); ok {
				checked++
				if got := v.LogValue().String(); !strings.Contains(got, "redacted") {
					t.Fatal("slog did not redact", got)
				}
			}
			if v, ok := value.(json.Marshaler); ok {
				checked++
				if raw, err := v.MarshalJSON(); err == nil || raw != nil {
					t.Fatal("JSON marshalling was not refused")
				}
			}
			if v, ok := value.(encoding.TextMarshaler); ok {
				checked++
				if raw, err := v.MarshalText(); err == nil || raw != nil {
					t.Fatal("text marshalling was not refused")
				}
			}
			if checked == 0 {
				t.Fatal("the type implements no redaction interface")
			}
		})
	}
}
