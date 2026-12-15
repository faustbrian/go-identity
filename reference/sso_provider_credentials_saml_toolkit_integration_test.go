//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-sso"
)

const referenceSSOSAMLCredentialsRotateToolkitBinaryEnv = "IDENTITYTEST_REFERENCE_SSO_SAML_CREDENTIALS_ROTATE_BINARY"

// The existing native test invokes this hook before its first successful POST.
// A selected child must itself commit exactly one real signing successor before
// the native parent can recover anything. All native reference, SP signing,
// IdP metadata-pin, attribution and expiry-repeat assertions remain unchanged.
func proveReferenceSSOProviderCredentialsSAMLToolkit(t *testing.T, ctx context.Context, f liveStores, client *http.Client, base, origin string,
	cookie *http.Cookie, csrf string, actor identity.UserID, sessionID, org, provider, key string,
	replacement sso.EncryptedCredentialReference, before referenceSSOProviderCredentialsSnapshot,
) {
	t.Helper()
	binary := os.Getenv(referenceSSOSAMLCredentialsRotateToolkitBinaryEnv)
	if binary == "" {
		return
	}
	if !filepath.IsAbs(binary) || client == nil || base != origin || !referenceAdminInventoryLoopbackOrigin(origin) || cookie == nil ||
		cookie.Raw == "" || len(cookie.Raw) > 9216 || csrf == "" || actor == "" || sessionID == "" || org == "" || provider == "" || key == "" ||
		before.enabled || before.version != "2" || before.generation != "1" || before.credentialVersion != "2" {
		t.Fatal("external SAML rotation requires the genuine original browser and disabled signing predecessor")
	}
	binding := replacement.Context()
	if binding.TenantID != otpTenant || binding.OrganizationID != org || binding.ProviderID != provider || binding.Protocol != "saml" ||
		binding.Purpose != sso.SAMLSigningCredentialPurpose || binding.ProviderVersion != 2 || binding.Generation != 2 ||
		binding.Audience != "identity.sso.provider.credentials-rotate" {
		t.Fatal("external SAML rotation lost original native encrypted signing-reference scope")
	}
	sealed, err := replacement.EncryptedEnvelope().MarshalBinary()
	if err != nil {
		t.Fatal("original encrypted SAML signing reference is unavailable")
	}
	defer clear(sealed)
	browser := *client
	browser.Jar = nil
	browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/v1/session/get", nil)
	if err != nil {
		t.Fatal("cannot observe original browser before external SAML rotation")
	}
	request.Header.Set("Origin", origin)
	request.AddCookie(cookie)
	response, err := browser.Do(request)
	if err != nil || response == nil || response.Body == nil {
		t.Fatal("original SAML administrator observation did not return genuine HTTPS")
	}
	defer response.Body.Close()
	body, readErr := io.ReadAll(io.LimitReader(response.Body, 8193))
	closeErr := response.Body.Close()
	defer clear(body)
	var observed struct {
		Authenticated bool                               `json:"authenticated"`
		Principal     *struct{ TenantID, UserID string } `json:"principal"`
		Session       *struct {
			ID string `json:"id"`
		} `json:"session"`
	}
	if readErr != nil || closeErr != nil || len(body) > 8192 || json.Unmarshal(body, &observed) != nil || !observed.Authenticated ||
		observed.Principal == nil || observed.Principal.TenantID != string(otpTenant) || observed.Principal.UserID != string(actor) ||
		observed.Session == nil || observed.Session.ID != sessionID || response.StatusCode != http.StatusOK || response.TLS == nil ||
		!response.TLS.HandshakeComplete || len(response.TLS.VerifiedChains) == 0 || len(response.TLS.PeerCertificates) == 0 ||
		len(response.Header.Values("Set-Cookie")) != 0 || len(response.Header.Values("X-CSRF-Token")) != 0 {
		t.Fatal("external SAML fixture did not authenticate the exact original native administrator session")
	}
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: response.TLS.PeerCertificates[0].Raw})
	input := struct {
		Origin, Certificate, SigninSetCookie, CSRF              string
		TenantID, UserID, SessionID, OrganizationID, ProviderID string
		RequestKey                                              string
		ExpectedVersion, Generation                             uint64
		CredentialEnvelope                                      []byte
		IssuedAt, ExpiresAt                                     time.Time
	}{
		Origin: origin, Certificate: string(certificate), SigninSetCookie: cookie.Raw, CSRF: csrf,
		TenantID: string(otpTenant), UserID: string(actor), SessionID: sessionID, OrganizationID: org, ProviderID: provider,
		RequestKey: key, ExpectedVersion: binding.ProviderVersion, Generation: binding.Generation, CredentialEnvelope: sealed,
		IssuedAt: binding.IssuedAt, ExpiresAt: binding.ExpiresAt,
	}
	runExternalAdminConsumer(t, ctx, binary, input, "TestReferenceSSOSAMLCredentialsRotateLoopback",
		"IDENTITYTEST_REFERENCE_SSO_SAML_CREDENTIALS_ROTATE_STDIN",
		"identitytest original-browser SAML signing-credential rotation verified", "reference_sso_saml_credentials_rotate_test.go:")
	after := referenceSSOProviderCredentialsState(t, ctx, f, org, provider)
	if after.enabled || after.version != "3" || after.generation != "2" || after.credentialVersion != "3" || bytes.Equal(after.envelope, before.envelope) ||
		after.commands != before.commands+1 || after.keys != before.keys+1 || after.effects != before.effects+1 || after.audits != before.audits+1 || after.events != before.events+1 {
		t.Fatal("published child did not originate exactly one disabled SAML signing successor before native recovery")
	}
}
