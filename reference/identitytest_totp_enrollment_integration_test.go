//go:build integration

package reference_test

import (
	"context"
	"encoding/pem"
	"net/http"
	"os"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

func TestReferencePostgresIdentitytestTOTPEnrollment(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_TOTP_ENROLLMENT_BINARY") == "" {
		t.Skip("no isolated identitytest TOTP enrollment consumer supplied")
	}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, mfaListing: true, identitytestTOTPEnrollment: true,
	}, true)
}

// The ordinary cookie, synchronizer and pending factor were obtained through
// the existing genuine signup, verification, password-proof and HTTP enable
// path. The external test only observes native URI/confirmation HTTP operations.
func proveReferenceIdentitytestTOTPEnrollment(t *testing.T, ctx context.Context, features reference.FeatureSet, client *http.Client, base, origin string, cookie *http.Cookie, csrf, enrollment string) {
	t.Helper()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/v1/session/get", nil)
	if err != nil {
		t.Fatal("cannot construct original session observation")
	}
	request.AddCookie(cookie)
	response, err := client.Do(request)
	if err != nil || response == nil {
		t.Fatal("original session HTTPS observation unavailable")
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || len(response.TLS.PeerCertificates) == 0 || cookie == nil || cookie.Raw == "" {
		t.Fatal("original verified HTTPS session custody unavailable")
	}
	uriCommand, err := identity.NewCommandID()
	if err != nil {
		t.Fatal("cannot allocate original URI command")
	}
	confirmCommand, err := identity.NewCommandID()
	if err != nil {
		t.Fatal("cannot allocate original confirmation command")
	}
	input := struct {
		Origin, Certificate, SigninSetCookie, CookieName   string
		SameSite                                           int
		CSRF, EnrollmentID, URICommandID, ConfirmCommandID string
	}{
		Origin: origin, Certificate: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: response.TLS.PeerCertificates[0].Raw})),
		SigninSetCookie: cookie.Raw, CookieName: cookie.Name, SameSite: int(cookie.SameSite),
		CSRF: csrf, EnrollmentID: enrollment, URICommandID: string(uriCommand), ConfirmCommandID: string(confirmCommand),
	}
	runExternalAdminConsumer(t, ctx, os.Getenv("IDENTITYTEST_REFERENCE_TOTP_ENROLLMENT_BINARY"), input,
		"TestReferenceTOTPEnrollmentLoopback", "IDENTITYTEST_REFERENCE_TOTP_ENROLLMENT_STDIN",
		"identitytest TOTP enrollment verified", "reference_mfa_totp_enrollment_test.go:")
	proveReferenceMFAListing(t, ctx, features, cookie.Value, enrollment, 10)
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal("native session owner unavailable")
	}
	token, err := session.ParseToken(cookie.Value)
	if err != nil {
		t.Fatal("original session token unavailable")
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal("original session credential unavailable")
	}
	current, err := sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
	if err != nil || !current.Authenticated {
		t.Fatal("external enrollment lost the original ordinary session")
	}
	if _, err := current.Session.MFAAuthentication().Bindings(); err == nil {
		t.Fatal("external enrollment silently promoted the original session")
	}
}
