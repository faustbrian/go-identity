//go:build integration

package reference_test

import (
	"context"
	"encoding/pem"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	organization "github.com/faustbrian/go-organization"
)

const referenceOrganizationMFASelfListToolkitBinaryEnv = "IDENTITYTEST_REFERENCE_ORGANIZATION_MFA_SELF_LIST_BINARY"

type referenceOrganizationMFASelfListToolkit struct {
	binary string
	signin *http.Response
}

func TestReferencePostgresOrganizationCompletedMFASelfListToolkit(t *testing.T) {
	binary := os.Getenv(referenceOrganizationMFASelfListToolkitBinaryEnv)
	if binary == "" {
		t.Skip("no isolated MFA organization self-list toolkit selected")
	}
	if !filepath.IsAbs(binary) {
		t.Fatal("external self-list toolkit requires an absolute test binary path")
	}
	toolkit := &referenceOrganizationMFASelfListToolkit{binary: binary}
	proof := &organizationMFASelfListHTTPProof{toolkit: toolkit}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaOTPEnrollment: true,
		organizationMFAReadHTTP: proof, organizationMFASelfListHTTP: true,
	}, true)
	proof.mu.Lock()
	defer proof.mu.Unlock()
	if !proof.called || proof.degraded || toolkit.signin != nil {
		t.Fatal("external toolkit did not complete the genuine MFA HTTPS self-list")
	}
}

func (w *referenceOrganizationMFASelfListToolkit) prove(t *testing.T, ctx context.Context, origin string, policy http.Cookie, issued *http.Cookie, first, second organization.ID, cursor organization.OrganizationCursor) {
	t.Helper()
	response := w.signin
	w.signin = nil
	if response == nil || response.StatusCode != http.StatusOK || response.Request == nil || response.Request.URL == nil ||
		response.Request.URL.String() != origin+"/v1/mfa/otp-verify" || response.TLS == nil || !response.TLS.HandshakeComplete ||
		len(response.TLS.VerifiedChains) == 0 || len(response.TLS.PeerCertificates) == 0 {
		t.Fatal("external toolkit requires the original verified HTTPS OTP completion")
	}
	headers := response.Header.Values("Set-Cookie")
	if issued == nil || len(headers) != 1 || issued.Raw != headers[0] || issued.Name != policy.Name {
		t.Fatal("external toolkit requires the exact original ordinary session header")
	}
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: response.TLS.PeerCertificates[0].Raw})
	// Pass the original header through the established private-stdin fixture
	// seam. Reference does not import identitytest or mint another session.
	input := struct {
		Origin, Certificate, SigninSetCookie, CookieName string
		SameSite                                         int
		FirstOrganizationID, SecondOrganizationID        string
		FirstCursor                                      string
	}{
		Origin: origin, Certificate: string(cert), SigninSetCookie: headers[0], CookieName: policy.Name, SameSite: int(policy.SameSite),
		FirstOrganizationID: string(first), SecondOrganizationID: string(second), FirstCursor: string(cursor),
	}
	runExternalAdminConsumer(t, ctx, w.binary, input, "TestReferenceOrganizationMFASelfListLoopback",
		"IDENTITYTEST_REFERENCE_ORGANIZATION_MFA_SELF_LIST_STDIN",
		"identitytest completed MFA organization self-list verified", "reference_organization_mfa_self_list_test.go:")
}
