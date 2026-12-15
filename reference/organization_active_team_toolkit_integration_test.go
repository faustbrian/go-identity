//go:build integration

package reference_test

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	organization "github.com/faustbrian/go-organization"
)

const referenceOrganizationActiveTeamToolkitBinaryEnv = "IDENTITYTEST_REFERENCE_ORGANIZATION_ACTIVE_TEAM_BINARY"

type referenceOrganizationActiveTeamToolkit struct {
	binary string
	called bool
}

func TestReferencePostgresOrganizationActiveTeamToolkit(t *testing.T) {
	binary := os.Getenv(referenceOrganizationActiveTeamToolkitBinaryEnv)
	if binary == "" {
		t.Skip("no isolated active-team browser toolkit selected")
	}
	if !filepath.IsAbs(binary) {
		t.Fatal("external active-team toolkit requires an absolute test binary path")
	}
	witness := &referenceOrganizationActiveTeamToolkit{binary: binary}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		organization: true, organizationTeams: true, organizationActiveTeam: true, postgresBaseline: true,
		organizationActiveTeamToolkit: witness,
	})
	if !witness.called {
		t.Fatal("existing genuine journey did not invoke the published active-team consumer")
	}
}

// The existing real journey calls this only after native team setup and its
// own persisted-state assertions. The child consumes the published helper;
// the caller separately checks native preference revisions, sibling isolation
// and unchanged session records after this dialog. No identitytest import or
// replacement organization/authentication graph belongs in Reference.
func proveReferenceOrganizationActiveTeamToolkit(t *testing.T, ctx context.Context, client *http.Client, base, origin string, owner organizationTestHuman, first, second organization.ID, witness *referenceOrganizationActiveTeamToolkit) bool {
	t.Helper()
	if witness == nil {
		return false
	}
	if witness.called || !filepath.IsAbs(witness.binary) || base != origin || client == nil || len(owner.cookies) != 1 || owner.cookies[0].Raw == "" || owner.csrf == "" || owner.sessionID == "" || owner.user == "" {
		t.Fatal("external active-team consumer requires the genuine original browser and native teams")
	}
	// Obtain trust from a real authenticated response on the already trusted
	// listener, not a reconstructed signin or synthetic TLS response.
	browser := *client
	browser.Jar = nil
	browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/v1/session/get", nil)
	if err != nil {
		t.Fatal("cannot observe original browser before external active-team consumer")
	}
	request.AddCookie(owner.cookies[0])
	response, err := browser.Do(request)
	if err != nil || response == nil || response.Body == nil {
		t.Fatal("original browser observation did not return a genuine response")
	}
	defer response.Body.Close()
	body, readErr := io.ReadAll(io.LimitReader(response.Body, 8193))
	closeErr := response.Body.Close()
	defer clear(body)
	var observed struct {
		Authenticated bool `json:"authenticated"`
		Principal     *struct {
			TenantID string `json:"tenantID"`
			UserID   string `json:"userID"`
		} `json:"principal"`
		Session *struct {
			ID string `json:"id"`
		} `json:"session"`
	}
	if readErr != nil || closeErr != nil || len(body) > 8192 || json.Unmarshal(body, &observed) != nil || !observed.Authenticated ||
		observed.Principal == nil || observed.Principal.TenantID != string(owner.auth.TenantID) || observed.Principal.UserID != string(owner.user) || observed.Session == nil || observed.Session.ID != owner.sessionID ||
		response.StatusCode != http.StatusOK || response.TLS == nil || !response.TLS.HandshakeComplete || len(response.TLS.VerifiedChains) == 0 || len(response.TLS.PeerCertificates) == 0 ||
		len(response.Header.Values("Set-Cookie")) != 0 || len(response.Header.Values("X-CSRF-Token")) != 0 {
		t.Fatal("external active-team fixture was not authenticated as the exact original native session")
	}
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: response.TLS.PeerCertificates[0].Raw})
	input := struct {
		Origin, Certificate, SigninSetCookie, CSRF string
		SessionID, TenantID, UserID                string
		FirstTeamID, SecondTeamID                  string
	}{
		Origin: origin, Certificate: string(certificate), SigninSetCookie: owner.cookies[0].Raw, CSRF: owner.csrf,
		SessionID: owner.sessionID, TenantID: string(owner.auth.TenantID), UserID: string(owner.user),
		FirstTeamID: string(first), SecondTeamID: string(second),
	}
	runExternalAdminConsumer(t, ctx, witness.binary, input, "TestReferenceOrganizationActiveTeamLoopback",
		"IDENTITYTEST_REFERENCE_ORGANIZATION_ACTIVE_TEAM_STDIN",
		"identitytest original-browser active team verified", "reference_organization_active_team_test.go:")
	witness.called = true
	t.Log("external published helper selected, switched, exactly retried and cleared the original browser's active team")
	return true
}
