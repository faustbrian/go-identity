//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	organization "github.com/faustbrian/go-organization"
)

const referenceOrganizationTeamMutationsToolkitBinaryEnv = "IDENTITYTEST_REFERENCE_ORGANIZATION_TEAM_MUTATIONS_BINARY"

type referenceOrganizationTeamMutationsToolkit struct {
	binary string
	next   int
}

func TestReferencePostgresOrganizationTeamMutationsToolkit(t *testing.T) {
	binary := os.Getenv(referenceOrganizationTeamMutationsToolkitBinaryEnv)
	if binary == "" {
		t.Skip("no isolated original-bearer team mutation toolkit selected")
	}
	if !filepath.IsAbs(binary) {
		t.Fatal("external team mutation toolkit requires an absolute test binary path")
	}
	witness := &referenceOrganizationTeamMutationsToolkit{binary: binary}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		organization: true, organizationTeams: true, organizationTeamCRUD: true, postgresBaseline: true,
		organizationTeamMutationsToolkit: witness,
	})
	if witness.next != 3 {
		t.Fatal("existing genuine journey did not invoke every original published team mutation helper")
	}
}

// Invoke immediately before the existing journey's original successful create,
// update or delete. Its next native call then recovers this same command, while
// all existing binding, terminal-state, actor, receipt and audit checks remain
// in the native journey. Separate phases preserve its real member binding.
func proveReferenceOrganizationTeamMutationsToolkit(t *testing.T, ctx context.Context, client *http.Client, base, origin string, owner organizationTestHuman, org, team organization.ID, operation string, witness *referenceOrganizationTeamMutationsToolkit) {
	t.Helper()
	if witness == nil {
		return
	}
	phases := [...]string{"create", "update", "delete"}
	if witness.next >= len(phases) || phases[witness.next] != operation || !filepath.IsAbs(witness.binary) ||
		client == nil || base != origin || !referenceAdminInventoryLoopbackOrigin(origin) || owner.auth.Bearer.Token() == "" ||
		owner.auth.TenantID == "" || owner.user == "" || org == "" || team == "" {
		t.Fatal("external team mutation consumer requires the exact original native journey phase and authority")
	}
	wantVersion := [...]uint64{2, 4, 5}[witness.next]
	// Obtain trust and safe original-actor metadata from an authenticated read
	// on the already selected listener. No new session or service is composed.
	bearerClient := *client
	bearerClient.Jar = nil
	bearerClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/v1/organization/get?organizationID="+url.QueryEscape(string(org)), nil)
	if err != nil {
		t.Fatal("cannot observe genuine organization before external team mutation")
	}
	request.Header.Set("Authorization", "Bearer "+owner.auth.Bearer.Token())
	response, err := bearerClient.Do(request)
	if err != nil || response == nil || response.Body == nil {
		t.Fatal("original team manager observation did not return a genuine response")
	}
	defer response.Body.Close()
	body, readErr := io.ReadAll(io.LimitReader(response.Body, 8193))
	closeErr := response.Body.Close()
	defer clear(body)
	var observed struct {
		Organization struct {
			ID      string `json:"id"`
			Version uint64 `json:"version"`
		} `json:"organization"`
		Membership struct {
			UserID string `json:"userID"`
			Role   string `json:"role"`
		} `json:"membership"`
	}
	if readErr != nil || closeErr != nil || len(body) > 8192 || json.Unmarshal(body, &observed) != nil ||
		observed.Organization.ID != string(org) || observed.Organization.Version != wantVersion ||
		observed.Membership.UserID != string(owner.user) || observed.Membership.Role != "owner" ||
		bytes.Contains(body, []byte(owner.auth.Bearer.Token())) || response.StatusCode != http.StatusOK ||
		response.TLS == nil || !response.TLS.HandshakeComplete || len(response.TLS.VerifiedChains) == 0 || len(response.TLS.PeerCertificates) == 0 ||
		response.Header.Get("Cache-Control") != "no-store" || len(response.Header.Values("Set-Cookie")) != 0 || len(response.Header.Values("X-CSRF-Token")) != 0 {
		t.Fatal("external team mutation fixture was not authenticated as the exact original manager and epoch")
	}
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: response.TLS.PeerCertificates[0].Raw})
	input := struct {
		Origin, Certificate, Bearer, TenantID, UserID string
		OrganizationID, TeamID, Operation             string
	}{
		Origin: origin, Certificate: string(certificate), Bearer: owner.auth.Bearer.Token(),
		TenantID: string(owner.auth.TenantID), UserID: string(owner.user), OrganizationID: string(org), TeamID: string(team), Operation: operation,
	}
	runExternalAdminConsumer(t, ctx, witness.binary, input, "TestReferenceOrganizationTeamMutationsLoopback",
		"IDENTITYTEST_REFERENCE_ORGANIZATION_TEAM_MUTATIONS_STDIN",
		"identitytest original-bearer team mutation verified", "reference_organization_team_mutations_test.go:")
	witness.next++
}
