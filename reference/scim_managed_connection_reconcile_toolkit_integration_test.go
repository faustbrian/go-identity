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

	scimhttp "github.com/faustbrian/go-identity/http/scim"
)

const referenceSCIMManagedConnectionReconcileToolkitBinaryEnv = "IDENTITYTEST_REFERENCE_SCIM_MANAGED_CONNECTION_RECONCILE_BINARY"

type referenceSCIMManagedConnectionReconcileToolkit struct {
	binary               string
	originated, replayed bool
}

func TestReferencePostgresSCIMManagedConnectionReconcileToolkit(t *testing.T) {
	binary := os.Getenv(referenceSCIMManagedConnectionReconcileToolkitBinaryEnv)
	if binary == "" {
		t.Skip("no isolated SCIM connection dry-run browser toolkit selected")
	}
	if !filepath.IsAbs(binary) {
		t.Fatal("external SCIM connection dry-run toolkit requires an absolute test binary path")
	}
	witness := &referenceSCIMManagedConnectionReconcileToolkit{binary: binary}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, organization: true, scimManagedRead: true,
		scimManagedCreate: true, scimManagedUsersCreate: true, scimManagedUsersList: true, scimManagedUsersGet: true,
		scimManagedConnectionReconcile: true, scimManagedConnectionReconcileToolkit: witness,
	})
	if !witness.originated || !witness.replayed {
		t.Fatal("genuine native journey did not invoke both published dry-run consumer phases")
	}
}

// The native caller invokes the original phase before any successful dry-run,
// then independently reads and verifies its durable command/result. After a
// later User is genuinely provisioned, the replay phase compares the child's
// exact original-key response with the native parent's retained wire bytes.
// The caller brackets both phases with its existing no-repair assertions.
func proveReferenceSCIMManagedConnectionReconcileToolkit(t *testing.T, ctx context.Context, client *http.Client, base, origin string, owner organizationTestHuman, connection scimhttp.ManagedConnectionView, key string, expected []byte, witness *referenceSCIMManagedConnectionReconcileToolkit) {
	t.Helper()
	if witness == nil {
		return
	}
	phase := "original"
	if expected != nil {
		phase = "replay"
	}
	if !filepath.IsAbs(witness.binary) || base != origin || client == nil || len(owner.cookies) != 1 || owner.cookies[0].Raw == "" ||
		owner.csrf == "" || owner.sessionID == "" || owner.user == "" || connection.ConnectionID == "" || connection.Version != 1 || key == "" ||
		phase == "original" && witness.originated || phase == "replay" && (!witness.originated || witness.replayed || len(expected) == 0) {
		t.Fatal("external dry-run consumer requires the genuine original browser, connection and ordered phases")
	}
	browser := *client
	browser.Jar = nil
	browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/v1/session/get", nil)
	if err != nil {
		t.Fatal("cannot observe original browser before external SCIM dry-run consumer")
	}
	request.AddCookie(owner.cookies[0])
	response, err := browser.Do(request)
	if err != nil || response == nil || response.Body == nil {
		t.Fatal("original SCIM administrator observation did not return a genuine response")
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
		t.Fatal("external dry-run fixture was not authenticated as the exact original native session")
	}
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: response.TLS.PeerCertificates[0].Raw})
	input := struct {
		Origin, Certificate, SigninSetCookie, CSRF string
		SessionID, TenantID, UserID                string
		OrganizationID, ProviderID, ConnectionID   string
		RequestKey, Phase                          string
		ExpectedResponse                           []byte
	}{
		Origin: origin, Certificate: string(certificate), SigninSetCookie: owner.cookies[0].Raw, CSRF: owner.csrf,
		SessionID: owner.sessionID, TenantID: string(owner.auth.TenantID), UserID: string(owner.user),
		OrganizationID: string(connection.OrganizationID), ProviderID: string(connection.ProviderID), ConnectionID: string(connection.ConnectionID),
		RequestKey: key, Phase: phase, ExpectedResponse: expected,
	}
	runExternalAdminConsumer(t, ctx, witness.binary, input, "TestReferenceSCIMManagedConnectionReconcileLoopback",
		"IDENTITYTEST_REFERENCE_SCIM_MANAGED_CONNECTION_RECONCILE_STDIN",
		"identitytest original-browser SCIM connection dry-run verified", "reference_scim_managed_connection_reconcile_test.go:")
	if phase == "original" {
		witness.originated = true
	} else {
		witness.replayed = true
	}
}
