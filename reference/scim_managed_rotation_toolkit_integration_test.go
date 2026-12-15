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
	"reflect"
	"testing"

	scimhttp "github.com/faustbrian/go-identity/http/scim"
	scim "github.com/faustbrian/go-scim"
)

// The existing native rotation fixture calls this only before its first
// successful rotation. The child retains the one-time successor in private
// memory. The parent then independently observes original-token denial and
// native original-intent recovery, whose metadata cannot reveal a bearer.
// Unselected execution returns to the unchanged native rotation witness.
func proveReferenceSCIMManagedRotationToolkit(t *testing.T, ctx context.Context, client *http.Client, base, origin string, owner organizationTestHuman, connection scimhttp.ManagedConnectionView, tokenID scim.TokenID, bearer, userID string) bool {
	t.Helper()
	binary := os.Getenv("IDENTITYTEST_REFERENCE_SCIM_MANAGED_ROTATION_BINARY")
	if binary == "" {
		return false
	}
	if !filepath.IsAbs(binary) || client == nil || base != origin || len(owner.cookies) != 1 || owner.cookies[0] == nil ||
		owner.cookies[0].Raw == "" || len(owner.cookies[0].Raw) > 9216 || owner.csrf == "" || owner.sessionID == "" ||
		owner.user == "" || connection.Version != 1 || connection.ConnectionID == "" || tokenID == "" || bearer == "" || userID == "" {
		t.Fatal("external SCIM rotation consumer requires the genuine original browser and native connection")
	}
	browser := *client
	browser.Jar = nil
	browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/v1/session/get", nil)
	if err != nil {
		t.Fatal("cannot observe original browser before external SCIM rotation")
	}
	request.AddCookie(owner.cookies[0])
	response, err := browser.Do(request)
	if err != nil || response == nil || response.Body == nil {
		t.Fatal("original SCIM rotation observation did not return HTTPS")
	}
	defer response.Body.Close()
	body, readErr := io.ReadAll(io.LimitReader(response.Body, 8193))
	closeErr := response.Body.Close()
	defer clear(body)
	var observed struct {
		Authenticated bool
		Principal     *struct{ TenantID, UserID string }
		Session       *struct{ ID string }
	}
	if readErr != nil || closeErr != nil || len(body) > 8192 || json.Unmarshal(body, &observed) != nil || !observed.Authenticated ||
		observed.Principal == nil || observed.Principal.TenantID != string(owner.auth.TenantID) || observed.Principal.UserID != string(owner.user) ||
		observed.Session == nil || observed.Session.ID != owner.sessionID || response.StatusCode != http.StatusOK || response.TLS == nil ||
		!response.TLS.HandshakeComplete || len(response.TLS.VerifiedChains) == 0 || len(response.TLS.PeerCertificates) == 0 ||
		len(response.Header.Values("Set-Cookie")) != 0 || len(response.Header.Values("X-CSRF-Token")) != 0 {
		t.Fatal("external SCIM rotation fixture was not authenticated as the exact original native session")
	}
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: response.TLS.PeerCertificates[0].Raw})
	selected, err := json.Marshal(connection)
	defer clear(selected)
	if err != nil {
		t.Fatal("cannot transfer exact original native SCIM connection")
	}
	input := struct {
		Origin, Certificate, SigninSetCookie, CSRF  string
		SessionID, TenantID, UserID                 string
		OriginalBearer, OriginalTokenID, SCIMUserID string
		Connection                                  json.RawMessage
	}{origin, string(certificate), owner.cookies[0].Raw, owner.csrf,
		owner.sessionID, string(owner.auth.TenantID), string(owner.user), bearer, string(tokenID), userID, selected}
	runExternalAdminConsumer(t, ctx, binary, input, "TestReferenceSCIMManagedRotationLoopback",
		"IDENTITYTEST_REFERENCE_SCIM_MANAGED_ROTATION_STDIN",
		"identitytest original-browser SCIM rotation and retained successor verified", "reference_scim_managed_rotation_test.go:")

	// This parent did not receive the successor. Its independent native repeat
	// must recover the same one-step metadata without a token or new issuance.
	intent, err := json.Marshal(struct {
		ConnectionID    scim.ConnectionID `json:"connectionID"`
		ExpectedVersion uint64            `json:"expectedVersion"`
	}{connection.ConnectionID, connection.Version})
	if err != nil {
		t.Fatal("cannot construct retained original native rotation intent")
	}
	want := connection
	want.Version++
	for range 2 {
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/scim/connection-rotate", bytes.NewReader(intent))
		if err != nil {
			t.Fatal("cannot observe retained native rotation result")
		}
		request.AddCookie(owner.cookies[0])
		request.Header.Set("Origin", origin)
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("X-CSRF-Token", owner.csrf)
		request.GetBody = nil
		response, err := browser.Do(request)
		if err != nil || response == nil || response.Body == nil {
			t.Fatal("native original rotation recovery did not return HTTPS")
		}
		wire, readErr := io.ReadAll(io.LimitReader(response.Body, 4097))
		closeErr := response.Body.Close()
		var result struct {
			Connection                scimhttp.ManagedConnectionView `json:"connection"`
			PreviousBearerDisposition string                         `json:"previousBearerDisposition"`
		}
		var fields map[string]json.RawMessage
		valid := readErr == nil && closeErr == nil && len(wire) <= 4096 && response.StatusCode == http.StatusOK && response.TLS != nil && len(response.TLS.VerifiedChains) != 0 &&
			json.Unmarshal(wire, &result) == nil && json.Unmarshal(wire, &fields) == nil && len(fields) == 2 &&
			reflect.DeepEqual(result.Connection, want) && result.PreviousBearerDisposition == "revoked" &&
			!bytes.Contains(wire, []byte(bearer)) && !bytes.Contains(wire, []byte(owner.cookies[0].Value)) && !bytes.Contains(wire, []byte(owner.csrf))
		clear(wire)
		if !valid {
			t.Fatal("external rotation or repeats lost the exact retained one-step native result")
		}
	}
	request, err = http.NewRequestWithContext(ctx, http.MethodGet, base+"/scim/v2/Users/"+url.PathEscape(userID), nil)
	if err != nil {
		t.Fatal("cannot observe original provisioning bearer after external rotation")
	}
	request.Header.Set("Authorization", "Bearer "+bearer)
	response, err = browser.Do(request)
	if err != nil || response == nil || response.Body == nil {
		t.Fatal("original provisioning bearer denial did not return HTTPS")
	}
	defer response.Body.Close()
	denial, readErr := io.ReadAll(io.LimitReader(response.Body, 4097))
	closeErr = response.Body.Close()
	clear(denial)
	if readErr != nil || closeErr != nil || len(denial) > 4096 || response.StatusCode != http.StatusUnauthorized || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
		t.Fatal("external native rotation left the original provisioning credential usable")
	}
	return true
}
