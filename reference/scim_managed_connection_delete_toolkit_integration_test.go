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
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	scimhttp "github.com/faustbrian/go-identity/http/scim"
)

// The selected HTTPS journey calls this before its first successful deletion.
// The child consumes the published toolkit; the native parent subsequently
// compares its exact response and independently checks the durable cascade,
// original bearer denial, live sibling and unchanged retained identity data.
func proveReferenceSCIMManagedConnectionDeleteToolkit(t *testing.T, ctx context.Context, client *http.Client, base, origin string, owner organizationTestHuman, connection scimhttp.ManagedConnectionView, cookie http.Cookie) []byte {
	t.Helper()
	binary := os.Getenv("IDENTITYTEST_REFERENCE_SCIM_MANAGED_CONNECTION_DELETE_BINARY")
	if binary == "" {
		return nil
	}
	if !filepath.IsAbs(binary) || client == nil || base != origin || !referenceAdminInventoryLoopbackOrigin(origin) ||
		len(owner.cookies) != 1 || owner.cookies[0] == nil || owner.cookies[0].Name != cookie.Name || owner.cookies[0].Raw == "" || len(owner.cookies[0].Raw) > 9216 ||
		owner.csrf == "" || owner.sessionID == "" || owner.user == "" || connection.ConnectionID == "" || connection.Version != 1 {
		t.Fatal("external connection deletion requires the genuine original browser and unmodified connection")
	}
	browser := *client
	browser.Jar = nil
	browser.Timeout = 5 * time.Second
	browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/v1/session/get", nil)
	if err != nil {
		t.Fatal("cannot observe original browser before external connection deletion")
	}
	request.AddCookie(owner.cookies[0])
	response, err := browser.Do(request)
	if err != nil || response == nil || response.Body == nil {
		t.Fatal("original connection deletion browser did not return HTTPS")
	}
	defer response.Body.Close()
	body, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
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
	if readErr != nil || closeErr != nil || len(body) > 16384 || json.Unmarshal(body, &observed) != nil || !observed.Authenticated ||
		observed.Principal == nil || observed.Principal.TenantID != string(owner.auth.TenantID) || observed.Principal.UserID != string(owner.user) || observed.Session == nil || observed.Session.ID != owner.sessionID ||
		response.StatusCode != http.StatusOK || response.TLS == nil || !response.TLS.HandshakeComplete || len(response.TLS.VerifiedChains) == 0 || len(response.TLS.PeerCertificates) == 0 ||
		len(response.Header.Values("Set-Cookie")) != 0 || len(response.Header.Values("X-CSRF-Token")) != 0 ||
		bytes.Contains(body, []byte(owner.cookies[0].Value)) || bytes.Contains(body, []byte(owner.csrf)) {
		t.Fatal("external deletion fixture was not authenticated as the exact original native session")
	}
	input := struct {
		Origin, Certificate, SigninSetCookie, CookieName, CSRF string
		SessionID, TenantID, UserID, ConnectionID              string
		SameSite                                               int
		ExpectedVersion                                        uint64
	}{
		Origin: origin, Certificate: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: response.TLS.PeerCertificates[0].Raw})),
		SigninSetCookie: owner.cookies[0].Raw, CookieName: cookie.Name, CSRF: owner.csrf,
		SessionID: owner.sessionID, TenantID: string(owner.auth.TenantID), UserID: string(owner.user), ConnectionID: string(connection.ConnectionID),
		SameSite: int(cookie.SameSite), ExpectedVersion: connection.Version,
	}
	wire, err := json.Marshal(input)
	defer clear(wire)
	if err != nil || len(wire) > 32768 {
		t.Fatal("invalid private connection deletion fixture envelope")
	}
	bounded, cancel := context.WithTimeout(ctx, 19*time.Second)
	defer cancel()
	command := exec.CommandContext(bounded, binary, "-test.run=^TestReferenceSCIMManagedConnectionDeleteLoopback$", "-test.count=1", "-test.v")
	command.WaitDelay = time.Second
	command.Env = append(os.Environ(), "IDENTITYTEST_REFERENCE_SCIM_MANAGED_CONNECTION_DELETE_STDIN=1")
	command.Stdin = bytes.NewReader(wire)
	var output referenceAdminInventoryOutput
	defer clear(output.data[:])
	command.Stdout, command.Stderr = &output, io.Discard
	if err := command.Run(); err != nil || bounded.Err() != nil || output.overflow {
		t.Fatal("isolated connection deletion consumer did not complete within bounds")
	}
	stdout := output.data[:output.length]
	for _, secret := range []string{owner.cookies[0].Value, owner.csrf} {
		if secret == "" || bytes.Contains(stdout, []byte(secret)) {
			t.Fatal("isolated connection deletion consumer disclosed original browser custody")
		}
	}
	var original []byte
	for line := range bytes.Lines(stdout) {
		payload, selected := bytes.CutPrefix(bytes.TrimSpace(line), []byte("identitytest SCIM managed connection delete pending "))
		if !selected {
			continue
		}
		if original != nil || len(payload) == 0 || len(payload) > 4096 || !json.Valid(payload) {
			t.Fatal("isolated connection deletion consumer returned ambiguous native result bytes")
		}
		original = bytes.Clone(payload)
	}
	if original == nil || !bytes.Contains(stdout, []byte("identitytest SCIM managed connection delete verified")) {
		t.Fatal("isolated connection deletion consumer omitted its original pending cascade result")
	}
	t.Log("external verified HTTPS consumer passed: identitytest SCIM managed connection delete verified")
	return original
}
