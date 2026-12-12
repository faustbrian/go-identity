package identitytest_test

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

// TestReferenceAdminSessionRevokeLoopback completes the same genuine native MFA
// dialog as the inventory consumer, then sends one accepted native revoke. The
// Reference parent independently checks target revocation, unaffected siblings
// and the single retained quota/command/audit/outbox effect. This child never
// repeats the mutation or receives a manufactured administrator credential.
func TestReferenceAdminSessionRevokeLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_ADMIN_SESSION_REVOKE_STDIN") != "1" {
		t.Skip("no isolated Reference administrator revoke fixture supplied")
	}
	var fixture struct {
		referenceAdminMFAContinuation
		TargetSubjectID, TargetSessionID string
		ExpectedVersion                  uint64
	}
	readReferenceAdminConsumerFixture(t, &fixture)
	if !validReferenceAdminMFAContinuation(fixture.referenceAdminMFAContinuation) || !referenceAdminInventoryID(fixture.TargetSubjectID) || !referenceAdminInventoryID(fixture.TargetSessionID) || fixture.ExpectedVersion == 0 {
		t.Fatal("invalid isolated Reference administrator revoke fixture")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	authenticated := completeReferenceAdminMFA(t, ctx, fixture.referenceAdminMFAContinuation)
	if authenticated.sessionID == fixture.TargetSessionID {
		t.Fatal("Reference administrator and target require independent ordinary sessions")
	}
	input := identitytest.AdminSessionRevokeRequest{
		Client: authenticated.client, Origin: authenticated.origin.String(), Session: &authenticated.adopted,
		CSRF: authenticated.csrf, TargetSubjectID: identity.SubjectID(fixture.TargetSubjectID), SessionID: fixture.TargetSessionID,
	}
	// ExpectedVersion is an assertion input only. The native repeat route has
	// no caller-selected version, proof ID, request key or automatic replay.
	response, err := identitytest.IdentitytestAdminSessionRevoke(t, ctx, input)
	if err != nil || response == nil {
		t.Fatal("real Reference administrator revoke did not return a native response")
	}
	var fields map[string]json.RawMessage
	if readReferenceConsumerJSON(response, &fields) != nil || !referenceAdminInventoryHTTPS(response, input.Origin+"/v1/admin/session-revoke", http.MethodPost) ||
		len(response.Header.Values("Set-Cookie")) != 0 || len(response.Header.Values("X-CSRF-Token")) != 0 || len(response.Header.Values("Authorization")) != 0 {
		t.Fatal("real Reference administrator revoke lost its credential-free verified HTTPS response")
	}
	request := response.Request
	if request.GetBody != nil || len(request.Trailer) != 0 || request.Header.Get("Origin") != input.Origin || len(request.Header.Values("Origin")) != 1 ||
		request.Header.Get("Content-Type") != "application/json" || request.Header.Get("X-CSRF-Token") != input.CSRF || len(request.Header.Values("X-CSRF-Token")) != 1 {
		t.Fatal("real Reference administrator revoke lost original Origin/synchronizer or enabled body replay")
	}
	for _, header := range []string{"Authorization", "X-API-Key", "Idempotency-Key", "X-Actor-ID", "X-Tenant-ID"} {
		if len(request.Header.Values(header)) != 0 {
			t.Fatal("real Reference administrator revoke added alternate authority or a forbidden key")
		}
	}
	currentCookie := request.Cookies()
	if len(currentCookie) != 1 || currentCookie[0].Name != authenticated.original[0].Name || currentCookie[0].Value != authenticated.original[0].Value {
		t.Fatal("real Reference administrator revoke changed original ordinary cookie custody")
	}
	var result struct {
		Revoked bool   `json:"revoked"`
		Version uint64 `json:"version"`
	}
	if response.StatusCode != http.StatusOK || len(fields) != 2 || fields["revoked"] == nil || fields["version"] == nil ||
		json.Unmarshal(fields["revoked"], &result.Revoked) != nil || !result.Revoked || json.Unmarshal(fields["version"], &result.Version) != nil || result.Version != fixture.ExpectedVersion {
		t.Fatalf("real Reference administrator revoke did not confirm the exact native mutation (HTTP %d)", response.StatusCode)
	}

	// The native revoke fixture retains the ordinary HTTPSession composition.
	// Read the same adopted credential once; do not renew or reauthenticate it.
	current, err := identitytest.IdentitytestSessionGet(t, ctx, identitytest.SessionGetRequest{
		Client: authenticated.client, Origin: input.Origin, Session: &authenticated.adopted,
	})
	if err != nil || current == nil {
		t.Fatal("real Reference original administrator session observation did not return a response")
	}
	var observed referenceSessionProjection
	if readReferenceConsumerJSON(current, &observed) != nil || !referenceAdminInventoryHTTPS(current, input.Origin+"/v1/session/get", http.MethodGet) || current.StatusCode != http.StatusOK ||
		!observed.Authenticated || observed.Session == nil || observed.Session.ID != authenticated.sessionID || observed.Principal == nil || observed.Principal.TenantID == "" || observed.Principal.UserID == "" ||
		len(current.Header.Values("Set-Cookie")) != 0 || len(current.Header.Values("X-CSRF-Token")) != 0 || len(current.Header.Values("Authorization")) != 0 {
		t.Fatal("real Reference administrator revoke changed the original administrator's authenticated session")
	}
	if current.Request.Header.Get("Origin") != input.Origin || current.Request.ContentLength != 0 || current.Request.Body != nil && current.Request.Body != http.NoBody {
		t.Fatal("real Reference administrator observation changed its original bodyless request")
	}
	for _, header := range []string{"Authorization", "X-API-Key", "X-CSRF-Token", "Idempotency-Key"} {
		if len(current.Request.Header.Values(header)) != 0 {
			t.Fatal("real Reference administrator observation added alternate authority or mutation input")
		}
	}
	retainedCookie := current.Request.Cookies()
	if len(retainedCookie) != 1 || retainedCookie[0].Name != authenticated.original[0].Name || retainedCookie[0].Value != authenticated.original[0].Value {
		t.Fatal("real Reference administrator observation replaced original cookie custody")
	}
	t.Log("identitytest admin session revoke verified")
}
