package identitytest_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

// TestReferenceAdminSessionRevokeAllLoopback completes a genuine native MFA
// dialog, then deliberately admits two distinct session-set revocations. Only
// after the first native count/version is confirmed does this child repeat the
// same original intent and custody, proving the zero-count version transition.
// The Reference parent independently checks target/session-only effects and
// retained quota/command/audit/outbox results. No administrator cookie is supplied
// by the fixture and no uncertain mutation is retried.
func TestReferenceAdminSessionRevokeAllLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_ADMIN_SESSION_REVOKE_ALL_STDIN") != "1" {
		t.Skip("no isolated Reference administrator revoke-all fixture supplied")
	}
	var fixture struct {
		referenceAdminMFAContinuation
		TargetSubjectID string
		ExpectedCount   uint32
		InitialVersion  uint64
	}
	readReferenceAdminConsumerFixture(t, &fixture)
	if !validReferenceAdminMFAContinuation(fixture.referenceAdminMFAContinuation) || !referenceAdminInventoryID(fixture.TargetSubjectID) || fixture.ExpectedCount != 2 || fixture.InitialVersion != 1 {
		t.Fatal("invalid isolated Reference administrator revoke-all fixture")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	authenticated := completeReferenceAdminMFA(t, ctx, fixture.referenceAdminMFAContinuation)
	input := identitytest.AdminSessionRevokeAllRequest{
		Client: authenticated.client, Origin: authenticated.origin.String(), Session: &authenticated.adopted,
		CSRF: authenticated.csrf, TargetSubjectID: identity.SubjectID(fixture.TargetSubjectID),
	}
	expectedBody, err := json.Marshal(struct {
		UserID string `json:"userID"`
	}{UserID: fixture.TargetSubjectID})
	if err != nil {
		t.Fatal("cannot encode original Reference administrator target assertion")
	}
	defer clear(expectedBody)
	// These are assertion inputs, never caller-selected versions or replay
	// keys. A confirmed zero-count repeat is another native subject transition.
	for _, expected := range []struct {
		count   uint32
		version uint64
	}{
		{fixture.ExpectedCount, fixture.InitialVersion},
		{0, fixture.InitialVersion + 1},
	} {
		response, err := identitytest.IdentitytestAdminSessionRevokeAll(t, ctx, input)
		if err != nil || response == nil {
			t.Fatal("real Reference administrator revoke-all did not return a native response")
		}
		var fields map[string]json.RawMessage
		if readReferenceConsumerJSON(response, &fields) != nil || !referenceAdminInventoryHTTPS(response, input.Origin+"/v1/admin/session-revoke-all", http.MethodPost) ||
			len(response.Header.Values("Set-Cookie")) != 0 || len(response.Header.Values("X-CSRF-Token")) != 0 || len(response.Header.Values("Authorization")) != 0 {
			t.Fatal("real Reference administrator revoke-all lost its credential-free verified HTTPS response")
		}
		request := response.Request
		if request.GetBody != nil || len(request.Trailer) != 0 || len(request.TransferEncoding) != 0 || request.ContentLength != int64(len(expectedBody)) ||
			request.Header.Get("Origin") != input.Origin || len(request.Header.Values("Origin")) != 1 || request.Header.Get("Content-Type") != "application/json" ||
			request.Header.Get("X-CSRF-Token") != input.CSRF || len(request.Header.Values("X-CSRF-Token")) != 1 {
			t.Fatal("real Reference administrator revoke-all changed its original bounded JSON intent, Origin or synchronizer")
		}
		for _, header := range []string{"Authorization", "X-API-Key", "Idempotency-Key", "X-Actor-ID", "X-Tenant-ID"} {
			if len(request.Header.Values(header)) != 0 {
				t.Fatal("real Reference administrator revoke-all added alternate authority or a forbidden key")
			}
		}
		original := request.Cookies()
		if len(original) != 1 || original[0].Name != authenticated.original[0].Name || original[0].Value != authenticated.original[0].Value {
			t.Fatal("real Reference administrator revoke-all changed original ordinary cookie custody")
		}
		var result struct {
			RevokedCount   uint32 `json:"revokedCount"`
			SubjectVersion uint64 `json:"subjectVersion"`
		}
		if response.StatusCode != http.StatusOK || len(fields) != 2 || fields["revokedCount"] == nil || fields["subjectVersion"] == nil ||
			bytes.Equal(bytes.TrimSpace(fields["revokedCount"]), []byte("null")) || bytes.Equal(bytes.TrimSpace(fields["subjectVersion"]), []byte("null")) ||
			json.Unmarshal(fields["revokedCount"], &result.RevokedCount) != nil || json.Unmarshal(fields["subjectVersion"], &result.SubjectVersion) != nil ||
			result.RevokedCount != expected.count || result.SubjectVersion != expected.version {
			t.Fatalf("real Reference administrator revoke-all did not confirm the exact native count/version transition (HTTP %d)", response.StatusCode)
		}
	}

	// Observe the same adopted administrator credential without renewal or a
	// new signin. Target revocation must not consume this independent session.
	current, err := identitytest.IdentitytestSessionGet(t, ctx, identitytest.SessionGetRequest{
		Client: authenticated.client, Origin: input.Origin, Session: &authenticated.adopted,
	})
	if err != nil || current == nil {
		t.Fatal("real Reference original administrator observation did not return a response")
	}
	var observed referenceSessionProjection
	if readReferenceConsumerJSON(current, &observed) != nil || !referenceAdminInventoryHTTPS(current, input.Origin+"/v1/session/get", http.MethodGet) || current.StatusCode != http.StatusOK ||
		!observed.Authenticated || observed.Session == nil || observed.Session.ID != authenticated.sessionID || observed.Principal == nil || observed.Principal.TenantID == "" || observed.Principal.UserID == "" ||
		len(current.Header.Values("Set-Cookie")) != 0 || len(current.Header.Values("X-CSRF-Token")) != 0 || len(current.Header.Values("Authorization")) != 0 {
		t.Fatal("real Reference administrator revoke-all changed the original administrator's authenticated session")
	}
	if current.Request.Header.Get("Origin") != input.Origin || len(current.Request.Header.Values("Origin")) != 1 || current.Request.ContentLength != 0 || current.Request.GetBody != nil ||
		len(current.Request.Trailer) != 0 || len(current.Request.TransferEncoding) != 0 || current.Request.Body != nil && current.Request.Body != http.NoBody {
		t.Fatal("real Reference administrator observation changed its original bodyless request")
	}
	for _, header := range []string{"Authorization", "X-API-Key", "X-CSRF-Token", "Idempotency-Key", "X-Actor-ID", "X-Tenant-ID"} {
		if len(current.Request.Header.Values(header)) != 0 {
			t.Fatal("real Reference administrator observation added alternate authority or mutation input")
		}
	}
	retainedCookie := current.Request.Cookies()
	if len(retainedCookie) != 1 || retainedCookie[0].Name != authenticated.original[0].Name || retainedCookie[0].Value != authenticated.original[0].Value {
		t.Fatal("real Reference administrator observation replaced original cookie custody")
	}
	t.Log("identitytest admin session revoke all verified")
}
