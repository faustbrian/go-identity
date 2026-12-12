package identitytest_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

// TestReferenceAdminUserStatusLoopback completes genuine native password/MFA
// signin and consumes only the public keyed ban/unban helpers. Each intentional
// retry follows a confirmed committed response and preserves original intent,
// cookie, synchronizer and key. The parent independently checks old target
// session denial, durable effects and fresh post-unban signin. Pending cascade
// receipts here never assert owner cleanup or revival of revoked credentials.
func TestReferenceAdminUserStatusLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_ADMIN_USER_STATUS_STDIN") != "1" {
		t.Skip("no isolated Reference administrator user-status fixture supplied")
	}
	var fixture struct {
		referenceAdminMFAContinuation
		TargetSubjectID string
		BeforeVersion   uint64
	}
	readReferenceAdminConsumerFixture(t, &fixture)
	user := identity.User{ID: identity.UserID(fixture.TargetSubjectID), TenantID: "structural", Status: identity.StatusActive, Version: 1}
	if !validReferenceAdminMFAContinuation(fixture.referenceAdminMFAContinuation) || user.Validate("structural") != nil || fixture.BeforeVersion == 0 || fixture.BeforeVersion > ^uint64(0)-2 {
		t.Fatal("invalid isolated Reference administrator user-status fixture")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	authenticated := completeReferenceAdminMFA(t, ctx, fixture.referenceAdminMFAContinuation)
	origin := authenticated.origin.String()

	readStatus := func(response *http.Response, err error, action, key string, expectedBody []byte, expectedStatus identity.Status, expectedVersion uint64) (referenceAdminUserStatusReceipt, json.RawMessage) {
		t.Helper()
		if err != nil || response == nil {
			t.Fatal("real Reference administrator status request did not return a native response")
		}
		var wire json.RawMessage
		if readReferenceConsumerJSON(response, &wire) != nil || !referenceAdminInventoryHTTPS(response, origin+"/v1/admin/user-"+action, http.MethodPost) ||
			len(response.Header.Values("Set-Cookie")) != 0 || len(response.Header.Values("X-CSRF-Token")) != 0 || len(response.Header.Values("Authorization")) != 0 {
			t.Fatal("real Reference administrator status response lost verified credential-free HTTPS custody")
		}
		request := response.Request
		if request.GetBody != nil || len(request.Trailer) != 0 || len(request.TransferEncoding) != 0 || request.ContentLength != int64(len(expectedBody)) ||
			request.Header.Get("Content-Type") != "application/json" || request.Header.Get("Origin") != origin || len(request.Header.Values("Origin")) != 1 ||
			request.Header.Get("X-CSRF-Token") != authenticated.csrf || len(request.Header.Values("X-CSRF-Token")) != 1 || request.Header.Get("Idempotency-Key") != key || len(request.Header.Values("Idempotency-Key")) != 1 {
			t.Fatal("real Reference administrator status request changed original bounded intent, Origin, synchronizer or key")
		}
		for _, header := range []string{"Authorization", "X-API-Key", "X-Actor-ID", "X-Tenant-ID"} {
			if len(request.Header.Values(header)) != 0 {
				t.Fatal("real Reference administrator status request added alternate authority")
			}
		}
		original := request.Cookies()
		if len(original) != 1 || original[0].Name != authenticated.original[0].Name || original[0].Value != authenticated.original[0].Value {
			t.Fatal("real Reference administrator status request replaced original ordinary cookie custody")
		}
		// Decode string values so escaping cannot conceal credential/key echoes.
		tokens := json.NewDecoder(bytes.NewReader(wire))
		for {
			token, err := tokens.Token()
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatal("real Reference administrator status response contains invalid JSON")
			}
			text, isText := token.(string)
			if !isText {
				continue
			}
			for _, secret := range []string{authenticated.original[0].Value, authenticated.csrf, key} {
				if strings.Contains(text, secret) {
					t.Fatal("real Reference administrator status response disclosed original credential or key custody")
				}
			}
		}
		var receipt referenceAdminUserStatusReceipt
		decoder := json.NewDecoder(bytes.NewReader(wire))
		decoder.DisallowUnknownFields()
		if response.StatusCode != http.StatusOK || decoder.Decode(&receipt) != nil || decoder.Decode(new(any)) != io.EOF || receipt.CommitOutcome != "committed" ||
			receipt.User == nil || receipt.User.ID != user.ID || receipt.User.TenantID == "" || receipt.User.Status != expectedStatus || receipt.User.Version != expectedVersion ||
			receipt.Revocation == nil || receipt.Revocation.Generation != 1 || receipt.Revocation.AuthorityVersion <= 1 || receipt.Revocation.Status != "pending" ||
			receipt.Revocation.ExternalLimitations == nil || len(receipt.Revocation.ExternalLimitations) != 0 {
			t.Fatalf("real Reference administrator status did not confirm exact user status/version and pending admission (HTTP %d)", response.StatusCode)
		}
		if receipt.User.Validate(receipt.User.TenantID) != nil {
			t.Fatal("real Reference administrator status returned malformed native user metadata")
		}
		if _, err := identity.ParseCommandID(string(receipt.CommandID)); err != nil {
			t.Fatal("real Reference administrator status lacks a canonical native command")
		}
		if _, err := identity.ParseCascadeID(string(receipt.Revocation.CascadeID)); err != nil {
			t.Fatal("real Reference administrator status lacks a canonical pending cascade")
		}
		expectedOwners := (identity.UserStatusCommand{Binding: identity.CommandBinding{OperationID: "identity.admin.user-" + action}}).RequiredConsumers()
		if len(expectedOwners) == 0 || len(receipt.Revocation.Owners) != len(expectedOwners) {
			t.Fatal("real Reference administrator status omitted required pending owners")
		}
		for i, owner := range receipt.Revocation.Owners {
			if owner.Owner != expectedOwners[i] || owner.Status != "pending" {
				t.Fatal("real Reference administrator status reordered owners or claimed cleanup completion")
			}
		}
		return receipt, wire
	}

	ban := identitytest.AdminUserBanRequest{
		Client: authenticated.client, Origin: origin, Session: &authenticated.adopted, CSRF: authenticated.csrf,
		RequestKey: "identitytest-admin-user-status-ban-original", UserID: user.ID, Reason: "security",
	}
	banBody, err := json.Marshal(struct {
		UserID identity.UserID `json:"userID"`
		Reason string          `json:"reason"`
	}{ban.UserID, ban.Reason})
	if err != nil {
		t.Fatal("cannot encode original Reference ban assertion")
	}
	defer clear(banBody)
	response, err := identitytest.IdentitytestAdminUserBan(t, ctx, ban)
	banned, banWire := readStatus(response, err, "ban", ban.RequestKey, banBody, identity.StatusBanned, fixture.BeforeVersion+1)
	defer clear(banWire)
	// This explicit original-key retry begins only after confirmed admission.
	response, err = identitytest.IdentitytestAdminUserBan(t, ctx, ban)
	_, banRetry := readStatus(response, err, "ban", ban.RequestKey, banBody, identity.StatusBanned, fixture.BeforeVersion+1)
	defer clear(banRetry)
	if !bytes.Equal(banRetry, banWire) {
		t.Fatal("real Reference original-key ban retry changed its exact committed pending receipt")
	}

	unban := identitytest.AdminUserUnbanRequest{
		Client: authenticated.client, Origin: origin, Session: &authenticated.adopted, CSRF: authenticated.csrf,
		RequestKey: "identitytest-admin-user-status-unban-original", UserID: user.ID, ExpectedVersion: banned.User.Version,
	}
	unbanBody, err := json.Marshal(struct {
		UserID          identity.UserID `json:"userID"`
		ExpectedVersion uint64          `json:"expectedVersion"`
	}{unban.UserID, unban.ExpectedVersion})
	if err != nil {
		t.Fatal("cannot encode original Reference unban assertion")
	}
	defer clear(unbanBody)
	response, err = identitytest.IdentitytestAdminUserUnban(t, ctx, unban)
	active, unbanWire := readStatus(response, err, "unban", unban.RequestKey, unbanBody, identity.StatusActive, fixture.BeforeVersion+2)
	defer clear(unbanWire)
	if active.CommandID == banned.CommandID || active.Revocation.CascadeID == banned.Revocation.CascadeID ||
		banned.Revocation.AuthorityVersion == ^uint64(0) || active.Revocation.AuthorityVersion != banned.Revocation.AuthorityVersion+1 || active.User.TenantID != banned.User.TenantID {
		t.Fatal("real Reference unban reused ban admission or lost its distinct next authority transition")
	}
	response, err = identitytest.IdentitytestAdminUserUnban(t, ctx, unban)
	_, unbanRetry := readStatus(response, err, "unban", unban.RequestKey, unbanBody, identity.StatusActive, fixture.BeforeVersion+2)
	defer clear(unbanRetry)
	if !bytes.Equal(unbanRetry, unbanWire) {
		t.Fatal("real Reference original-key unban retry changed its exact committed pending receipt")
	}

	current, err := identitytest.IdentitytestSessionGet(t, ctx, identitytest.SessionGetRequest{Client: authenticated.client, Origin: origin, Session: &authenticated.adopted})
	if err != nil || current == nil {
		t.Fatal("real Reference original administrator observation did not return a response")
	}
	var observed referenceSessionProjection
	if readReferenceConsumerJSON(current, &observed) != nil || !referenceAdminInventoryHTTPS(current, origin+"/v1/session/get", http.MethodGet) || current.StatusCode != http.StatusOK ||
		!observed.Authenticated || observed.Session == nil || observed.Session.ID != authenticated.sessionID || observed.Principal == nil || observed.Principal.TenantID != active.User.TenantID || observed.Principal.UserID == "" || observed.Principal.UserID == user.ID ||
		len(current.Header.Values("Set-Cookie")) != 0 || len(current.Header.Values("X-CSRF-Token")) != 0 || len(current.Header.Values("Authorization")) != 0 {
		t.Fatal("real Reference status transitions changed the independent original administrator's authenticated session")
	}
	if current.Request.Header.Get("Origin") != origin || len(current.Request.Header.Values("Origin")) != 1 || current.Request.ContentLength != 0 || current.Request.GetBody != nil ||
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
	t.Log("identitytest admin user status verified")
}

type referenceAdminUserStatusReceipt struct {
	CommandID     identity.CommandID `json:"commandID"`
	CommitOutcome string             `json:"commitOutcome"`
	User          *identity.User     `json:"user"`
	Revocation    *struct {
		CascadeID        identity.CascadeID `json:"cascadeID"`
		Generation       uint64             `json:"generation"`
		AuthorityVersion uint64             `json:"authorityVersion"`
		Status           string             `json:"status"`
		Owners           []struct {
			Owner  string `json:"owner"`
			Status string `json:"status"`
		} `json:"owners"`
		ExternalLimitations []string `json:"externalLimitations"`
	} `json:"revocation"`
}
