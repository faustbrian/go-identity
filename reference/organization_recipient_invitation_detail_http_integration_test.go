//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"testing"

	identity "github.com/faustbrian/go-identity"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	"github.com/faustbrian/go-identity/reference"
	organization "github.com/faustbrian/go-organization"
)

func TestReferencePostgresOrganizationRecipientInvitationDetailHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		organization: true, organizationRecipientDetailHTTP: true, postgresBaseline: true,
	})
}

// Reuse the ordinary loopback signup/verification/signin fixture. Organization
// and invitation records are created only through their actual public owners;
// only delivery is captured, and no raw session or invitation row is seeded.
func proveReferenceOrganizationRecipientInvitationDetailHTTP(t *testing.T, ctx context.Context, features reference.FeatureSet, workers reference.WorkerSet, client *http.Client, base, origin string, messages <-chan string, cookies []*http.Cookie, csrf string) {
	t.Helper()
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	owner := organizationHumanFromSession(t, ctx, sessions, cookies, csrf)
	recipient := registerReferenceOrganizationHuman(t, ctx, client, base, origin, features, workers, messages)
	organizations, err := features.Organizations()
	if err != nil {
		t.Fatal(err)
	}
	invitations, err := features.OrganizationInvitations()
	if err != nil {
		t.Fatal(err)
	}
	key := func(text string) identity.IdempotencyKey {
		t.Helper()
		key, err := identity.NewIdempotencyKey([]byte(text))
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	created, err := organizations.Create(ctx, organization.CreateOperationRequest{Authentication: owner.auth, IdempotencyKey: key("recipient-detail-organization"), Name: "Recipient invitation detail", Slug: "recipient-invitation-detail", CorrelationID: "recipient-detail-setup"}, "127.0.0.1")
	if err != nil || created.Receipt.Outcome != identity.CommitOutcomeCommitted || created.OrganizationID == "" {
		t.Fatal("create recipient-detail organization through its native owner", err)
	}
	sent, err := invitations.Send(ctx, organization.InvitationSendOperationRequest{Authentication: owner.auth, IdempotencyKey: key("recipient-detail-invitation"), OrganizationID: created.OrganizationID, OrganizationVersion: 1, RecipientUserID: recipient.user, RecipientIdentifierID: recipient.identifier, CorrelationID: "recipient-detail-setup"}, "127.0.0.1")
	if err != nil || sent.Receipt.Outcome != identity.CommitOutcomeCommitted || sent.InvitationID == "" {
		t.Fatal("send recipient-detail invitation through its native owner", err)
	}
	manager, err := invitations.Get(ctx, organization.InvitationReadRequest{Authentication: owner.auth, OrganizationID: created.OrganizationID, ID: sent.InvitationID, CorrelationID: "recipient-detail-expected"})
	if err != nil || manager.Invitation.Status != organization.InvitationPending || manager.Invitation.Version != 1 || manager.Invitation.RecipientUserID != recipient.user {
		t.Fatal("read original pending invitation from the independent manager view", err)
	}
	want := organizationhttp.InvitationReadResponse{Invitation: organizationhttp.InvitationView{
		ID: sent.InvitationID, OrganizationID: created.OrganizationID,
		Role: organization.RoleMember, Status: "pending", Version: 1,
		ExpiresAt: manager.Invitation.ExpiresAt.UTC(),
	}}
	call := func(human organizationTestHuman, path string) (int, []byte) {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, base+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Authorization", "Bearer "+human.auth.Bearer.Token())
		response, err := client.Do(request)
		if err != nil {
			t.Fatal("loopback recipient detail request", err)
		}
		payload, readErr := io.ReadAll(io.LimitReader(response.Body, 4097))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(payload) > 4096 || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("Set-Cookie") != "" {
			t.Fatal("recipient detail response was unbounded, mutable or renewed custody")
		}
		return response.StatusCode, payload
	}
	assertDetail := func(human organizationTestHuman, path string) {
		t.Helper()
		code, payload := call(human, path)
		decoder := json.NewDecoder(bytes.NewReader(payload))
		decoder.DisallowUnknownFields()
		var got organizationhttp.InvitationReadResponse
		if code != http.StatusOK || decoder.Decode(&got) != nil || decoder.Decode(new(any)) != io.EOF || got != want {
			t.Fatalf("exact safe invitation metadata: status %d", code)
		}
	}
	assertDenied := func(human organizationTestHuman, path string) {
		t.Helper()
		code, payload := call(human, path)
		var denial map[string]string
		if code != http.StatusForbidden || json.Unmarshal(payload, &denial) != nil || len(denial) != 1 || denial["error"] != "forbidden" {
			t.Fatalf("independent invitation view did not preserve denial: status %d", code)
		}
	}
	recipientPath := "/v1/organization/invitation/get?view=recipient&invitationID=" + url.QueryEscape(string(sent.InvitationID))
	managerPath := "/v1/organization/invitation/get?organizationID=" + url.QueryEscape(string(created.OrganizationID)) + "&invitationID=" + url.QueryEscape(string(sent.InvitationID))
	assertDetail(recipient, recipientPath)
	assertDetail(owner, managerPath)
	// The owner is not this invitation's recipient. A denied recipient read
	// must not fall back to the manager read that legitimately succeeds above.
	assertDenied(owner, recipientPath)
	assertDenied(recipient, managerPath)
}
