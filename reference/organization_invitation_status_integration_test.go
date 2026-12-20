//go:build integration

package reference_test

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"sort"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
	organization "github.com/faustbrian/go-organization"
)

func TestReferencePostgresOrganizationInvitationStatusList(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{organization: true, organizationInvitationStatuses: true, postgresBaseline: true})
}

func proveReferenceOrganizationInvitationStatuses(t *testing.T, ctx context.Context, features reference.FeatureSet, workers reference.WorkerSet, client *http.Client, base, origin string, messages <-chan string, cookies []*http.Cookie, csrf string) {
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
	created, err := organizations.Create(ctx, organization.CreateOperationRequest{Authentication: owner.auth, IdempotencyKey: key("reference-status-list-org"), Name: "Invitation status list", Slug: "invitation-status-list", CorrelationID: "invitation-status-list"}, "127.0.0.1")
	if err != nil || created.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("create organization through genuine Reference owner", err)
	}
	org := created.OrganizationID
	send := func(label string) organization.ID {
		t.Helper()
		out, err := invitations.Send(ctx, organization.InvitationSendOperationRequest{Authentication: owner.auth, IdempotencyKey: key("reference-status-" + label), OrganizationID: org, OrganizationVersion: 1, RecipientUserID: recipient.user, RecipientIdentifierID: recipient.identifier, CorrelationID: "invitation-status-list"}, "127.0.0.1")
		if err != nil || out.Receipt.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("send through actual invitation/delivery authority", err)
		}
		return out.InvitationID
	}
	pending := []organization.ID{send("pending-first"), send("pending-second")}
	cancelled, rejected := send("cancelled"), send("rejected")
	if out, err := invitations.Cancel(ctx, organization.InvitationCancelOperationRequest{Authentication: owner.auth, OrganizationID: org, InvitationID: cancelled, OrganizationVersion: 1, InvitationVersion: 1, CorrelationID: "status-cancel"}, "127.0.0.1"); err != nil || out.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("cancel actual invitation", err)
	}
	if out, err := invitations.Reject(ctx, organization.InvitationRejectOperationRequest{Authentication: recipient.auth, OrganizationID: org, InvitationID: rejected, OrganizationVersion: 1, InvitationVersion: 1, CorrelationID: "status-reject"}, "127.0.0.1"); err != nil || out.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("verified intended recipient rejects actual invitation", err)
	}
	sort.Slice(pending, func(i, j int) bool { return pending[i] < pending[j] })
	request := organization.InvitationReadRequest{Authentication: owner.auth, OrganizationID: org, Statuses: []organization.InvitationStatus{organization.InvitationPending}, Limit: 1, CorrelationID: "invitation-status-list"}
	first, err := invitations.List(ctx, request)
	if err != nil || len(first.Invitations) != 1 || first.Invitations[0].Invitation.ID != pending[0] || first.NextCursor == "" || first.NextCursor == pending[0] {
		t.Fatal("opt-in Reference status profile did not preserve a filtered continuation", err)
	}
	for _, variant := range []string{"filter", "no-filter", "tenant", "recipient"} {
		changed := request
		changed.Cursor = first.NextCursor
		switch variant {
		case "filter":
			changed.Statuses = []organization.InvitationStatus{organization.InvitationCancelled}
		case "no-filter":
			changed.Statuses = nil
		case "tenant":
			changed.Authentication.TenantID = "unconfigured-tenant"
		case "recipient":
			changed.Authentication = recipient.auth
			changed.Cursor = ""
		}
		out, err := invitations.List(ctx, changed)
		if err == nil || len(out.Invitations) != 0 || out.NextCursor != "" {
			t.Fatal("Reference list disclosed metadata across filter/current authority", variant)
		}
		if (variant == "filter" || variant == "no-filter") && !errors.Is(err, organization.ErrInvalidInput) {
			t.Fatal("filter continuation mismatch lost its typed denial", err)
		}
	}
	request.Cursor = first.NextCursor
	second, err := invitations.List(ctx, request)
	if err != nil || len(second.Invitations) != 1 || second.Invitations[0].Invitation.ID != pending[1] || second.NextCursor != "" {
		t.Fatal("same Reference filter did not resume exactly", err)
	}
	request.Cursor, request.Limit = "", 200
	request.Statuses = []organization.InvitationStatus{organization.InvitationRejected, organization.InvitationCancelled}
	terminal, err := invitations.List(ctx, request)
	if err != nil || len(terminal.Invitations) != 2 {
		t.Fatal("Reference combined terminal-state selection", err)
	}
	got := []organization.ID{terminal.Invitations[0].Invitation.ID, terminal.Invitations[1].Invitation.ID}
	want := []organization.ID{cancelled, rejected}
	sort.Slice(want, func(i, j int) bool { return want[i] < want[j] })
	if !reflect.DeepEqual(got, want) {
		t.Fatal("Reference terminal filter returned unrelated records")
	}
	request.Statuses, request.Limit = nil, 100
	legacy, err := invitations.List(ctx, request)
	if err != nil || len(legacy.Invitations) != 4 || legacy.NextCursor != "" {
		t.Fatal("legacy nil-filter Reference listing changed", err)
	}
}
