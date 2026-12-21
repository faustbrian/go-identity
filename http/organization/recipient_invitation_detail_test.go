package organizationhttp_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	organization "github.com/faustbrian/go-organization"
)

// This synthetic port proves transport selection and response projection only.
// The published native GetMine owner separately proves recipient authority.
type recipientInvitationDetail struct {
	request organization.InvitationGetMineRequest
	result  organization.Invitation
	err     error
	calls   int
}

var _ organizationhttp.RecipientInvitationDetailReader = (*organization.InvitationService)(nil)

func (p *recipientInvitationDetail) GetMine(_ context.Context, r organization.InvitationGetMineRequest) (organization.Invitation, error) {
	p.request = r
	p.calls++
	return p.result, p.err
}

func recipientInvitationFeature(t *testing.T, f *fixture, owner *invitationReader, recipient organizationhttp.RecipientInvitationDetailReader) identityhttp.Feature {
	t.Helper()
	f.c.Service, f.c.AdminRate, f.c.Invitations = nil, nil, owner
	f.c.RecipientInvitationDetails = recipient
	feature, err := organizationhttp.NewFeature(organizationhttp.FeatureConfig{Config: f.c, InvitationGet: true})
	if err != nil {
		t.Fatal(err)
	}
	return feature
}

func TestRecipientInvitationDetailUsesExplicitViewAndSafeResponse(t *testing.T) {
	f := newFixture(t)
	owner := new(invitationReader)
	recipient := &recipientInvitationDetail{result: owner.invitation()}
	feature := recipientInvitationFeature(t, f, owner, recipient)
	h, doc, err := identityhttp.NewDocumentedHandler(t.Context(), identityhttp.DocumentConfig{Title: "Recipient invitation detail", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	r := request(f, "/v1/organization/invitation/get?view=recipient&invitationID=invitation-a", "", false)
	w := serve(t, h, r)
	var got organizationhttp.InvitationReadResponse
	want := organizationhttp.InvitationReadResponse{Invitation: organizationhttp.InvitationView{ID: "invitation-a", OrganizationID: "organization-a", Role: organization.RoleMember, Status: "pending", Version: 1, ExpiresAt: recipient.result.ExpiresAt}}
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &got) != nil || got != want {
		t.Fatalf("recipient safe detail response: status %d", w.Code)
	}
	if recipient.calls != 1 || owner.calls != 0 || recipient.request.ID != "invitation-a" || recipient.request.Authentication.TenantID != "tenant-a" || recipient.request.Authentication.Bearer.Token() != f.wire || recipient.request.CorrelationID == "" {
		t.Fatal("explicit recipient detail did not retain the selected native request")
	}
	assertWireResponse(t, doc.JSON(), r, w)

	// Omitting the new selector must still call the original manager owner.
	r = request(f, "/v1/organization/invitation/get?organizationID=organization-a&invitationID=invitation-a", "", false)
	w = serve(t, h, r)
	if w.Code != http.StatusOK || owner.calls != 1 || recipient.calls != 1 || owner.get.OrganizationID != "organization-a" || owner.get.ID != "invitation-a" {
		t.Fatalf("manager default changed: status %d", w.Code)
	}
	assertWireResponse(t, doc.JSON(), r, w)
}

func TestRecipientInvitationDetailRequiresSelectedOwner(t *testing.T) {
	for _, typedNil := range []bool{false, true} {
		f := newFixture(t)
		owner := new(invitationReader)
		var recipient organizationhttp.RecipientInvitationDetailReader
		if typedNil {
			var absent *recipientInvitationDetail
			recipient = absent
		}
		feature := recipientInvitationFeature(t, f, owner, recipient)
		h := listHandler(t, feature)
		w := serve(t, h, request(f, "/v1/organization/invitation/get?view=recipient&invitationID=invitation-a", "", false))
		if w.Code != http.StatusBadRequest || owner.calls != 0 {
			t.Fatalf("unselected recipient detail became manager read: status %d", w.Code)
		}
	}
}

func TestRecipientInvitationDetailRejectsAmbiguousQueryViews(t *testing.T) {
	for _, query := range []string{
		"view=recipient&invitationID=invitation-a&organizationID=organization-a",
		"view=recipient&invitationID=invitation-a&organizationID=",
		"view=recipient",
		"view=recipient&invitationID=",
		"view=manager&organizationID=organization-a&invitationID=invitation-a",
		"view=&organizationID=organization-a&invitationID=invitation-a",
	} {
		t.Run(query, func(t *testing.T) {
			f := newFixture(t)
			owner := new(invitationReader)
			recipient := &recipientInvitationDetail{result: owner.invitation()}
			feature := recipientInvitationFeature(t, f, owner, recipient)
			w := serve(t, listHandler(t, feature), request(f, "/v1/organization/invitation/get?"+query, "", false))
			if w.Code != http.StatusBadRequest || owner.calls != 0 || recipient.calls != 0 {
				t.Fatalf("ambiguous query selected a view: status %d", w.Code)
			}
		})
	}
}

func TestRecipientInvitationDetailPreservesNativeFailureWithoutFallback(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		code int
	}{
		{"forbidden", organization.ErrForbidden, http.StatusForbidden},
		{"unavailable", organization.ErrUnavailable, http.StatusServiceUnavailable},
		{"invalid", organization.ErrInvalidInput, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			owner := new(invitationReader)
			recipient := &recipientInvitationDetail{result: owner.invitation(), err: tc.err}
			feature := recipientInvitationFeature(t, f, owner, recipient)
			w := serve(t, listHandler(t, feature), request(f, "/v1/organization/invitation/get?view=recipient&invitationID=invitation-a", "", false))
			if w.Code != tc.code || recipient.calls != 1 || owner.calls != 0 || strings.Contains(w.Body.String(), `"invitation"`) {
				t.Fatalf("recipient failure changed or fell back: status %d", w.Code)
			}
		})
	}

	f := newFixture(t)
	owner := &invitationReader{err: organization.ErrForbidden}
	recipient := &recipientInvitationDetail{result: owner.invitation()}
	feature := recipientInvitationFeature(t, f, owner, recipient)
	w := serve(t, listHandler(t, feature), request(f, "/v1/organization/invitation/get?organizationID=organization-a&invitationID=invitation-a", "", false))
	if w.Code != http.StatusForbidden || owner.calls != 1 || recipient.calls != 0 {
		t.Fatalf("manager failure fell back to recipient: status %d", w.Code)
	}
}

func TestRecipientInvitationDetailRequiresExactReturnedID(t *testing.T) {
	f := newFixture(t)
	owner := new(invitationReader)
	recipient := &recipientInvitationDetail{result: owner.invitation()}
	recipient.result.ID = "invitation-b"
	feature := recipientInvitationFeature(t, f, owner, recipient)
	w := serve(t, listHandler(t, feature), request(f, "/v1/organization/invitation/get?view=recipient&invitationID=invitation-a", "", false))
	if w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), `"invitation"`) {
		t.Fatalf("different recipient detail returned: status %d", w.Code)
	}
}

func TestRecipientInvitationDetailWireIsSelectedOnCanonicalGetOnly(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		f := newFixture(t)
		owner := new(invitationReader)
		var recipient organizationhttp.RecipientInvitationDetailReader
		if enabled {
			recipient = &recipientInvitationDetail{result: owner.invitation()}
		}
		feature := recipientInvitationFeature(t, f, owner, recipient)
		_, doc, err := identityhttp.NewDocumentedHandler(t.Context(), identityhttp.DocumentConfig{Title: "Invitation views", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
		if err != nil {
			t.Fatal(err)
		}
		var wire struct {
			Paths map[string]map[string]struct {
				OperationID string `json:"operationId"`
				Parameters  []struct {
					Name     string `json:"name"`
					Required bool   `json:"required"`
				} `json:"parameters"`
			} `json:"paths"`
		}
		if json.Unmarshal(doc.JSON(), &wire) != nil || len(wire.Paths) != 1 {
			t.Fatal("recipient view introduced another route")
		}
		get := wire.Paths["/v1/organization/invitation/get"]["get"]
		if get.OperationID != "identity.organization.invitation.get" {
			t.Fatal("recipient view changed the operation owner")
		}
		parameters := make(map[string]bool)
		for _, parameter := range get.Parameters {
			parameters[parameter.Name] = parameter.Required
		}
		_, viewSelected := parameters["view"]
		organizationRequired, organizationPresent := parameters["organizationID"]
		if viewSelected != enabled || !organizationPresent || organizationRequired != !enabled || !parameters["invitationID"] {
			t.Fatal("wire did not retain the selected view and conditional organization query")
		}
	}
}

func TestRecipientInvitationDetailPortDoesNotSelectGetImplicitly(t *testing.T) {
	f := newFixture(t)
	owner := new(invitationReader)
	recipient := &recipientInvitationDetail{result: owner.invitation()}
	f.c.Service, f.c.AdminRate, f.c.Invitations = nil, nil, owner
	f.c.RecipientInvitationDetails = recipient
	feature, err := organizationhttp.NewFeature(organizationhttp.FeatureConfig{Config: f.c, InvitationListMine: true})
	if err != nil {
		t.Fatal(err)
	}
	h, doc, err := identityhttp.NewDocumentedHandler(t.Context(), identityhttp.DocumentConfig{Title: "Invitation list only", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	w := serve(t, h, request(f, "/v1/organization/invitation/get?view=recipient&invitationID=invitation-a", "", false))
	if w.Code != http.StatusNotFound || recipient.calls != 0 || owner.calls != 0 || strings.Contains(string(doc.JSON()), `"name":"view"`) || strings.Contains(string(doc.JSON()), `"/v1/organization/invitation/get"`) {
		t.Fatal("supplying recipient port selected the omitted get operation")
	}
}
