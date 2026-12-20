package organizationhttp_test

import (
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	organization "github.com/faustbrian/go-organization"
)

func TestInvitationListStatusSelection(t *testing.T) {
	f, p, feature := ownerListFixture(t)
	h, doc, err := identityhttp.NewDocumentedHandler(t.Context(), identityhttp.DocumentConfig{Title: "Invitation status selection", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	first := new(invitationReader).invitation()
	second := first
	second.ID = "invitation-b"
	second.Status = organization.InvitationCancelled
	second.Version = 2
	// An opaque continuation belongs to the native owner, not to this
	// transport. Its framing need not be interpreted by the HTTP projection.
	continuation := organization.ID("invitation-status-v1: synthetic-position")
	p.page.Invitations = []organization.InvitationDelivery{{Invitation: first}}
	p.page.NextCursor = continuation
	path := "/v1/organization/invitation/list?organizationID=organization-a&limit=1&status=pending,cancelled"
	r := request(f, path, "", false)
	w := serve(t, h, r)
	var page organizationhttp.InvitationListResponse
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &page) != nil || len(page.Invitations) != 1 || page.Invitations[0].ID != first.ID || page.NextCursor != continuation {
		t.Fatalf("selected first page: status %d", w.Code)
	}
	if !slices.Equal(p.request.Statuses, []organization.InvitationStatus{organization.InvitationPending, organization.InvitationCancelled}) {
		t.Fatal("requested states did not reach the native list owner")
	}
	assertWireResponse(t, doc.JSON(), r, w)
	p.page.Invitations = []organization.InvitationDelivery{{Invitation: second}}
	p.page.NextCursor = ""
	r = request(f, path+"&cursor="+url.QueryEscape(string(continuation)), "", false)
	w = serve(t, h, r)
	page = organizationhttp.InvitationListResponse{}
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &page) != nil || len(page.Invitations) != 1 || page.Invitations[0].ID != second.ID || page.NextCursor != "" || p.request.Cursor != continuation {
		t.Fatalf("selected continuation page: status %d", w.Code)
	}
	assertWireResponse(t, doc.JSON(), r, w)

	p.page.Invitations = nil
	w = serve(t, h, request(f, "/v1/organization/invitation/list?organizationID=organization-a&limit=200&status=expired", "", false))
	if w.Code != http.StatusOK || p.request.Limit != 200 || !slices.Equal(p.request.Statuses, []organization.InvitationStatus{organization.InvitationExpired}) {
		t.Fatalf("selected catalog limit: status %d", w.Code)
	}
}

func TestInvitationListStatusSelectionDenial(t *testing.T) {
	f, p, feature := ownerListFixture(t)
	h := listHandler(t, feature)
	path := "/v1/organization/invitation/list?organizationID=organization-a&limit=1&status=pending"
	p.err = organization.ErrForbidden
	w := serve(t, h, request(f, path, "", false))
	if w.Code != http.StatusForbidden || p.calls != 1 || strings.Contains(w.Body.String(), "invitations") {
		t.Fatalf("native denial was not preserved: status %d", w.Code)
	}
}

func TestInvitationListSelectedPageWithholdsUnselectedRecord(t *testing.T) {
	f, p, feature := ownerListFixture(t)
	i := new(invitationReader).invitation()
	p.page.Invitations = []organization.InvitationDelivery{{Invitation: i}}
	w := serve(t, listHandler(t, feature), request(f, "/v1/organization/invitation/list?organizationID=organization-a&limit=1&status=cancelled", "", false))
	if w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), "invitations") {
		t.Fatalf("owner did not provide selected status: status %d", w.Code)
	}
}
