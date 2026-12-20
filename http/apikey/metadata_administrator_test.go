package apikeyhttp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	identityhttp "github.com/faustbrian/go-identity/http"
)

// Transport-only mapping; native policy and actual owner status are tested by
// TestGenuineAdministratorMetadataSeparatesActorAndTarget against PostgreSQL.
type administratorWireOwner struct {
	*metadataWireOwner
	getForUser  apikey.AdministrativeGetRequest
	listForUser apikey.AdministrativeListRequest
}

func (o *administratorWireOwner) GetForUser(_ context.Context, r apikey.AdministrativeGetRequest) (apikey.GetResult, error) {
	o.getForUser, o.calls = r, o.calls+1
	return apikey.GetResult{Record: o.record}, o.err
}
func (o *administratorWireOwner) ListForUser(_ context.Context, r apikey.AdministrativeListRequest) (apikey.ListResult, error) {
	o.listForUser, o.calls = r, o.calls+1
	return apikey.ListResult{Records: []apikey.Record{o.record}}, o.err
}

func TestAdministratorMetadataWireRequiresExplicitTargetAndKeepsRealActor(t *testing.T) {
	for _, action := range []string{"get", "list"} {
		t.Run(action, func(t *testing.T) {
			f, base := metadataFixture(t)
			target, _ := apikey.NewOwner(apikey.OwnerSpec{TenantID: "tenant-a", Kind: apikey.OwnerUser, UserID: "target-user", Version: 1})
			base.record.Owner = target
			owner := &administratorWireOwner{metadataWireOwner: base}
			feature, err := NewAdministrativeMetadataFeature(AdministrativeMetadataFeatureConfig{Config: f.config.Config, Metadata: owner, Get: true, List: true})
			if err != nil {
				t.Fatal(err)
			}
			h, err := identityhttp.NewSelectedHandler(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
			if err != nil {
				t.Fatal(err)
			}
			request := metadataRequest(f, action)
			request.URL.RawQuery += "&userID=target-user"
			request.RequestURI = request.URL.RequestURI()
			w := httptest.NewRecorder()
			h.ServeHTTP(w, request)
			if w.Code != 200 || owner.calls != 1 {
				t.Fatal("administrator metadata route did not reach exact port", w.Code)
			}
			if action == "get" && (owner.getForUser.UserID != identity.UserID("target-user") || owner.getForUser.Authentication.Bearer.Token() != f.token) {
				t.Fatal("get replaced real administrator with target")
			}
			if action == "list" && owner.listForUser.UserID != identity.UserID("target-user") {
				t.Fatal("list lost explicit target")
			}
			for _, suffix := range []string{"", "&userID=", "&userID=target-user&organizationID=org-a", "&userID=target-user&userID=other"} {
				bad := metadataRequest(f, action)
				bad.URL.RawQuery += suffix
				bad.RequestURI = bad.URL.RequestURI()
				out := httptest.NewRecorder()
				h.ServeHTTP(out, bad)
				if out.Code != 400 || owner.calls != 1 {
					t.Fatal("ambiguous administrator target reached owner", out.Code)
				}
			}
			base.record.Owner, _ = apikey.NewOwner(apikey.OwnerSpec{TenantID: "tenant-a", Kind: apikey.OwnerUser, UserID: "user-a", Version: 1})
			out := httptest.NewRecorder()
			h.ServeHTTP(out, request)
			if out.Code != http.StatusServiceUnavailable {
				t.Fatal("native record for wrong target crossed projection", out.Code)
			}
		})
	}
}
