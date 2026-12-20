package apikey_test

import (
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
)

func TestOrganizationCreationCarriesBoundedMetadataWithoutOwnerOverride(t *testing.T) {
	key, _ := identity.NewIdempotencyKey([]byte("org-create-metadata"))
	r := apikey.OrganizationCreateRequest{CreateRequest: apikey.CreateRequest{Authentication: apikey.Authentication{TenantID: "tenant-a", Bearer: auth.NewBearerCredential("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE")}, IdempotencyKey: key, Name: "automation", Permissions: []string{"invoice.read"}, ExpiresAt: time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC), Network: "192.0.2.1"}, OrganizationID: "org-a"}
	for _, value := range []map[string]string{{}, {"label": "organization automation"}} {
		metadata, err := apikey.NewMetadata(value)
		if err != nil {
			t.Fatal(err)
		}
		r.Metadata = &metadata
		if r.Validate() != nil {
			t.Fatal("bounded organization creation metadata rejected")
		}
		fields := r.Metadata.Fields()
		fields["label"] = "mutated"
		if r.Metadata.Fields()["label"] == "mutated" {
			t.Fatal("creation metadata retained a mutable view")
		}
	}
	r.OrganizationID = ""
	if r.Validate() == nil {
		t.Fatal("metadata bypassed exact organization target")
	}
}
