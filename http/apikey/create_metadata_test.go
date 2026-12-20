package apikeyhttp

import (
	"net/http/httptest"
	"strings"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func TestOrganizationCreationMetadataIsExplicitAndBoundedBeforeAuthority(t *testing.T) {
	for _, value := range []string{`{"label":"organization automation"}`, `{}`} {
		f := newFixture(t)
		o := &organizationWireOwner{}
		f.config.OrganizationOwned = true
		f.config.OrganizationCreator = o
		f.config.OrganizationCreateMetadata = true
		w := httptest.NewRecorder()
		fixtureHandler(t, f).ServeHTTP(w, f.request("create", `{"organizationID":"org-a","name":"key","permissions":["read"],"expiresAt":"2026-10-29T12:00:00Z","metadata":`+value+`}`))
		if o.calls != 1 || o.request.Metadata == nil || o.request.Metadata.Validate() != nil || o.request.OrganizationID != "org-a" || f.native.calls != 0 {
			t.Fatal("selected organization metadata did not reach exact native creation port", w.Code)
		}
	}
	for _, value := range []string{`null`, `[]`, `{"label":null}`, `{"label":{}}`, `{"invalid key":"value"}`, `{"label":"` + strings.Repeat("a", 257) + `"}`, `{"label":"first","label":"second"}`} {
		f := newFixture(t)
		o := &organizationWireOwner{}
		f.config.OrganizationOwned = true
		f.config.OrganizationCreator = o
		f.config.OrganizationCreateMetadata = true
		w := httptest.NewRecorder()
		fixtureHandler(t, f).ServeHTTP(w, f.request("create", `{"organizationID":"org-a","name":"key","permissions":[],"expiresAt":"2026-10-29T12:00:00Z","metadata":`+value+`}`))
		if w.Code != 400 || o.calls != 0 || f.native.calls != 0 || f.sessions.calls != 0 || f.rate.calls != 0 {
			t.Fatal("invalid creation metadata reached authority", w.Code)
		}
	}
	for _, selected := range []bool{false, true} {
		f := newFixture(t)
		f.config.OrganizationCreateMetadata = selected
		if selected {
			if _, err := NewFeature(f.config); err != identityhttp.ErrInvalidInput {
				t.Fatal("metadata selected without organization creation")
			}
			continue
		}
		f.config.OrganizationOwned = true
		f.config.OrganizationCreator = &organizationWireOwner{}
		w := httptest.NewRecorder()
		fixtureHandler(t, f).ServeHTTP(w, f.request("create", `{"organizationID":"org-a","name":"key","permissions":[],"expiresAt":"2026-10-29T12:00:00Z","metadata":{}}`))
		if w.Code != 400 || f.sessions.calls != 0 || f.rate.calls != 0 {
			t.Fatal("unselected creation metadata acquired authority", w.Code)
		}
	}
}

func TestOrganizationCreationMetadataRequiresCompleteSelectedBodyBudget(t *testing.T) {
	f := newFixture(t)
	f.config.OrganizationOwned = true
	f.config.OrganizationCreator = &organizationWireOwner{}
	f.config.OrganizationCreateMetadata = true
	// Five root members, all64 permissions and all16 metadata members.
	f.config.Network.Limits.MaximumFields = 84
	if _, err := NewFeature(f.config); err != identityhttp.ErrInvalidInput {
		t.Fatal("selected body budget cannot carry its bounded metadata/grant contract")
	}
	f.config.Network.Limits.MaximumFields = 85
	if _, err := NewFeature(f.config); err != nil {
		t.Fatal("complete selected body budget rejected", err)
	}
}
