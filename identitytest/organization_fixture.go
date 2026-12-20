package identitytest

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

// OrganizationFixtureOptions overrides the synthetic organization data defaults.
// Empty Name selects a default name; empty Slug selects a fresh generated slug.
// Explicit values are preserved verbatim and must satisfy the organization
// create contract. The caller owns isolation when specifying an explicit slug.
type OrganizationFixtureOptions struct {
	Name string
	Slug string
}

// OrganizationFixtureData contains only synthetic name and slug values suitable
// for an OrganizationCreateRequest. It has no credentials, runtime or cleanup
// authority. Keep the same data and original request key for an exact retry.
type OrganizationFixtureData struct {
	Name string
	Slug string
}

// NewOrganizationFixtureData constructs valid synthetic organization fields for
// an owning test. Each automatically generated slug has an independent random
// suffix, so parallel tests need no shared counter or namespace. Supplying an
// explicit slug makes the data reproducible; it is not checked for uniqueness
// against a runtime. The helper allocates no external resources. The disposable
// fixture's existing lifecycle owner remains responsible for cleanup once the
// caller creates an organization through the public API.
func NewOrganizationFixtureData(owner testing.TB, options OrganizationFixtureOptions) (OrganizationFixtureData, error) {
	if !testing.Testing() || owner == nil || (reflect.ValueOf(owner).Kind() == reflect.Pointer && reflect.ValueOf(owner).IsNil()) {
		return OrganizationFixtureData{}, identity.InvalidInputError{Field: "owner"}
	}
	owner.Helper()
	name := options.Name
	if name == "" {
		name = "Identity test organization"
	}
	slug := options.Slug
	if slug == "" {
		var nonce [12]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			return OrganizationFixtureData{}, errors.New("identitytest: organization fixture slug generation failed")
		}
		slug = "identitytest-org-" + hex.EncodeToString(nonce[:])
	}
	if !validOrganizationCreateFields(name, slug) {
		return OrganizationFixtureData{}, identity.InvalidInputError{Field: "organization_fixture"}
	}
	return OrganizationFixtureData{Name: name, Slug: slug}, nil
}
