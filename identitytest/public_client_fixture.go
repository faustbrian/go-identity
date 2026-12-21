package identitytest

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	oauthserver "github.com/faustbrian/go-oauth-server"
)

// PublicClientFixtureOptions overrides synthetic public-client metadata. Empty
// fields select independent generated defaults. Name accepts 1–256 printable
// ASCII bytes, matching native ClientName metadata. ID and OwnerID use the native
// identifier contract: 1–128 ASCII letters, digits, hyphens, underscores or dots.
// Explicit values are preserved verbatim; the caller owns their uniqueness.
// Supply synthetic metadata only, never credentials or production identifiers.
type PublicClientFixtureOptions struct {
	Name    string
	ID      string
	OwnerID string
}

// PublicClientFixtureData is ordinary synthetic display metadata and a native
// non-secret client projection. It proves no registration, existence, ownership
// authority or issuance capability. Client owns its mutable slices; callers must
// not mutate the same returned projection concurrently.
type PublicClientFixtureData struct {
	Name   string
	Client oauthserver.Client
}

// NewPublicClientFixtureData constructs native-valid public metadata for an
// owning test. Generated name, client ID and platform owner each include a fresh
// suffix, so parallel tests need no shared counter. All URLs are inert reserved
// example.invalid metadata, not request targets. The fixed profile has version
// one, method none, identity:read scope and no additional client capabilities.
//
// This helper allocates no external resources, registers no cleanup, contacts no
// runtime and creates no client or authority. The disposable native fixture's
// existing lifecycle owner remains responsible for any later setup and cleanup.
// An invalid owner or override returns zero data and identity.InvalidInputError.
func NewPublicClientFixtureData(owner testing.TB, options PublicClientFixtureOptions) (PublicClientFixtureData, error) {
	if !testing.Testing() || owner == nil || (reflect.ValueOf(owner).Kind() == reflect.Pointer && reflect.ValueOf(owner).IsNil()) {
		return PublicClientFixtureData{}, identity.InvalidInputError{Field: "owner"}
	}
	owner.Helper()
	// go-oauth-server's RFC7591 ClientName is limited to 256 printable ASCII
	// bytes (ValidateDynamicRegisterRequest); this helper carries no token input.
	if options.Name != "" {
		if len(options.Name) > 256 {
			return PublicClientFixtureData{}, identity.InvalidInputError{Field: "public_client_fixture_name"}
		}
		for i := range len(options.Name) {
			if options.Name[i] < 0x20 || options.Name[i] > 0x7e {
				return PublicClientFixtureData{}, identity.InvalidInputError{Field: "public_client_fixture_name"}
			}
		}
	}
	var suffix string
	if options.Name == "" || options.ID == "" || options.OwnerID == "" {
		var nonce [12]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			return PublicClientFixtureData{}, errors.New("identitytest: public client fixture identifier generation failed")
		}
		suffix = hex.EncodeToString(nonce[:])
	}
	name, id, ownerID := options.Name, options.ID, options.OwnerID
	if name == "" {
		name = "Identity test public client " + suffix
	}
	if id == "" {
		id = "identitytest-client-" + suffix
	}
	if ownerID == "" {
		ownerID = "identitytest-platform-" + suffix
	}
	platformOwner, err := oauthserver.NewPlatformOwner(ownerID)
	if err != nil {
		return PublicClientFixtureData{}, identity.InvalidInputError{Field: "public_client_fixture_owner_id"}
	}
	client, err := oauthserver.ValidateClient(oauthserver.Client{
		ID: id, Owner: platformOwner, Version: 1,
		Public: true, AuthenticationMethod: "none",
		Redirects: []string{"https://client.example.invalid/callback"},
		Resource:  "https://resource.example.invalid",
		Scopes:    []string{"identity:read"},
	})
	if err != nil {
		return PublicClientFixtureData{}, identity.InvalidInputError{Field: "public_client_fixture_id"}
	}
	return PublicClientFixtureData{Name: name, Client: client}, nil
}
