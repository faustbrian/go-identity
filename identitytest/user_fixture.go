package identitytest

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"reflect"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	identity "github.com/faustbrian/go-identity"
)

// UserFixtureOptions overrides the synthetic user data defaults. Empty Name
// selects a default name; a supplied name must be valid UTF-8, no more than
// 4096 bytes, unpadded and free of control characters. Empty EmailLocalPart
// selects a fresh local part. An explicit local part must consist of 1–64
// lowercase ASCII letters, digits or internal hyphens; it is used verbatim.
// The domain is always example.invalid. Supply synthetic values only.
type UserFixtureOptions struct {
	Name           string
	EmailLocalPart string
}

// UserFixtureData contains only a synthetic display name and email address.
// It identifies test input, not a created account, verified email or authority.
type UserFixtureData struct {
	Name  string
	Email string
}

// NewUserFixtureData constructs ordinary synthetic user fields for an owning
// test. Each automatically generated local part has an independent random
// suffix, so parallel tests need no shared counter or namespace. Supplying an
// explicit local part makes the data reproducible; the caller owns its
// uniqueness within the fixture. The helper allocates no external resources,
// does not contact the runtime and does not replace native validation. The
// disposable fixture's existing lifecycle owner is responsible for any records
// subsequently created using these values.
func NewUserFixtureData(owner testing.TB, options UserFixtureOptions) (UserFixtureData, error) {
	if !testing.Testing() || owner == nil || (reflect.ValueOf(owner).Kind() == reflect.Pointer && reflect.ValueOf(owner).IsNil()) {
		return UserFixtureData{}, identity.InvalidInputError{Field: "owner"}
	}
	owner.Helper()
	name := options.Name
	if name == "" {
		name = "Identity test user"
	}
	// The native identity AttributeString scalar has a 4096-byte ceiling.
	if len(name) > 4096 || !utf8.ValidString(name) || strings.TrimSpace(name) != name || strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return UserFixtureData{}, identity.InvalidInputError{Field: "user_fixture_name"}
	}
	localPart := options.EmailLocalPart
	if localPart == "" {
		var nonce [12]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			return UserFixtureData{}, errors.New("identitytest: user fixture email generation failed")
		}
		localPart = "identitytest-user-" + hex.EncodeToString(nonce[:])
	} else if !validUserFixtureLocalPart(localPart) {
		return UserFixtureData{}, identity.InvalidInputError{Field: "user_fixture_email_local_part"}
	}
	return UserFixtureData{Name: name, Email: localPart + "@example.invalid"}, nil
}

func validUserFixtureLocalPart(localPart string) bool {
	if len(localPart) < 1 || len(localPart) > 64 || localPart[0] == '-' || localPart[len(localPart)-1] == '-' {
		return false
	}
	for i := range len(localPart) {
		c := localPart[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}
