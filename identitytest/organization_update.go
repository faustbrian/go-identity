package identitytest

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"testing"
	"unicode/utf8"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// OrganizationUpdateRequest selects the exact existing organization version
// and replacement name and slug. It uses OrganizationCreateRequest's verified
// loopback TLS and original session bearer. Obtain the ID and version from the
// real create or read response, and keep the original intent and RequestKey
// together for any caller-initiated retry. The server verifies current access.
type OrganizationUpdateRequest struct {
	Client              *http.Client
	Origin              string
	Bearer              string
	OrganizationID      string
	OrganizationVersion uint64
	Name                string
	Slug                string
	RequestKey          string
}

// Format omits the original bearer, request key and fixture data.
func (OrganizationUpdateRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.OrganizationUpdateRequest([REDACTED])")
}

// MarshalJSON denies implicit serialization of the update request.
func (OrganizationUpdateRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "organization_update_serialization"}
}

// MarshalText denies implicit textual export of the update request.
func (OrganizationUpdateRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "organization_update_serialization"}
}

// IdentitytestOrganizationUpdate sends one versioned POST to Reference's
// public organization update route. It returns the original response body
// unread, including native conflicts. A nil error reports transport success,
// not a committed update. The caller must close the body, interpret the native
// result and avoid logging the returned Request. It shares organization
// creation's cleanup, deadlines and no-redirect/no-retry behavior.
func IdentitytestOrganizationUpdate(owner testing.TB, ctx context.Context, req OrganizationUpdateRequest) (*http.Response, error) {
	if !testing.Testing() || owner == nil || (reflect.ValueOf(owner).Kind() == reflect.Pointer && reflect.ValueOf(owner).IsNil()) {
		return nil, identity.InvalidInputError{Field: "owner"}
	}
	owner.Helper()
	if ctx == nil {
		return nil, identity.InvalidInputError{Field: "context"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	invalid := identity.InvalidInputError{Field: "organization_update"}
	if req.Client == nil || !validOrganizationUpdateID(req.OrganizationID) || req.OrganizationVersion == 0 || req.OrganizationVersion == ^uint64(0) ||
		!validOrganizationCreateFields(req.Name, req.Slug) {
		return nil, invalid
	}
	if _, err := session.ParseToken(req.Bearer); err != nil {
		return nil, invalid
	}
	if _, err := identity.NewIdempotencyKey([]byte(req.RequestKey)); err != nil {
		return nil, invalid
	}
	origin, transport, err := validateVerifiedLoopbackClient(req.Client, req.Origin)
	if err != nil {
		return nil, invalid
	}
	body, err := json.Marshal(struct {
		ID      string `json:"organizationID"`
		Version uint64 `json:"organizationVersion"`
		Name    string `json:"name"`
		Slug    string `json:"slug"`
	}{ID: req.OrganizationID, Version: req.OrganizationVersion, Name: req.Name, Slug: req.Slug})
	if err != nil || len(body) > maximumPasswordLoginBytes {
		return nil, invalid
	}
	return sendKeyedBearerPOST(owner, ctx, req.Client, origin, transport, req.Bearer, req.RequestKey, "/v1/organization/update", body)
}

func validOrganizationUpdateID(id string) bool {
	// Retain the native bounded ID without normalizing custom fixture IDs.
	if id == "" || len(id) > 128 || !utf8.ValidString(id) {
		return false
	}
	for _, r := range id {
		if r <= ' ' || r == 127 {
			return false
		}
	}
	return true
}
