package identitytest

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// OrganizationMemberAddRequest selects one exact-version membership admission.
// It uses OrganizationCreateRequest's verified loopback TLS and original session
// bearer. OrganizationID and UserID are original native IDs, not normalized.
// Role is exactly owner, administrator or member. OrganizationVersion is the
// current positive, incrementable organization version. MemberVersion is zero
// for a first admission, or the original incrementable membership version for
// readmission. Obtain versions from native responses, and preserve the original
// intent and RequestKey together for any caller-initiated retry. The server
// verifies current authentication, membership, policy and expected versions.
type OrganizationMemberAddRequest struct {
	Client              *http.Client
	Origin              string
	Bearer              string
	OrganizationID      string
	UserID              string
	Role                string
	RequestKey          string
	OrganizationVersion uint64
	MemberVersion       uint64
}

// Format omits the original bearer, request key and fixture data.
func (OrganizationMemberAddRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.OrganizationMemberAddRequest([REDACTED])")
}

// MarshalJSON denies implicit serialization of the membership request.
func (OrganizationMemberAddRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "organization_member_add_serialization"}
}

// MarshalText denies implicit textual export of the membership request.
func (OrganizationMemberAddRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "organization_member_add_serialization"}
}

// IdentitytestOrganizationMemberAdd sends one keyed POST to Reference's public
// /v1/organization/member/add route with only the original bearer authority and
// the five native membership fields. It is unavailable outside tests. It returns
// the original response body unread, including native conflicts and denials.
// A nil error reports transport success, not committed membership or access.
// The caller must close the body, interpret the native result and avoid logging
// the returned Request. It shares organization creation's cleanup, deadlines,
// independent parallel IO and no-cookie/no-redirect/no-retry behavior. Shared
// records, request-key coordination and created resources remain caller-owned.
func IdentitytestOrganizationMemberAdd(owner testing.TB, ctx context.Context, req OrganizationMemberAddRequest) (*http.Response, error) {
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
	invalid := identity.InvalidInputError{Field: "organization_member_add"}
	if req.Client == nil || !validOrganizationUpdateID(req.OrganizationID) || !validOrganizationUpdateID(req.UserID) {
		return nil, invalid
	}
	// Retain go-organization AddMemberOperationRequest's incrementable versions,
	// including zero for a target without a prior membership.
	if req.OrganizationVersion == 0 || req.OrganizationVersion == ^uint64(0) || req.MemberVersion == ^uint64(0) {
		return nil, invalid
	}
	if req.Role != "owner" && req.Role != "administrator" && req.Role != "member" {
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
		OrganizationID      string `json:"organizationID"`
		UserID              string `json:"userID"`
		Role                string `json:"role"`
		OrganizationVersion uint64 `json:"organizationVersion"`
		MemberVersion       uint64 `json:"memberVersion"`
	}{
		OrganizationID: req.OrganizationID, UserID: req.UserID, Role: req.Role,
		OrganizationVersion: req.OrganizationVersion, MemberVersion: req.MemberVersion,
	})
	if err != nil || len(body) > maximumPasswordLoginBytes {
		return nil, invalid
	}
	return sendKeyedBearerPOST(owner, ctx, req.Client, origin, transport, req.Bearer, req.RequestKey, "/v1/organization/member/add", body)
}
