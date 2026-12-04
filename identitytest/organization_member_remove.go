package identitytest

import (
	"bytes"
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

// OrganizationMemberRemoveRequest selects one native exact-version membership
// removal. It uses OrganizationCreateRequest's verified loopback TLS and original
// session bearer. OrganizationID and UserID are original native IDs, not
// normalized. Both versions must be positive and leave room for a successor;
// obtain them from public reads. Preserve all four fields for a caller-initiated
// retry. Native removal is naturally repeatable, not keyed: no request key or
// command ID is accepted. A repeat can disclose only the original durable
// receipt under current authentication, authorization and membership policy.
type OrganizationMemberRemoveRequest struct {
	Client              *http.Client
	Origin              string
	Bearer              string
	OrganizationID      string
	UserID              string
	OrganizationVersion uint64
	MemberVersion       uint64
}

// Format omits the original bearer and fixture data.
func (OrganizationMemberRemoveRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.OrganizationMemberRemoveRequest([REDACTED])")
}

// MarshalJSON denies implicit serialization of the membership removal request.
func (OrganizationMemberRemoveRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "organization_member_remove_serialization"}
}

// MarshalText denies implicit textual export of the membership removal request.
func (OrganizationMemberRemoveRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "organization_member_remove_serialization"}
}

// IdentitytestOrganizationMemberRemove sends one POST to Reference's public
// /v1/organization/member/remove route with only the original bearer authority
// and four native exact-version fields. It is unavailable outside tests. It
// returns the original response body unread, including native conflicts and
// denials. A nil error reports transport success, not committed removal.
//
// The caller must close the body, interpret the native result and avoid logging
// the returned Request. It shares organization creation's cleanup, deadlines,
// independent parallel IO and no-cookie/no-redirect/no-retry behavior. Natural
// replay is caller-initiated with unchanged intent; the helper never interprets
// absent membership as success or manufactures a key, command or authority.
// Shared records and created server resources remain caller-owned.
func IdentitytestOrganizationMemberRemove(owner testing.TB, ctx context.Context, req OrganizationMemberRemoveRequest) (*http.Response, error) {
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
	invalid := identity.InvalidInputError{Field: "organization_member_remove"}
	if req.Client == nil || !validOrganizationUpdateID(req.OrganizationID) || !validOrganizationUpdateID(req.UserID) {
		return nil, invalid
	}
	// Retain go-organization RemoveMemberOperationRequest's two positive,
	// incrementable expected versions, unlike first-admission memberVersion=0.
	if req.OrganizationVersion == 0 || req.OrganizationVersion == ^uint64(0) || req.MemberVersion == 0 || req.MemberVersion == ^uint64(0) {
		return nil, invalid
	}
	if _, err := session.ParseToken(req.Bearer); err != nil {
		return nil, invalid
	}
	origin, transport, err := validateVerifiedLoopbackClient(req.Client, req.Origin)
	if err != nil {
		return nil, invalid
	}
	body, err := json.Marshal(struct {
		OrganizationID      string `json:"organizationID"`
		UserID              string `json:"userID"`
		OrganizationVersion uint64 `json:"organizationVersion"`
		MemberVersion       uint64 `json:"memberVersion"`
	}{
		OrganizationID: req.OrganizationID, UserID: req.UserID,
		OrganizationVersion: req.OrganizationVersion, MemberVersion: req.MemberVersion,
	})
	if err != nil || len(body) > maximumPasswordLoginBytes {
		return nil, invalid
	}
	ctx, cancel, client := newLoginClient(owner, ctx, req.Client, transport)
	client.Jar = nil
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, origin.String()+"/v1/organization/member/remove", bytes.NewReader(body))
	if err != nil {
		cancel()
		return nil, invalid
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+req.Bearer)
	// The native route forbids Idempotency-Key. Keep even naturally repeatable
	// requests out of net/http's automatic uncertain-body replay path.
	request.GetBody = nil
	response, err := client.Do(request)
	if err != nil {
		err = passwordLoginError(ctx)
		cancel()
		return nil, err
	}
	owner.Cleanup(func() { _ = response.Body.Close() })
	return response, nil
}
