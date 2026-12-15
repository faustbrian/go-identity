package identitytest

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// OrganizationTeamCreateRequest retains one original team creation intent.
// Client, Origin and Bearer use OrganizationCreateRequest's verified loopback
// TLS and original session-bearer profile; cookies and CSRF are not used.
// OrganizationID and TeamID are unchanged native bounded IDs, not generated or
// normalized. OrganizationVersion is the positive, incrementable native epoch.
// Name is 1..256 UTF-8 bytes without surrounding whitespace, ASCII controls or
// DEL. RequestKey is the original native idempotency key. Retain the same fields
// and key after uncertain IO; the native server owns current policy and quotas.
type OrganizationTeamCreateRequest struct {
	Client              *http.Client
	Origin              string
	Bearer              string
	OrganizationID      string
	TeamID              string
	OrganizationVersion uint64
	Name                string
	RequestKey          string
}

// Format withholds original bearer, key and fixture intent.
func (OrganizationTeamCreateRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.OrganizationTeamCreateRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed credentials and intent.
func (OrganizationTeamCreateRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "organization_team_create_serialization"}
}

// MarshalText denies implicit textual export of borrowed credentials and intent.
func (OrganizationTeamCreateRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "organization_team_create_serialization"}
}

// OrganizationTeamUpdateRequest retains an exact-version team rename.
// It uses OrganizationTeamCreateRequest's client, bearer, ID, name and key
// contract. Obtain both positive, incrementable versions from native public
// results. Keep the same versions, name and RequestKey for an explicit retry;
// the helper never reads or substitutes newer versions or creates authority.
type OrganizationTeamUpdateRequest struct {
	Client              *http.Client
	Origin              string
	Bearer              string
	OrganizationID      string
	TeamID              string
	OrganizationVersion uint64
	TeamVersion         uint64
	Name                string
	RequestKey          string
}

// Format withholds original bearer, key and fixture intent.
func (OrganizationTeamUpdateRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.OrganizationTeamUpdateRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed credentials and intent.
func (OrganizationTeamUpdateRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "organization_team_update_serialization"}
}

// MarshalText denies implicit textual export of borrowed credentials and intent.
func (OrganizationTeamUpdateRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "organization_team_update_serialization"}
}

// OrganizationTeamDeleteRequest retains one exact-version terminal deletion.
// It uses OrganizationTeamCreateRequest's verified loopback client and original
// bearer/IDs. Both expected versions must be positive and incrementable. The
// native operation is naturally repeatable and accepts no key: retain the same
// intent for an explicit repeat. Missing state alone never establishes success,
// and native current authority remains required to recover original history.
type OrganizationTeamDeleteRequest struct {
	Client              *http.Client
	Origin              string
	Bearer              string
	OrganizationID      string
	TeamID              string
	OrganizationVersion uint64
	TeamVersion         uint64
}

// Format withholds original bearer and fixture intent.
func (OrganizationTeamDeleteRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.OrganizationTeamDeleteRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed credentials and intent.
func (OrganizationTeamDeleteRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "organization_team_delete_serialization"}
}

// MarshalText denies implicit textual export of borrowed credentials and intent.
func (OrganizationTeamDeleteRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "organization_team_delete_serialization"}
}

// IdentitytestOrganizationTeamCreate sends one original-key POST to Reference's
// /v1/organization/team/create route. It returns the original response unread,
// including native denial, conflict and uncertain outcomes. Nil error means
// transport success, not a committed creation. The caller must interpret and
// promptly close the body, and must not log the response: its Request retains
// bearer and key custody. Created server resources remain caller-owned.
//
// Like organization creation, this is test-only, never accesses cookies,
// follows redirects, retries or creates credentials, and clones transport
// configuration without mutating it. Do not mutate that configuration while
// IO is in flight. Parallel calls own independent IO; callers coordinate shared
// records/keys. Earlier context/client deadlines win over the eight-second
// bound, including body reads. Test cleanup closes the body, cancels remaining
// IO and closes only owned idle connections. Errors never contain IO details.
func IdentitytestOrganizationTeamCreate(owner testing.TB, ctx context.Context, req OrganizationTeamCreateRequest) (*http.Response, error) {
	origin, transport, err := validateOrganizationTeamMutation(owner, ctx, req.Client, req.Origin, req.Bearer, req.OrganizationID, req.TeamID, req.OrganizationVersion)
	if err != nil {
		return nil, err
	}
	invalid := identity.InvalidInputError{Field: "organization_team_create"}
	if !validOrganizationTeamName(req.Name) {
		return nil, invalid
	}
	if _, err := identity.NewIdempotencyKey([]byte(req.RequestKey)); err != nil {
		return nil, invalid
	}
	body, err := json.Marshal(struct {
		OrganizationID      string `json:"organizationID"`
		TeamID              string `json:"teamID"`
		OrganizationVersion uint64 `json:"organizationVersion"`
		Name                string `json:"name"`
	}{req.OrganizationID, req.TeamID, req.OrganizationVersion, req.Name})
	if err != nil || len(body) > maximumPasswordLoginBytes {
		return nil, invalid
	}
	return sendKeyedBearerPOST(owner, ctx, req.Client, origin, transport, req.Bearer, req.RequestKey, "/v1/organization/team/create", body)
}

// IdentitytestOrganizationTeamUpdate sends one original-key POST to Reference's
// /v1/organization/team/update with the exact native organization/team versions
// and replacement name. It shares IdentitytestOrganizationTeamCreate's response
// ownership, deadlines, isolated parallel IO, cleanup and no-retry behavior.
// Native conflicts are returned unchanged; no version reconciliation occurs.
func IdentitytestOrganizationTeamUpdate(owner testing.TB, ctx context.Context, req OrganizationTeamUpdateRequest) (*http.Response, error) {
	origin, transport, err := validateOrganizationTeamMutation(owner, ctx, req.Client, req.Origin, req.Bearer, req.OrganizationID, req.TeamID, req.OrganizationVersion)
	if err != nil {
		return nil, err
	}
	invalid := identity.InvalidInputError{Field: "organization_team_update"}
	if !validOrganizationTeamVersion(req.TeamVersion) || !validOrganizationTeamName(req.Name) {
		return nil, invalid
	}
	if _, err := identity.NewIdempotencyKey([]byte(req.RequestKey)); err != nil {
		return nil, invalid
	}
	body, err := json.Marshal(struct {
		OrganizationID      string `json:"organizationID"`
		TeamID              string `json:"teamID"`
		OrganizationVersion uint64 `json:"organizationVersion"`
		TeamVersion         uint64 `json:"teamVersion"`
		Name                string `json:"name"`
	}{req.OrganizationID, req.TeamID, req.OrganizationVersion, req.TeamVersion, req.Name})
	if err != nil || len(body) > maximumPasswordLoginBytes {
		return nil, invalid
	}
	return sendKeyedBearerPOST(owner, ctx, req.Client, origin, transport, req.Bearer, req.RequestKey, "/v1/organization/team/update", body)
}

// IdentitytestOrganizationTeamDelete sends one unkeyed POST to Reference's
// /v1/organization/team/delete with only the exact organization/team IDs and
// versions. It shares IdentitytestOrganizationTeamCreate's native response
// ownership, deadlines, parallel IO and cleanup. An explicit repeat preserves
// native terminal-deletion history; the helper never converts absence to success
// or introduces a command/key, automatic retry, read or alternate authority.
func IdentitytestOrganizationTeamDelete(owner testing.TB, ctx context.Context, req OrganizationTeamDeleteRequest) (*http.Response, error) {
	origin, transport, err := validateOrganizationTeamMutation(owner, ctx, req.Client, req.Origin, req.Bearer, req.OrganizationID, req.TeamID, req.OrganizationVersion)
	if err != nil {
		return nil, err
	}
	invalid := identity.InvalidInputError{Field: "organization_team_delete"}
	if !validOrganizationTeamVersion(req.TeamVersion) {
		return nil, invalid
	}
	body, err := json.Marshal(struct {
		OrganizationID      string `json:"organizationID"`
		TeamID              string `json:"teamID"`
		OrganizationVersion uint64 `json:"organizationVersion"`
		TeamVersion         uint64 `json:"teamVersion"`
	}{req.OrganizationID, req.TeamID, req.OrganizationVersion, req.TeamVersion})
	if err != nil || len(body) > maximumPasswordLoginBytes {
		return nil, invalid
	}
	ctx, cancel, client := newLoginClient(owner, ctx, req.Client, transport)
	client.Jar = nil
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, origin.String()+"/v1/organization/team/delete", bytes.NewReader(body))
	if err != nil {
		cancel()
		return nil, invalid
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+req.Bearer)
	// The native delete decoder forbids Idempotency-Key. Natural repeatability
	// also must not permit net/http to replay an uncertain sent body.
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

func validateOrganizationTeamMutation(owner testing.TB, ctx context.Context, client *http.Client, origin, bearer, orgID, teamID string, orgVersion uint64) (*url.URL, *http.Transport, error) {
	if !testing.Testing() || owner == nil || (reflect.ValueOf(owner).Kind() == reflect.Pointer && reflect.ValueOf(owner).IsNil()) {
		return nil, nil, identity.InvalidInputError{Field: "owner"}
	}
	owner.Helper()
	if ctx == nil {
		return nil, nil, identity.InvalidInputError{Field: "context"}
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	invalid := identity.InvalidInputError{Field: "organization_team_mutation"}
	if !validOrganizationUpdateID(orgID) || !validOrganizationUpdateID(teamID) || !validOrganizationTeamVersion(orgVersion) {
		return nil, nil, invalid
	}
	if _, err := session.ParseToken(bearer); err != nil {
		return nil, nil, invalid
	}
	parsedOrigin, transport, err := validateVerifiedLoopbackClient(client, origin)
	if err != nil {
		return nil, nil, invalid
	}
	return parsedOrigin, transport, nil
}

func validOrganizationTeamVersion(version uint64) bool {
	// Native CreateTeam/UpdateTeam/DeleteTeam operation validation requires
	// incrementable epochs, including terminal deletion's organization epoch.
	return version != 0 && version != ^uint64(0)
}

func validOrganizationTeamName(name string) bool {
	// Match go-organization's team mutation boundedText name contract without
	// introducing a production organization dependency into this toolkit.
	if len(name) < 1 || len(name) > 256 || !utf8.ValidString(name) || strings.TrimSpace(name) != name {
		return false
	}
	for _, r := range name {
		if r < ' ' || r == 127 {
			return false
		}
	}
	return true
}
