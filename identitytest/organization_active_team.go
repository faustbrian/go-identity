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

// OrganizationActiveTeamSelection retains one explicit team-or-clear intent.
// Construct it with NewOrganizationActiveTeamSelection or
// ClearOrganizationActiveTeamSelection; its zero value is invalid. A selection
// is a session preference, not organization membership or an authority grant.
type OrganizationActiveTeamSelection struct {
	teamID string
	clear  bool
}

// NewOrganizationActiveTeamSelection retains an unchanged canonical, nonzero
// 128-bit team ID. The native server owns current session and team membership
// admission; validating the ID's encoding does not establish that authority.
func NewOrganizationActiveTeamSelection(teamID string) (OrganizationActiveTeamSelection, error) {
	if _, err := identity.ParseSubjectID(teamID); err != nil {
		return OrganizationActiveTeamSelection{}, identity.InvalidInputError{Field: "organization_active_team_selection"}
	}
	return OrganizationActiveTeamSelection{teamID: teamID}, nil
}

// ClearOrganizationActiveTeamSelection explicitly selects JSON null for the
// original browser session. It does not leave a team or affect other sessions.
func ClearOrganizationActiveTeamSelection() OrganizationActiveTeamSelection {
	return OrganizationActiveTeamSelection{clear: true}
}

// Format withholds the original selection intent.
func (OrganizationActiveTeamSelection) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.OrganizationActiveTeamSelection([REDACTED])")
}

// MarshalJSON denies implicit export of the original selection intent.
func (OrganizationActiveTeamSelection) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "organization_active_team_selection_serialization"}
}

// MarshalText denies implicit textual export of the original selection intent.
func (OrganizationActiveTeamSelection) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "organization_active_team_selection_serialization"}
}

// OrganizationActiveTeamSetRequest changes only the original browser session's
// active-team preference. Client and Origin use PasswordLoginRequest's vetted
// canonical loopback TLS profile. Client.Jar must be the nonnil original browser
// jar. CSRF is its original stored-session synchronizer; RequestKey is the
// caller's unchanged 1..256-byte HTTP-token key. Selection must be explicit.
// Retain the same browser, synchronizer, selection and key after uncertain IO.
// Do not mutate inputs/client configuration or share the jar with a concurrent
// session dialog while the request or response is in use.
type OrganizationActiveTeamSetRequest struct {
	Client     *http.Client
	Origin     string
	CSRF       string
	RequestKey string
	Selection  OrganizationActiveTeamSelection
}

// Format withholds browser custody, synchronizer, key and selection.
func (OrganizationActiveTeamSetRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.OrganizationActiveTeamSetRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed credentials and intent.
func (OrganizationActiveTeamSetRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "organization_active_team_set_serialization"}
}

// MarshalText denies implicit textual export of borrowed credentials and intent.
func (OrganizationActiveTeamSetRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "organization_active_team_set_serialization"}
}

// IdentitytestOrganizationActiveTeamSet sends one keyed POST to
// /v1/organization/team/active-set with exactly teamID as the original canonical
// ID or explicit JSON null. It uses the original browser jar, exact Origin and
// supplied CSRF/key. It is unavailable outside tests. It never follows redirects,
// automatically retries, reads current state or substitutes bearer authority.
//
// The native response is returned unread and untouched, including denials and
// uncertain outcomes. Nil error means HTTP completed, not a committed change.
// A successful native {"teamID": ID-or-null} reports the current preference;
// matching-key reconciliation need not return the original requested team.
// The caller must interpret and promptly close the body, and must not log the
// response: its Request retains browser credentials and the original key.
// Native response cookies follow the original jar's own policy.
//
// Parallel calls own independent IO and cloned-transport cleanup, but callers
// must isolate each session dialog's jar. Earlier context/client deadlines win
// over the shared eight-second bound, including body reads. Test cleanup closes
// the response, cancels remaining IO and closes only owned idle connections.
// Errors contain fixed text or original context errors, never transport details.
func IdentitytestOrganizationActiveTeamSet(owner testing.TB, ctx context.Context, req OrganizationActiveTeamSetRequest) (*http.Response, error) {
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
	invalid := identity.InvalidInputError{Field: "organization_active_team_set"}
	selection := req.Selection
	if selection.clear {
		if selection.teamID != "" {
			return nil, invalid
		}
	} else if _, err := identity.ParseSubjectID(selection.teamID); err != nil {
		return nil, invalid
	}
	origin, transport, err := validateVerifiedLoopbackClient(req.Client, req.Origin)
	if err != nil {
		return nil, invalid
	}
	if req.Client.Jar == nil || (reflect.ValueOf(req.Client.Jar).Kind() == reflect.Pointer && reflect.ValueOf(req.Client.Jar).IsNil()) {
		return nil, invalid
	}
	if _, err := session.ParseCSRFToken(req.CSRF); err != nil {
		return nil, invalid
	}
	// http/organization/team_active_set_operation.go uses RequestDecoder's
	// root 1..256-byte HTTP-token grammar, not cookie-label's narrower key size.
	if _, err := identity.NewIdempotencyKey([]byte(req.RequestKey)); err != nil {
		return nil, invalid
	}
	var target *string
	if !selection.clear {
		target = &selection.teamID
	}
	body, err := json.Marshal(struct {
		TeamID *string `json:"teamID"`
	}{TeamID: target})
	if err != nil {
		return nil, invalid
	}
	ctx, cancel, client := newLoginClient(owner, ctx, req.Client, transport)
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, origin.String()+"/v1/organization/team/active-set", bytes.NewReader(body))
	if err != nil {
		cancel()
		return nil, invalid
	}
	request.Header.Set("Origin", origin.String())
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-CSRF-Token", req.CSRF)
	request.Header.Set("Idempotency-Key", req.RequestKey)
	// The native key coordinates explicit retries; it must not permit net/http
	// to replay a sent POST after uncertain IO without the caller's decision.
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
