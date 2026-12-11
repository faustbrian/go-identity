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
	"strconv"
	"testing"
	"unicode/utf8"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// OrganizationInvitationListMineRequest selects the authenticated verified
// recipient's current inbox, without an organization membership requirement.
// Client and Origin use OrganizationCreateRequest's verified canonical loopback
// TLS profile. Bearer is an original already-issued native session token, with
// no Bearer prefix; this helper does not establish verification or issue tokens.
// Limit nil preserves native omission and its default 100; explicit limits are
// 1..200. Cursor is the opaque native continuation (1..512 URL-safe bytes when
// supplied), copied unchanged for the same recipient. It is not authority or a
// snapshot. Do not mutate inputs or client configuration during response IO.
type OrganizationInvitationListMineRequest struct {
	Client *http.Client
	Origin string
	Bearer string
	Limit  *uint32
	Cursor string
}

// Format omits bearer and opaque cursor custody from diagnostics.
func (OrganizationInvitationListMineRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.OrganizationInvitationListMineRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed recipient custody.
func (OrganizationInvitationListMineRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "organization_invitation_recipient_serialization"}
}

// MarshalText denies implicit textual export of borrowed recipient custody.
func (OrganizationInvitationListMineRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "organization_invitation_recipient_serialization"}
}

// OrganizationInvitationAcceptRequest retains the caller's original native
// command, invitation and organization IDs, positive uint64 versions and
// privately captured delivery token. Obtain these through the native public
// flow; neither a command ID nor the token establishes recipient authority.
// Token is opaque, 32..4096 UTF-8 bytes, and never decoded or verified here.
// Client, Origin and Bearer share OrganizationInvitationListMineRequest's
// verified loopback TLS and original session-custody requirements. Current
// recipient verification, proof validation, version checks and atomic admission
// remain server-owned. Preserve the command and exact intent after uncertain IO;
// submitting a consumed proof again is not native acceptance recovery.
type OrganizationInvitationAcceptRequest struct {
	Client              *http.Client
	Origin              string
	Bearer              string
	CommandID           identity.CommandID
	OrganizationID      string
	InvitationID        string
	OrganizationVersion uint64
	InvitationVersion   uint64
	Token               string
}

// Format omits original bearer, proof and command custody from diagnostics.
func (OrganizationInvitationAcceptRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.OrganizationInvitationAcceptRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed acceptance custody.
func (OrganizationInvitationAcceptRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "organization_invitation_recipient_serialization"}
}

// MarshalText denies implicit textual export of borrowed acceptance custody.
func (OrganizationInvitationAcceptRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "organization_invitation_recipient_serialization"}
}

// IdentitytestOrganizationInvitationListMine sends one bodyless GET to the
// native /v1/organization/invitation/list-mine route through only the supplied
// original bearer. It is unavailable outside tests. It returns the original
// response unread, including denials, rate limits and redirects, without
// interpreting metadata as acceptance permission. A nil error reports only
// transport success. The caller must close the body, interpret the native page
// and retain its opaque cursor unchanged. Never log the credential-bearing
// response.Request. No Idempotency-Key, cookies, CSRF, redirects or helper
// retries are used. Earlier caller/client deadlines win over the eight-second
// bound, including response reads. Test cleanup closes the body, cancels IO and
// closes only the cloned transport's idle connections. Parallel calls own
// independent IO; application resources and command coordination remain with
// the caller. Errors retain only fixed classifications or context errors.
func IdentitytestOrganizationInvitationListMine(owner testing.TB, ctx context.Context, req OrganizationInvitationListMineRequest) (*http.Response, error) {
	if err := validateInvitationRecipientOwner(owner, ctx); err != nil {
		return nil, err
	}
	invalid := identity.InvalidInputError{Field: "organization_invitation_list_mine"}
	if req.Limit != nil && (*req.Limit < 1 || *req.Limit > 200) || !validInvitationRecipientCursor(req.Cursor) {
		return nil, invalid
	}
	if _, err := session.ParseToken(req.Bearer); err != nil {
		return nil, invalid
	}
	origin, transport, err := validateVerifiedLoopbackClient(req.Client, req.Origin)
	if err != nil {
		return nil, invalid
	}
	origin.Path = "/v1/organization/invitation/list-mine"
	query := make(url.Values)
	if req.Limit != nil {
		query.Set("limit", strconv.FormatUint(uint64(*req.Limit), 10))
	}
	if req.Cursor != "" {
		query.Set("cursor", req.Cursor)
	}
	origin.RawQuery = query.Encode()
	return sendInvitationRecipient(owner, ctx, req.Client, transport, http.MethodGet, origin.String(), req.Bearer, nil)
}

// IdentitytestOrganizationInvitationAccept sends one original-command POST to
// /v1/organization/invitation/accept with exactly the six native body fields.
// No Idempotency-Key is added: this route forbids it and owns its original
// command protocol. It is unavailable outside tests and never obtains tokens,
// changes stores or mints test authority. It returns the original response
// unread, including conflicts and unknown outcomes; nil error does not prove
// commitment, membership or effective access. The caller owns native receipt
// interpretation, recovery and body closure, and must not log response.Request.
// Cleanup, deadlines, parallel ownership, and cookie, redirect and retry
// policies follow IdentitytestOrganizationInvitationListMine.
func IdentitytestOrganizationInvitationAccept(owner testing.TB, ctx context.Context, req OrganizationInvitationAcceptRequest) (*http.Response, error) {
	if err := validateInvitationRecipientOwner(owner, ctx); err != nil {
		return nil, err
	}
	invalid := identity.InvalidInputError{Field: "organization_invitation_accept"}
	if !validOrganizationUpdateID(req.OrganizationID) || !validOrganizationUpdateID(req.InvitationID) || req.OrganizationVersion == 0 || req.InvitationVersion == 0 || len(req.Token) < 32 || len(req.Token) > 4096 || !utf8.ValidString(req.Token) {
		return nil, invalid
	}
	if _, err := identity.ParseCommandID(string(req.CommandID)); err != nil {
		return nil, invalid
	}
	if _, err := session.ParseToken(req.Bearer); err != nil {
		return nil, invalid
	}
	origin, transport, err := validateVerifiedLoopbackClient(req.Client, req.Origin)
	if err != nil {
		return nil, invalid
	}
	// The native acceptance request permits every positive uint64 version,
	// unlike incrementable expected-version organization mutation requests.
	body, err := json.Marshal(struct {
		CommandID           identity.CommandID `json:"commandID"`
		OrganizationID      string             `json:"organizationID"`
		InvitationID        string             `json:"invitationID"`
		OrganizationVersion uint64             `json:"organizationVersion"`
		InvitationVersion   uint64             `json:"invitationVersion"`
		Token               string             `json:"token"`
	}{req.CommandID, req.OrganizationID, req.InvitationID, req.OrganizationVersion, req.InvitationVersion, req.Token})
	if err != nil {
		return nil, invalid
	}
	origin.Path = "/v1/organization/invitation/accept"
	return sendInvitationRecipient(owner, ctx, req.Client, transport, http.MethodPost, origin.String(), req.Bearer, body)
}

func validateInvitationRecipientOwner(owner testing.TB, ctx context.Context) error {
	if !testing.Testing() || owner == nil || (reflect.ValueOf(owner).Kind() == reflect.Pointer && reflect.ValueOf(owner).IsNil()) {
		return identity.InvalidInputError{Field: "owner"}
	}
	owner.Helper()
	if ctx == nil {
		return identity.InvalidInputError{Field: "context"}
	}
	return ctx.Err()
}

func validInvitationRecipientCursor(cursor string) bool {
	// http/organization's recipient cursor is opaque URL-safe text, not the
	// organization owner's invitation-ID cursor and not a decoded keyset.
	if len(cursor) > 512 {
		return false
	}
	for _, c := range []byte(cursor) {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// Each operation owns a fresh transport clone and borrows only the explicit
// bearer. Returning the untouched response retains the native wire outcome.
func sendInvitationRecipient(owner testing.TB, ctx context.Context, source *http.Client, transport *http.Transport, method, address, bearer string, body []byte) (*http.Response, error) {
	ctx, cancel, client := newLoginClient(owner, ctx, source, transport)
	client.Jar = nil
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	request, err := http.NewRequestWithContext(ctx, method, address, reader)
	if err != nil {
		cancel()
		return nil, identity.InvalidInputError{Field: "organization_invitation_recipient"}
	}
	request.Header.Set("Authorization", "Bearer "+bearer)
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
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
