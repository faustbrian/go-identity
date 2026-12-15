package identitytest

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// SSOBreakGlassIssueRequest selects the explicit keyed browser issuance route.
// Client and Origin use PasswordLoginRequest's physical verified-loopback HTTPS
// profile, restricted to HTTP/1. ReferenceOrigin may be empty, the same Origin,
// or the fixture's exact configured HTTPS DNS origin, used only for HTTP Host
// and Origin. Session is the original adopted ordinary cookie for the physical
// Origin; Client.Jar is neither consulted nor updated.
//
// OrganizationID and Recipient preserve 1..128 visible ASCII bytes. PolicyVersion
// is the original positive, incrementable enforcement revision, not the current
// administrative authorization policy version. Reason preserves at most 1024
// UTF-8 bytes, including surrounding spaces; blank text and Unicode controls are
// invalid. It is protected intent, not an audit field. Validation grants no
// principal, organization, permission, factor or recipient authority.
//
// Retain the complete original request, cookie, CSRF and RequestKey unchanged
// for an explicit retry. The native owner alone authenticates original custody,
// fresh owner authority and current recipient/policy, and owns command identity,
// the fixed fifteen-minute grant, recovery and reveal-once disclosure. This
// helper never creates or renews credentials, proof, CSRF or expiry. Do not
// mutate borrowed inputs, fixture or client configuration during a call.
type SSOBreakGlassIssueRequest struct {
	Client          *http.Client
	Origin          string
	ReferenceOrigin string
	Session         SessionFixture
	CSRF            string
	RequestKey      string
	OrganizationID  string
	PolicyVersion   uint64
	Recipient       string
	Reason          string
}

// Format withholds original browser custody and protected issuance intent.
func (SSOBreakGlassIssueRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.SSOBreakGlassIssueRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed credentials and intent.
func (SSOBreakGlassIssueRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sso_break_glass_issue_serialization"}
}

// MarshalText denies implicit textual export of borrowed credentials and intent.
func (SSOBreakGlassIssueRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sso_break_glass_issue_serialization"}
}

// IdentitytestSSOBreakGlassIssue sends one non-replayable keyed POST
// /v1/sso/break-glass/issue with the original cookie, CSRF and complete intent.
// It is unavailable outside tests. It performs no authentication retry, follows
// no redirect and adopts no response cookies or synchronizers. It neither
// consumes a capability, issues a session nor changes enforcement policy.
//
// The original response is returned unread and untranslated, including denial,
// conflict, unresolved and historical results. Nil error means HTTP completed,
// not that issuance committed or a capability was disclosed. The caller must
// interpret the native response and promptly close its body. Never log or
// serialize the response: its body may contain a reveal-once secret and its
// Request retains original cookie, CSRF, key and protected reason.
//
// Earlier context/client deadlines win over the shared eight-second bound,
// including response reads. Test cleanup closes the body, cancels remaining IO
// and closes only cloned idle connections, not caller client/jar or server state.
// Errors disclose fixed text or original context errors, never transport details,
// URLs, credentials, protected intent or response data. Failure proves no rollback
// and grants no authority to replace the original command or retry automatically.
func IdentitytestSSOBreakGlassIssue(owner testing.TB, ctx context.Context, req SSOBreakGlassIssueRequest) (*http.Response, error) {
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
	invalid := identity.InvalidInputError{Field: "sso_break_glass_issue"}
	body, err := ssoBreakGlassIssueBody(req)
	if err != nil {
		return nil, err
	}
	if _, err := session.ParseCSRFToken(req.CSRF); err != nil {
		return nil, invalid
	}
	if _, err := identity.NewIdempotencyKey([]byte(req.RequestKey)); err != nil {
		return nil, invalid
	}
	referenceOrigin := req.ReferenceOrigin
	if referenceOrigin == "" {
		referenceOrigin = req.Origin
	}
	route, transport, err := newUsernameRenameRoute(req.Client, req.Origin, referenceOrigin)
	if err != nil {
		return nil, invalid
	}
	// Like the strict rotate consumer, reject opt-ins before Clone can
	// initialize caller-owned HTTP/2 state. Only the caller chooses a repeat.
	protocols := transport.Protocols
	if transport.ForceAttemptHTTP2 || protocols != nil && (!protocols.HTTP1() || protocols.HTTP2() || protocols.UnencryptedHTTP2()) {
		return nil, invalid
	}
	cookie, err := originalRefreshCookie(req.Session, &route.endpoint)
	if err != nil {
		return nil, err
	}
	if !isOriginalAuditReadCookie(cookie.Name) || cookie.Name == "__Host-identity_device" {
		return nil, invalid
	}
	ctx, cancel, client := newLoginClient(owner, ctx, req.Client, transport)
	client.Jar = nil
	owned := client.Transport.(*http.Transport)
	owned.Protocols = new(http.Protocols)
	owned.Protocols.SetHTTP1(true)
	owned.ForceAttemptHTTP2 = false
	owned.TLSNextProto = nil
	owned.TLSClientConfig.NextProtos = []string{"http/1.1"}
	handedOff := false
	defer func() {
		if !handedOff {
			cancel()
			owned.CloseIdleConnections()
		}
	}()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, route.endpoint.String()+"/v1/sso/break-glass/issue", bytes.NewReader(body))
	if err != nil || route.apply(request) != nil {
		return nil, invalid
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-CSRF-Token", req.CSRF)
	request.Header.Set("Idempotency-Key", req.RequestKey)
	request.AddCookie(&cookie)
	// The native key coordinates original-result recovery; it does not permit
	// net/http to replay this sent POST after an uncertain network outcome.
	request.GetBody = nil
	response, err := client.Do(request)
	if err != nil {
		return nil, passwordLoginError(ctx)
	}
	if err := ctx.Err(); err != nil {
		_ = response.Body.Close()
		return nil, err
	}
	owner.Cleanup(func() { _ = response.Body.Close() })
	handedOff = true
	return response, nil
}

func ssoBreakGlassIssueBody(req SSOBreakGlassIssueRequest) ([]byte, error) {
	invalid := identity.InvalidInputError{Field: "sso_break_glass_issue"}
	// Match http/sso/break_glass_issue_body.go's closed native shape, without
	// trimming protected intent or selecting native authority and grant expiry.
	if !ssoBreakGlassIssueID(req.OrganizationID) || !ssoBreakGlassIssueID(req.Recipient) || req.PolicyVersion == 0 || req.PolicyVersion == ^uint64(0) {
		return nil, invalid
	}
	if len(req.Reason) > 1024 || !utf8.ValidString(req.Reason) || strings.TrimSpace(req.Reason) == "" || strings.IndexFunc(req.Reason, unicode.IsControl) >= 0 {
		return nil, invalid
	}
	body, err := json.Marshal(struct {
		OrganizationID string `json:"organizationID"`
		PolicyVersion  uint64 `json:"policyVersion"`
		Recipient      string `json:"recipient"`
		Reason         string `json:"reason"`
	}{req.OrganizationID, req.PolicyVersion, req.Recipient, req.Reason})
	if err != nil {
		return nil, invalid
	}
	return body, nil
}

func ssoBreakGlassIssueID(id string) bool {
	if len(id) == 0 || len(id) > 128 {
		return false
	}
	for i := range len(id) {
		if id[i] < '!' || id[i] > '~' {
			return false
		}
	}
	return true
}
