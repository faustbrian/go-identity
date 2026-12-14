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

// SSOProviderDeleteRequest selects the existing opt-in browser provider-deletion
// admission route. Client and Origin use PasswordLoginRequest's physical,
// verified-loopback HTTPS profile, restricted to HTTP/1. ReferenceOrigin is the
// same Origin or the fixture's exact configured HTTPS DNS origin, used only for
// HTTP Host and Origin. Session is the original adopted ordinary cookie for the
// physical Origin. Client.Jar is neither consulted nor updated. CSRF is the
// caller's current native synchronizer; it is never issued or renewed here.
//
// ProviderID preserves 1..128 visible ASCII bytes. ExpectedVersion is the exact
// original positive, incrementable native provider revision. Keep both fields
// and the original session across an intentional repeat, not a newer read.
// No idempotency key, command identity or retry-after-rollback selector exists
// on this profile. Native authentication, org:sso-write, current authorization
// and original-cascade recovery remain authoritative. Input validation grants
// no deletion or cleanup authority. Do not mutate inputs, fixture or client
// configuration during a call.
type SSOProviderDeleteRequest struct {
	Client          *http.Client
	Origin          string
	ReferenceOrigin string
	Session         SessionFixture
	CSRF            string
	ProviderID      string
	ExpectedVersion uint64
}

// Format withholds original browser custody and provider selection.
func (SSOProviderDeleteRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.SSOProviderDeleteRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed credentials and intent.
func (SSOProviderDeleteRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sso_provider_delete_serialization"}
}

// MarshalText denies implicit textual export of borrowed credentials and intent.
func (SSOProviderDeleteRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sso_provider_delete_serialization"}
}

// IdentitytestSSOProviderDelete sends one POST /v1/sso/provider/delete containing
// only providerID and expectedVersion, with the original cookie/current CSRF and
// exact Origin. It is unavailable outside tests. It sends no Idempotency-Key,
// selects no rollback retry, follows no redirect and retries no request. It
// performs no cascade work and adopts no response cookies or synchronizers.
//
// The original response is returned unread and untranslated, including pending,
// conflicting and unresolved results. Nil error means HTTP completed, not that
// admission committed or any cascade consumer finished cleanup. A native pending
// receipt is not terminal deletion. Interpret the native result and promptly
// close the body. Never log or serialize the response: its Request retains
// cookie, synchronizer and provider selection. Failure does not prove rollback
// or authorize a different request; an explicit matching repeat is caller-owned.
//
// Earlier context/client deadlines win over the shared eight-second bound,
// including response reads. Test cleanup closes the body, cancels remaining IO
// and closes only cloned idle connections, not caller client/jar or server state.
// Errors disclose fixed text or original context errors, never transport details,
// URLs, credentials, provider IDs or response data.
func IdentitytestSSOProviderDelete(owner testing.TB, ctx context.Context, req SSOProviderDeleteRequest) (*http.Response, error) {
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
	invalid := identity.InvalidInputError{Field: "sso_provider_delete"}
	// Match http/sso/provider_delete.go's closed native shape, including its
	// rejection of a terminal revision which cannot admit a successor.
	if len(req.ProviderID) == 0 || len(req.ProviderID) > 128 || req.ExpectedVersion == 0 || req.ExpectedVersion == ^uint64(0) {
		return nil, invalid
	}
	for i := range len(req.ProviderID) {
		if req.ProviderID[i] < '!' || req.ProviderID[i] > '~' {
			return nil, invalid
		}
	}
	if _, err := session.ParseCSRFToken(req.CSRF); err != nil {
		return nil, invalid
	}
	route, transport, err := newUsernameRenameRoute(req.Client, req.Origin, req.ReferenceOrigin)
	if err != nil {
		return nil, invalid
	}
	// Like the strict HTTP/1 consumers, reject opt-ins before Clone can
	// initialize caller-owned HTTP/2 state during an explicit repeat.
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
	body, err := json.Marshal(struct {
		ProviderID      string `json:"providerID"`
		ExpectedVersion uint64 `json:"expectedVersion"`
	}{req.ProviderID, req.ExpectedVersion})
	if err != nil {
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
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, route.endpoint.String()+"/v1/sso/provider/delete", bytes.NewReader(body))
	if err != nil || route.apply(request) != nil {
		return nil, invalid
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-CSRF-Token", req.CSRF)
	request.AddCookie(&cookie)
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
