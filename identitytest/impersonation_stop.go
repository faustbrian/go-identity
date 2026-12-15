package identitytest

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// ImpersonationStopRequest selects the already-published Reference child-cookie
// self-stop profile. Client and Origin use PasswordLoginRequest's canonical
// verified loopback TLS profile. Client.Jar must be the original browser jar
// supporting the separate native child cookie pair obtained through
// approved-grant Start, such as a standard net/http/cookiejar.Jar.
// IdentitytestCookies' single-ordinary-cookie CookieJar is incompatible and is
// rejected, including its pointer form. CSRF is the child's original stored
// synchronizer, never the ordinary parent synchronizer.
// The optional ordinary parent cookie remains separate in the supplied jar;
// its presence does not establish that the native server can resume it.
//
// The native server owns current child authentication, authorization, exact
// grant state and parent resumption. No grant ID, key, command ID, version,
// bearer override or terminal-state assertion is accepted. Do not mutate
// inputs/client configuration or share the jar with a concurrent session
// dialog while this request or response is in use.
type ImpersonationStopRequest struct {
	Client *http.Client
	Origin string
	CSRF   string
}

// Format withholds original child browser custody and synchronizer.
func (ImpersonationStopRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.ImpersonationStopRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed credentials.
func (ImpersonationStopRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "impersonation_stop_serialization"}
}

// MarshalText denies implicit textual export of borrowed credentials.
func (ImpersonationStopRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "impersonation_stop_serialization"}
}

// IdentitytestImpersonationStop sends one POST /v1/impersonation/stop with JSON
// {}, the original child browser jar, exact Origin and child X-CSRF-Token.
// Idempotency-Key is forbidden by the native handler and is never sent. It is
// unavailable outside tests and never creates authority, follows redirects,
// automatically retries, restores deleted cookies or replays a sent body.
//
// The original response is returned unread and untouched, including denials,
// redirects and uncertain outcomes. Nil error means HTTP completed, not that
// Stop committed, the child became terminal or the parent resumed. Only the
// caller interprets disposition and chooses a documented intentional repeat,
// retaining its original child custody and CSRF without inventing a key.
// Native response cookie writes follow the supplied jar's own policy; the
// helper does not preserve or restore a cleared child pair for another call.
// The caller must promptly close the body and never log or serialize the
// response: its Request retains original child credentials and synchronizer.
//
// Earlier context/client deadlines win over the shared eight-second helper
// bound, including body reads. Each call owns independent IO and a cloned
// transport. Test cleanup closes the body, cancels remaining IO and closes only
// owned idle connections, without changing native state. Errors contain fixed
// text or original context errors, never transport details or credentials.
func IdentitytestImpersonationStop(owner testing.TB, ctx context.Context, req ImpersonationStopRequest) (*http.Response, error) {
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
	invalid := identity.InvalidInputError{Field: "impersonation_stop"}
	origin, transport, err := validateVerifiedLoopbackClient(req.Client, req.Origin)
	if err != nil {
		return nil, invalid
	}
	if req.Client.Jar == nil || (reflect.ValueOf(req.Client.Jar).Kind() == reflect.Pointer && reflect.ValueOf(req.Client.Jar).IsNil()) {
		return nil, invalid
	}
	// The single-ordinary-cookie profile cannot retain Stop's separate child
	// credential and synchronizer pair (session_cookie.go).
	switch req.Client.Jar.(type) {
	case CookieJar, *CookieJar:
		return nil, invalid
	}
	if _, err := session.ParseCSRFToken(req.CSRF); err != nil {
		return nil, invalid
	}
	ctx, cancel, client := newLoginClient(owner, ctx, req.Client, transport)
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, origin.String()+"/v1/impersonation/stop", strings.NewReader("{}"))
	if err != nil {
		cancel()
		return nil, invalid
	}
	request.Header.Set("Origin", origin.String())
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-CSRF-Token", req.CSRF)
	// http/impersonation/stop.go creates its own native command and forbids
	// a request key. Uncertain transport IO must not replay the sent POST.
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
