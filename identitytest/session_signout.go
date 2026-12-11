package identitytest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// SessionSignoutRequest selects the existing authenticated ordinary-cookie
// signout profile. Client and Origin use PasswordLoginRequest's canonical,
// verified loopback TLS configuration, but Client.Jar is the already selected
// original browser jar, including a CookieJar from IdentitytestCookies. The jar
// must be nonnil. The helper never replaces it or manufactures a credential.
// CSRF is the original synchronizer delivered by successful native signin;
// CookiePolicy is that session's original ordinary host-cookie policy.
//
// Inputs and client configuration must not be mutated concurrently with this
// call. The jar must not be shared with another concurrent session dialog.
// Account sets, companion/synchronizer cookies and bearer profiles are not
// selected. The native server remains responsible for authorization/revocation.
type SessionSignoutRequest struct {
	Client       *http.Client
	Origin       string
	CSRF         string
	CookiePolicy session.CookiePolicy
}

// Format prevents diagnostics from traversing borrowed synchronizer and client
// custody, including the original jar.
func (SessionSignoutRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.SessionSignoutRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed credentials and fixture data.
func (SessionSignoutRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "session_signout_serialization"}
}

// MarshalText denies implicit textual export of borrowed credentials.
func (SessionSignoutRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "session_signout_serialization"}
}

// IdentitytestSessionSignout sends exactly one POST /v1/session/signout with
// JSON {}, the exact Origin, original CSRF header and original client jar.
// It is unavailable outside tests. Nil error confirms the selected native
// authenticated terminal result: 200, signedOut, committed, a command ID,
// no error, no bearer-clear instruction and exactly the policy's deletion
// cookie. Absent/inactive anonymous success is not this selected profile.
//
// The helper clones the client and transport, rejects redirects and never
// retries or makes the POST replayable. Earlier context/client deadlines win
// over the shared eight-second helper bound, including response reads. It
// closes its bounded response and only its cloned transport's idle connections;
// test cleanup also cancels remaining IO and closes those owned connections.
// The caller's jar receives the native response cookies through http.Client;
// the helper does not clear it itself or change the original configuration.
//
// An error does not prove rollback or server-session activity. Preserve the
// original outcome uncertainty; do not automatically repeat signout. Errors
// contain only fixed text or original context errors, never credentials,
// transport details, URLs, response bodies or retained recovery locators.
func IdentitytestSessionSignout(owner testing.TB, ctx context.Context, req SessionSignoutRequest) error {
	if !testing.Testing() || owner == nil || (reflect.ValueOf(owner).Kind() == reflect.Pointer && reflect.ValueOf(owner).IsNil()) {
		return identity.InvalidInputError{Field: "owner"}
	}
	owner.Helper()
	if ctx == nil {
		return identity.InvalidInputError{Field: "context"}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	invalid := identity.InvalidInputError{Field: "session_signout"}
	origin, transport, err := validateVerifiedLoopbackClient(req.Client, req.Origin)
	if err != nil {
		return invalid
	}
	if req.Client.Jar == nil || (reflect.ValueOf(req.Client.Jar).Kind() == reflect.Pointer && reflect.ValueOf(req.Client.Jar).IsNil()) {
		return invalid
	}
	if _, err := session.ParseCSRFToken(req.CSRF); err != nil {
		return invalid
	}
	deletion, err := req.CookiePolicy.DeletionAttributes()
	if err != nil {
		return invalid
	}
	ctx, cancel, client := newLoginClient(owner, ctx, req.Client, transport)
	defer cancel()
	defer client.Transport.(*http.Transport).CloseIdleConnections()
	return sendSessionSignout(ctx, client, origin, req.CSRF, deletion)
}

// Consumes the verified, bounded client without introducing another transport
// configuration or test-only injection surface into the public request.
func sendSessionSignout(ctx context.Context, client *http.Client, origin *url.URL, csrf string, deletion http.Cookie) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, origin.String()+"/v1/session/signout", strings.NewReader("{}"))
	if err != nil {
		return identity.InvalidInputError{Field: "session_signout"}
	}
	request.Header.Set("Origin", origin.String())
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-CSRF-Token", csrf)
	// This native POST creates its command once, without an idempotency key
	// (http/session/signout.go). Uncertain IO must never replay its sent body.
	request.GetBody = nil
	response, err := client.Do(request)
	if err != nil {
		return passwordLoginError(ctx)
	}
	return confirmSessionSignout(ctx, response, deletion)
}

var errSessionSignoutNotConfirmed = errors.New("identitytest: session signout not confirmed")

func confirmSessionSignout(ctx context.Context, response *http.Response, deletion http.Cookie) (err error) {
	defer func() {
		if closeErr := response.Body.Close(); closeErr != nil && err == nil {
			err = passwordLoginError(ctx)
		}
	}()
	if err := ctx.Err(); err != nil {
		return err
	}
	mediaType, _, parseErr := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if parseErr != nil || mediaType != "application/json" || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" || response.StatusCode != http.StatusOK {
		return errSessionSignoutNotConfirmed
	}
	// Match the existing Reference baseline consumer's 16 KiB response bound
	// (cmd/identity-baseline/exercise.go), not an unbounded JSON decoder.
	body, readErr := io.ReadAll(io.LimitReader(response.Body, maximumPasswordLoginBytes+1))
	if readErr != nil {
		return passwordLoginError(ctx)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	var result struct {
		SignedOut     bool               `json:"signedOut"`
		ClearBearer   bool               `json:"clearBearer"`
		CommandID     identity.CommandID `json:"commandID"`
		CommitOutcome string             `json:"commitOutcome"`
		Error         string             `json:"error"`
	}
	if len(body) > maximumPasswordLoginBytes || json.Unmarshal(body, &result) != nil || !result.SignedOut || result.ClearBearer || result.CommandID == "" || result.CommitOutcome != "committed" || result.Error != "" {
		return errSessionSignoutNotConfirmed
	}
	headers := response.Header.Values("Set-Cookie")
	// session.CookiePolicy bounds the name to 128 bytes and fixes every
	// deletion attribute. Bound parsing before allocating, as SessionFixture
	// does, while permitting the full native deletion representation.
	if len(headers) != 1 || len(headers[0]) > 1024 {
		return errSessionSignoutNotConfirmed
	}
	cookie, parseErr := http.ParseSetCookie(headers[0])
	if parseErr != nil || !ordinarySessionCookie(cookie, deletion, true) || cookie.Value != "" || cookie.MaxAge != deletion.MaxAge || !cookie.Expires.Equal(deletion.Expires) {
		return errSessionSignoutNotConfirmed
	}
	return nil
}
