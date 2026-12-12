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
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// MFARecoveryRegenerateRequest selects one native recovery-set replacement.
// Client and Origin use PasswordLoginRequest's verified loopback TLS profile.
// Session is an adopted original ordinary session fixture, with matching Origin.
// Client.Jar is neither consulted nor updated. CSRF is the caller's genuine
// native synchronizer; CommandID and ProofID are distinct canonical native
// command IDs, supplied without normalization. ProofID identifies an already
// issued active-factor proof for this action. Parsing its shape grants no
// authority: current session, proof freshness/bindings, authorization and atomic
// replacement remain server decisions. Do not mutate inputs or client
// configuration during the operation. Preserve original intent after uncertain
// IO; an error does not establish rollback or permit renewed disclosure.
type MFARecoveryRegenerateRequest struct {
	Client    *http.Client
	Origin    string
	Session   SessionFixture
	CSRF      string
	CommandID string
	ProofID   string
}

// Format withholds session custody, synchronizer, proof and original command.
func (MFARecoveryRegenerateRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.MFARecoveryRegenerateRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed credentials and intent.
func (MFARecoveryRegenerateRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "mfa_recovery_regenerate_serialization"}
}

// MarshalText denies implicit textual export of borrowed credentials and proof.
func (MFARecoveryRegenerateRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "mfa_recovery_regenerate_serialization"}
}

// IdentitytestMFARecoveryRegenerate sends one POST /v1/mfa/recovery-regenerate
// with exactly commandID/proofID in JSON, one original adopted ordinary cookie,
// exact Origin and caller-supplied CSRF. It is unavailable outside tests. It
// creates no session, proof, command or recovery credentials, selects no user,
// set, count or purpose, and never adds alternate authority or Idempotency-Key,
// follows redirects, automatically retries or makes the POST body replayable.
//
// The original response is returned unread and untouched, including denials,
// redirects, uncertain outcomes and any native secret delivery. Nil error means
// HTTP completed, not that replacement committed or credentials were delivered.
// The caller must interpret native results and promptly close the body. Never
// log, format or serialize the response: its body may contain recovery secrets,
// and its Request retains cookie, synchronizer and proof custody. The helper
// never parses, reveals, retains separately or adopts response credentials,
// cookies or synchronizers. It does not update the original fixture or jar.
//
// Earlier context/client deadlines win over the shared eight-second bound,
// including response reads. Test cleanup closes the response, cancels remaining
// IO and closes only cloned idle connections, not the original client/jar or
// server session. Errors disclose only fixed text or original context errors,
// never transport details, URLs, credentials, command/proof IDs or response data.
func IdentitytestMFARecoveryRegenerate(owner testing.TB, ctx context.Context, req MFARecoveryRegenerateRequest) (*http.Response, error) {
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
	invalid := identity.InvalidInputError{Field: "mfa_recovery_regenerate"}
	body, err := mfaRecoveryRegenerateBody(req)
	if err != nil {
		return nil, err
	}
	if _, err := session.ParseCSRFToken(req.CSRF); err != nil {
		return nil, invalid
	}
	origin, transport, err := validateVerifiedLoopbackClient(req.Client, req.Origin)
	if err != nil {
		return nil, invalid
	}
	cookie, err := originalRefreshCookie(req.Session, origin)
	if err != nil {
		return nil, err
	}
	ctx, cancel, client := newLoginClient(owner, ctx, req.Client, transport)
	client.Jar = nil
	response, err := sendMFARecoveryRegenerate(owner, ctx, client, origin, req.CSRF, cookie, body)
	if err != nil {
		cancel()
		return nil, err
	}
	return response, nil
}

func mfaRecoveryRegenerateBody(req MFARecoveryRegenerateRequest) ([]byte, error) {
	invalid := identity.InvalidInputError{Field: "mfa_recovery_regenerate"}
	if _, err := identity.ParseCommandID(req.CommandID); err != nil {
		return nil, invalid
	}
	if _, err := identity.ParseCommandID(req.ProofID); err != nil || req.CommandID == req.ProofID {
		// http/mfa.NewRecoveryRegenerateHandler requires separate original
		// command and signed-proof identities, not a proof reused as a command.
		return nil, invalid
	}
	return json.Marshal(struct {
		CommandID string `json:"commandID"`
		ProofID   string `json:"proofID"`
	}{req.CommandID, req.ProofID})
}

func sendMFARecoveryRegenerate(owner testing.TB, ctx context.Context, client *http.Client, origin *url.URL, csrf string, cookie http.Cookie, body []byte) (*http.Response, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, origin.String()+"/v1/mfa/recovery-regenerate", bytes.NewReader(body))
	if err != nil {
		return nil, identity.InvalidInputError{Field: "mfa_recovery_regenerate"}
	}
	request.Header.Set("Origin", origin.String())
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-CSRF-Token", csrf)
	request.AddCookie(&cookie)
	request.GetBody = nil
	response, err := client.Do(request)
	if err != nil {
		return nil, passwordLoginError(ctx)
	}
	owner.Cleanup(func() { _ = response.Body.Close() })
	return response, nil
}
