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

// MFARecoveryStepUpRequest selects native active-TOTP verification solely for
// recovery-set regeneration. Client and Origin use PasswordLoginRequest's
// verified loopback TLS profile. Session is the original adopted ordinary
// cookie fixture, with matching Origin; Client.Jar is neither read nor updated.
// CSRF is its genuine native synchronizer. CommandID is this original step-up
// action's command, not the later regeneration command. FactorID is the original
// active factor's canonical native ID and must differ from CommandID. Code is a
// caller-provided disposable six- or eight-ASCII-digit TOTP, preserving leading
// zeros. This client selects that finite profile, not every code shape accepted
// by the server's opaque-code decoder. Native policy owns comparison, freshness,
// attempts, replay and proof issuance. Do not mutate inputs or client
// configuration during the operation, and never log or serialize Code.
type MFARecoveryStepUpRequest struct {
	Client    *http.Client
	Origin    string
	Session   SessionFixture
	CSRF      string
	CommandID string
	FactorID  string
	Code      string
}

// Format withholds code, session custody, synchronizer and original intent.
func (MFARecoveryStepUpRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.MFARecoveryStepUpRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed credentials and intent.
func (MFARecoveryStepUpRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "mfa_recovery_step_up_serialization"}
}

// MarshalText denies implicit textual export of borrowed credentials.
func (MFARecoveryStepUpRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "mfa_recovery_step_up_serialization"}
}

// IdentitytestMFARecoveryStepUp sends one POST /v1/mfa/totp-verify with exactly
// commandID/factorID/code and the fixed purpose identity.mfa.recovery-regenerate.
// It supplies singleton X-MFA-Variant: step-up, exact Origin, original adopted
// ordinary cookie and caller CSRF. It is unavailable outside tests. It creates
// no code, session, command or proof, selects no login/enrollment/alternate
// action, and never adds alternate authority or Idempotency-Key, follows
// redirects, automatically retries or makes the POST body replayable.
//
// The original response is returned unread and untouched, including denials,
// redirects, uncertainty, replay and any native proof disclosure. Nil error
// means HTTP completed, not that a proof was issued or regeneration occurred.
// The caller must interpret native results and promptly close the body. Never
// log, format or serialize the response: its body may contain proof custody,
// and its Request retains cookie, code and synchronizer. The helper neither
// parses nor adopts response proof, cookies or synchronizers and performs no
// subsequent regeneration or other workflow. Uncertain IO does not prove
// rollback; original-command coordination and any retry remain caller-owned.
//
// Earlier context/client deadlines win over the shared eight-second bound,
// including response reads. Test cleanup closes the response, cancels remaining
// IO and closes only cloned idle connections, not the original client/jar or
// server session. Errors disclose only fixed text or original context errors,
// never transport details, URLs, credentials, command/factor IDs or response data.
func IdentitytestMFARecoveryStepUp(owner testing.TB, ctx context.Context, req MFARecoveryStepUpRequest) (*http.Response, error) {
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
	invalid := identity.InvalidInputError{Field: "mfa_recovery_step_up"}
	body, err := mfaRecoveryStepUpBody(req)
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
	response, err := sendMFARecoveryStepUp(owner, ctx, client, origin, req.CSRF, cookie, body)
	if err != nil {
		cancel()
		return nil, err
	}
	return response, nil
}

func mfaRecoveryStepUpBody(req MFARecoveryStepUpRequest) ([]byte, error) {
	invalid := identity.InvalidInputError{Field: "mfa_recovery_step_up"}
	if _, err := identity.ParseCommandID(req.CommandID); err != nil {
		return nil, invalid
	}
	if _, err := identity.ParseCommandID(req.FactorID); err != nil || req.CommandID == req.FactorID {
		// http/mfa's shared active-step-up decoder requires distinct canonical
		// action and factor IDs; neither is inferred or allocated by the client.
		return nil, invalid
	}
	if len(req.Code) != 6 && len(req.Code) != 8 {
		return nil, invalid
	}
	for i := range len(req.Code) {
		if req.Code[i] < '0' || req.Code[i] > '9' {
			return nil, invalid
		}
	}
	return json.Marshal(struct {
		CommandID string `json:"commandID"`
		FactorID  string `json:"factorID"`
		Code      string `json:"code"`
		Purpose   string `json:"purpose"`
	}{req.CommandID, req.FactorID, req.Code, "identity.mfa.recovery-regenerate"})
}

func sendMFARecoveryStepUp(owner testing.TB, ctx context.Context, client *http.Client, origin *url.URL, csrf string, cookie http.Cookie, body []byte) (*http.Response, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, origin.String()+"/v1/mfa/totp-verify", bytes.NewReader(body))
	if err != nil {
		return nil, identity.InvalidInputError{Field: "mfa_recovery_step_up"}
	}
	request.Header.Set("Origin", origin.String())
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-MFA-Variant", "step-up")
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
