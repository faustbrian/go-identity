package identitytest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"testing"
	"unicode/utf8"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// PasswordChangeRequest selects the Reference baseline's protected cookie
// password verification and change. Client and Origin must meet
// PasswordLoginRequest's verified loopback TLS and isolated jar requirements.
// The jar must already hold the original authenticated session and signed device
// cookies from a normal public dialog. Synchronizer is that dialog's original
// X-CSRF-Token, not a newly created token. The helper does not establish custody.
// Do not mutate client configuration or share the jar with a concurrent dialog.
//
// Passwords, Synchronizer and RequestKey are borrowed disposable test inputs.
// Password bytes and the original change key are sent without normalization.
// Retain the key and original inputs after any uncertain result: failure is not
// proof of rollback. The server alone owns authentication, proof consumption,
// password policy and enforcement of its minimum session disposition.
// SessionDisposition is the required explicit selection sent unchanged:
// "preserve", "revoke-other" or "revoke-all".
type PasswordChangeRequest struct {
	Client             *http.Client
	Origin             string
	CurrentPassword    string
	NewPassword        string
	SessionDisposition string
	Synchronizer       string
	RequestKey         string
}

// Format prevents diagnostics from traversing credential and fixture custody.
func (PasswordChangeRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.PasswordChangeRequest([REDACTED])")
}

// MarshalJSON denies implicit export of private password-change inputs.
func (PasswordChangeRequest) MarshalJSON() ([]byte, error) {
	return nil, errors.New("identitytest: password change serialization denied")
}

// MarshalText denies implicit textual export of private password-change inputs.
func (PasswordChangeRequest) MarshalText() ([]byte, error) {
	return nil, errors.New("identitytest: password change serialization denied")
}

// These projections select http/password's existing wire contracts without
// importing its production server module or exposing configurable protocol data.
type passwordChangeVerificationBody struct {
	Password string `json:"password"`
	Purpose  string `json:"purpose"`
	Action   string `json:"action"`
	Audience string `json:"audience"`
}

type passwordChangeBody struct {
	ProofID            string `json:"proofID"`
	NewPassword        string `json:"newPassword"`
	SessionDisposition string `json:"sessionDisposition"`
}

// IdentitytestPasswordChange makes one fresh public password verification,
// then one keyed replacement through /v1/password/change. It is unavailable
// outside tests. Verification is fixed to purpose identity.password.verify,
// action identity.password.change and audience local-password-change, as in the
// baseline's existing password-change journey. No preauth, session issuance,
// alternative endpoint, direct storage call, redirect or retry is performed.
//
// Verification must disclose a committed proof for that exact target without
// replacing browser or synchronizer custody. Denied, unknown or malformed
// verification stops before the new password is sent. The final change response
// is returned untouched, including denials/redirects. A nil error means only
// that this finite HTTP dialog completed, not that the password changed or any
// session was revoked. The caller must assert the native outcome separately.
// The returned Request may retain passwords and proof custody; do not log it.
//
// Earlier context deadlines win; all IO and final response reads share the
// password helper's eight-second maximum. The caller owns prompt final-body
// closure and server-resource cleanup. Test cleanup closes the body, cancels IO
// and closes only the cloned transport's idle connections, not the original jar
// or server records. Errors contain only fixed text or context errors, never
// passwords, keys, synchronizers, proof IDs, URLs or transport/response details.
func IdentitytestPasswordChange(owner testing.TB, ctx context.Context, req PasswordChangeRequest) (*http.Response, error) {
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
	origin, transport, err := validatePasswordChange(req)
	if err != nil {
		return nil, err
	}
	ctx, cancel, client := newLoginClient(owner, ctx, req.Client, transport)
	proofID, err := verifyPasswordChange(ctx, client, origin, req)
	if err != nil {
		cancel()
		return nil, err
	}
	body, err := json.Marshal(passwordChangeBody{proofID, req.NewPassword, req.SessionDisposition})
	if err != nil || len(body) > maximumPasswordLoginBytes {
		cancel()
		return nil, identity.InvalidInputError{Field: "password_change"}
	}
	response, err := passwordChangePost(ctx, client, origin, "/v1/password/change", body, req.Synchronizer, req.RequestKey)
	if err != nil {
		cancel()
		return nil, err
	}
	owner.Cleanup(func() { _ = response.Body.Close() })
	return response, nil
}

func validatePasswordChange(req PasswordChangeRequest) (*url.URL, *http.Transport, error) {
	invalid := identity.InvalidInputError{Field: "password_change"}
	if len(req.CurrentPassword) < 1 || len(req.CurrentPassword) > maximumPasswordLoginBytes || len(req.NewPassword) < 1 || len(req.NewPassword) > maximumPasswordLoginBytes {
		return nil, nil, invalid
	}
	// The native HTTP contract uses JSON strings. Reject bytes that the JSON
	// encoder would replace, before verification or replacement can run.
	if !utf8.ValidString(req.CurrentPassword) || !utf8.ValidString(req.NewPassword) {
		return nil, nil, invalid
	}
	if _, err := session.ParseCSRFToken(req.Synchronizer); err != nil {
		return nil, nil, invalid
	}
	if _, err := session.ParseRevokePolicy(req.SessionDisposition); err != nil {
		return nil, nil, invalid
	}
	if _, err := identity.NewIdempotencyKey([]byte(req.RequestKey)); err != nil {
		return nil, nil, invalid
	}
	origin, transport, err := validateLoginClient(req.Client, req.Origin)
	if err != nil {
		return nil, nil, err
	}
	verification, err := json.Marshal(passwordChangeVerificationBody{req.CurrentPassword, "identity.password.verify", "identity.password.change", "local-password-change"})
	if err != nil || len(verification) > maximumPasswordLoginBytes {
		return nil, nil, invalid
	}
	change, err := json.Marshal(passwordChangeBody{NewPassword: req.NewPassword, SessionDisposition: req.SessionDisposition})
	// Native verification's proofID equals its canonical CommandID (22 plain
	// bytes), so reserve it before sending even the current password.
	if err != nil || len(change)+22 > maximumPasswordLoginBytes {
		return nil, nil, invalid
	}
	return origin, transport, nil
}

func verifyPasswordChange(ctx context.Context, client *http.Client, origin *url.URL, req PasswordChangeRequest) (string, error) {
	body, err := json.Marshal(passwordChangeVerificationBody{req.CurrentPassword, "identity.password.verify", "identity.password.change", "local-password-change"})
	if err != nil {
		return "", identity.InvalidInputError{Field: "password_change"}
	}
	verificationClient := *client
	// This native endpoint never changes browser custody. http.Client applies
	// Set-Cookie before it returns the response, so let verification borrow
	// the original request cookies without granting writes to its jar.
	verificationClient.Jar = passwordVerificationJar{original: client.Jar}
	response, err := passwordChangePost(ctx, &verificationClient, origin, "/v1/password/verify", body, req.Synchronizer, "")
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return "", errors.New("identitytest: password change verification denied")
	}
	body, err = readVerifiedUserBody(ctx, response)
	if err != nil {
		return "", err
	}
	var verified struct {
		Verified      bool               `json:"verified"`
		CommandID     identity.CommandID `json:"commandID"`
		CommitOutcome string             `json:"commitOutcome"`
		Error         string             `json:"error"`
		Proof         *struct {
			ProofID  string `json:"proofID"`
			Purpose  string `json:"purpose"`
			Action   string `json:"action"`
			Audience string `json:"audience"`
		} `json:"proof"`
	}
	invalid := errors.New("identitytest: password change verification invalid")
	if len(body) > maximumPasswordLoginBytes || json.Unmarshal(body, &verified) != nil || !verified.Verified || verified.CommitOutcome != "committed" || verified.Error != "" || verified.Proof == nil || len(response.Header.Values("Set-Cookie")) != 0 || len(response.Header.Values("X-CSRF-Token")) != 0 {
		return "", invalid
	}
	proof := verified.Proof
	if proof.Purpose != "identity.password.verify" || proof.Action != "identity.password.change" || proof.Audience != "local-password-change" || proof.ProofID != string(verified.CommandID) {
		return "", invalid
	}
	if _, err := identity.ParseCommandID(proof.ProofID); err != nil {
		return "", invalid
	}
	return proof.ProofID, nil
}

type passwordVerificationJar struct{ original http.CookieJar }

func (jar passwordVerificationJar) Cookies(origin *url.URL) []*http.Cookie {
	return jar.original.Cookies(origin)
}

func (passwordVerificationJar) SetCookies(*url.URL, []*http.Cookie) {}

func passwordChangePost(ctx context.Context, client *http.Client, origin *url.URL, path string, body []byte, synchronizer, key string) (*http.Response, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, origin.String()+path, bytes.NewReader(body))
	if err != nil {
		return nil, identity.InvalidInputError{Field: "password_change"}
	}
	request.Header.Set("Origin", origin.String())
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-CSRF-Token", synchronizer)
	if key != "" {
		request.Header.Set("Idempotency-Key", key)
	}
	// Keyed replacement is server-idempotent, not permission for net/http to
	// replay a sent credential-bearing body after a connection failure.
	request.GetBody = nil
	response, err := client.Do(request)
	if err != nil {
		return nil, passwordLoginError(ctx)
	}
	return response, nil
}
