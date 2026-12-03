package identitytest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// PasswordResetRequest selects the existing Reference baseline's email password
// reset request and completion. Client and Origin must meet PasswordLoginRequest's
// verified loopback TLS and isolated browser requirements. The original jar must
// already hold the native browser-device cookie from a normal public dialog.
// This helper neither issues a preauth nor replaces missing browser custody.
// Do not mutate client configuration or share the jar with a concurrent dialog.
//
// Recipient, NewPassword, RequestKey and both canonical command IDs are borrowed
// disposable fixture inputs. Preserve these original values after any uncertain
// result. RequestKey is the native request Idempotency-Key; completion instead
// uses CompleteCommandID and forbids that header. Capture must read the same
// fixture's private mailbox. Use a fresh exact recipient with no pending or
// concurrent reset. The mailbox has no reset-command metadata and cannot prove
// that a later arriving delivery belongs to this request.
type PasswordResetRequest struct {
	Client            *http.Client
	Origin            string
	Recipient         string
	NewPassword       string
	RequestKey        string
	RequestCommandID  identity.CommandID
	CompleteCommandID identity.CommandID
	Capture           VerificationMailCapture
}

// Format prevents diagnostics from traversing credential and fixture custody.
func (PasswordResetRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.PasswordResetRequest([REDACTED])")
}

// MarshalJSON denies implicit export of private reset and browser inputs.
func (PasswordResetRequest) MarshalJSON() ([]byte, error) {
	return nil, errors.New("identitytest: password reset serialization denied")
}

// MarshalText denies implicit textual export of private reset inputs.
func (PasswordResetRequest) MarshalText() ([]byte, error) {
	return nil, errors.New("identitytest: password reset serialization denied")
}

type passwordResetRequestBody struct {
	CommandID   identity.CommandID `json:"commandID"`
	Identifier  string             `json:"identifier"`
	CallbackURL string             `json:"callbackURL"`
}

type passwordResetCompleteBody struct {
	CommandID   identity.CommandID `json:"commandID"`
	Token       string             `json:"token"`
	NewPassword string             `json:"newPassword"`
}

// IdentitytestPasswordReset performs exactly one keyed reset request followed by
// one freshly captured proof completion through the baseline's public routes.
// It is unavailable outside tests. The request must acknowledge a committed
// acceptance correlated to the original request attempt before capture proceeds.
// The callback is fixed to /reset and delivered proof endpoint to /password/reset.
// Recognized native signup links and sign-in codes may coexist; existing live
// reset proof, malformed mail and multiple current reset candidates fail closed.
// Native completion alone owns proof scope, eligibility and one-time consumption.
//
// The final *http.Response is untouched, including denials and redirects. A nil
// error means only that the HTTP dialog completed, not that reset committed,
// changed a credential or revoked a session. The caller must assert those native
// results. Failure is not rollback: preserve original keys and commands. There
// are no retries, redirects, account factories, direct storage calls or bypasses.
// The returned Request can retain proof/password custody and must not be logged.
//
// Earlier context deadlines win; all IO and final response reads share the
// password helper's eight-second maximum, and mail waiting has a five-second
// maximum. The caller owns prompt final-body closure and server-resource cleanup.
// Test cleanup closes the body, cancels remaining IO and closes only the cloned
// transport's idle connections, not the original jar, mailbox or server records.
// Errors contain only fixed stage text or context errors, never private HTTP,
// credential, recipient, path, key, origin or transport details.
func IdentitytestPasswordReset(owner testing.TB, ctx context.Context, req PasswordResetRequest) (*http.Response, error) {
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
	origin, transport, err := validatePasswordReset(req)
	if err != nil {
		return nil, err
	}
	ctx, cancel, client := newLoginClient(owner, ctx, req.Client, transport)
	// The verified origin has no path/query/fragment. Add only the baseline's
	// fixed endpoints, without accepting another caller-selected URL.
	resetEndpoint, signupEndpoint := *origin, *origin
	resetEndpoint.Path = "/password/reset"
	signupEndpoint.Path = "/email/confirm"
	if err := req.Capture.state.check(ctx); err != nil {
		cancel()
		return nil, err
	}
	previous, err := scanPasswordResetMail(ctx, req.Capture.state, req.Recipient, &resetEndpoint, &signupEndpoint)
	if err != nil {
		cancel()
		return nil, err
	}
	if previous.token != "" {
		cancel()
		return nil, identity.ConflictError{}
	}
	if err := requestPasswordReset(ctx, client, origin, req); err != nil {
		cancel()
		return nil, err
	}
	proof, err := waitPasswordResetMail(ctx, req.Capture.state, req.Recipient, &resetEndpoint, &signupEndpoint)
	if err != nil {
		cancel()
		return nil, err
	}
	token, err := proof.Token()
	if err != nil {
		cancel()
		return nil, err
	}
	body, err := json.Marshal(passwordResetCompleteBody{req.CompleteCommandID, token, req.NewPassword})
	if err != nil || len(body) > maximumPasswordLoginBytes {
		cancel()
		return nil, identity.InvalidInputError{Field: "reset"}
	}
	// http/password.ResetComplete forbids Idempotency-Key: its canonical body
	// command owns replay identity, unlike the request endpoint's keyed admission.
	response, err := loginPost(ctx, client, origin, "/v1/password/reset-complete", body, "")
	if err != nil {
		cancel()
		return nil, err
	}
	owner.Cleanup(func() { _ = response.Body.Close() })
	return response, nil
}

func validatePasswordReset(req PasswordResetRequest) (*url.URL, *http.Transport, error) {
	invalid := identity.InvalidInputError{Field: "reset"}
	if req.Capture.state == nil || len(req.Recipient) < 1 || len(req.Recipient) > 1024 || len(req.NewPassword) < 1 || len(req.NewPassword) > maximumPasswordLoginBytes {
		return nil, nil, invalid
	}
	if _, err := identity.NewIdempotencyKey([]byte(req.RequestKey)); err != nil {
		return nil, nil, invalid
	}
	if _, err := identity.ParseCommandID(string(req.RequestCommandID)); err != nil {
		return nil, nil, invalid
	}
	if _, err := identity.ParseCommandID(string(req.CompleteCommandID)); err != nil {
		return nil, nil, invalid
	}
	origin, transport, err := validateLoginClient(req.Client, req.Origin)
	if err != nil {
		return nil, nil, err
	}
	requestBody, err := json.Marshal(passwordResetRequestBody{req.RequestCommandID, req.Recipient, origin.String() + "/reset"})
	if err != nil || len(requestBody) > maximumPasswordLoginBytes {
		return nil, nil, invalid
	}
	completeBody, err := json.Marshal(passwordResetCompleteBody{CommandID: req.CompleteCommandID, NewPassword: req.NewPassword})
	// Reserve the native reset-complete decoder's 4096-byte maximum proof,
	// before making the request. Actual encoded completion is checked again.
	if err != nil || len(completeBody)+4096 > maximumPasswordLoginBytes {
		return nil, nil, invalid
	}
	return origin, transport, nil
}

func requestPasswordReset(ctx context.Context, client *http.Client, origin *url.URL, req PasswordResetRequest) error {
	body, err := json.Marshal(passwordResetRequestBody{req.RequestCommandID, req.Recipient, origin.String() + "/reset"})
	if err != nil {
		return identity.InvalidInputError{Field: "reset"}
	}
	response, err := loginPost(ctx, client, origin, "/v1/password/reset-request", body, req.RequestKey)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return errors.New("identitytest: password reset request denied")
	}
	body, err = readVerifiedUserBody(ctx, response)
	if err != nil {
		return err
	}
	var accepted struct {
		Accepted      bool               `json:"accepted"`
		CommandID     identity.CommandID `json:"commandID"`
		CommitOutcome string             `json:"commitOutcome"`
		Error         string             `json:"error"`
		Recovery      *struct {
			AttemptID identity.CommandID `json:"attemptID"`
		} `json:"recovery"`
	}
	invalid := errors.New("identitytest: password reset request invalid")
	if len(body) > maximumPasswordLoginBytes || json.Unmarshal(body, &accepted) != nil || !accepted.Accepted || accepted.CommitOutcome != "committed" || accepted.Error != "" || len(response.Header.Values("Set-Cookie")) != 0 || response.Header.Get("X-CSRF-Token") != "" {
		return invalid
	}
	// The native request key maps to the durable commandID. Only recovery's
	// attemptID is the commandID the browser supplied in its request body.
	if accepted.Recovery == nil || accepted.Recovery.AttemptID != req.RequestCommandID {
		return invalid
	}
	if _, err := identity.ParseCommandID(string(accepted.CommandID)); err != nil {
		return invalid
	}
	return nil
}

func scanPasswordResetMail(ctx context.Context, state *verificationMailState, recipient string, resetEndpoint, signupEndpoint *url.URL) (CapturedVerification, error) {
	var candidate CapturedVerification
	err := state.scanMessages(ctx, recipient, func(message capturedMailMessage) error {
		if baselineSigninCode(message) {
			return nil
		}
		// graph.go's reset and signup templates both render a bare link with
		// no subject. Recognize signup by its exact separate endpoint, not by
		// presence of a token or a looser URL/path match.
		if message.Subject != "" {
			return identity.ConflictError{}
		}
		if _, err := verificationToken(message.Body, signupEndpoint); err == nil {
			return nil
		}
		token, err := verificationToken(message.Body, resetEndpoint)
		// The native ResetComplete decoder rejects proofs outside 32..4096
		// bytes. Preserve delivered expiry; capture must not renew the grant.
		if err != nil || len(token) < 32 || candidate.token != "" {
			return identity.ConflictError{}
		}
		candidate = CapturedVerification{state: state, token: token, validUntil: message.ValidUntil}
		return nil
	})
	if err != nil {
		return CapturedVerification{}, err
	}
	return candidate, nil
}

func waitPasswordResetMail(ctx context.Context, state *verificationMailState, recipient string, resetEndpoint, signupEndpoint *url.URL) (CapturedVerification, error) {
	bounded, cancel := context.WithTimeout(ctx, maximumVerificationWait)
	defer cancel()
	ticker := time.NewTicker(verificationPollInterval)
	defer ticker.Stop()
	for {
		if err := state.check(bounded); err != nil {
			return CapturedVerification{}, err
		}
		candidate, err := scanPasswordResetMail(bounded, state, recipient, resetEndpoint, signupEndpoint)
		if err != nil {
			return CapturedVerification{}, err
		}
		if candidate.token != "" {
			if err := state.check(bounded); err != nil {
				return CapturedVerification{}, err
			}
			if _, err := candidate.Token(); err != nil {
				return CapturedVerification{}, err
			}
			return candidate, nil
		}
		select {
		case <-bounded.Done():
			return CapturedVerification{}, bounded.Err()
		case <-state.done:
			return CapturedVerification{}, identity.ConflictError{}
		case <-ticker.C:
		}
	}
}
