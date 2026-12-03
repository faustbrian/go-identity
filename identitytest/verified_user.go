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

	identity "github.com/faustbrian/go-identity"
)

// VerifiedUserRequest selects the Reference baseline's verification-required
// password signup, not a session or administrative account factory. Client and
// Origin must meet PasswordLoginRequest's verified loopback TLS and isolated
// browser requirements. The helper borrows that jar and clones only the client
// and transport. Do not mutate them or share the jar with a concurrent dialog.
//
// Recipient, Password and SignupKey are caller-owned disposable fixture inputs.
// Use a fresh exact recipient and stable signup key, with no pending/concurrent
// signup or verification. Capture must read that same fixture's private mailbox.
// Existing live verification mail is rejected before HTTP, but the mailbox has
// no signup-command metadata and cannot prove a later delivery's provenance.
// Native confirmation, not capture, owns token scope and one-time consumption.
type VerifiedUserRequest struct {
	Client    *http.Client
	Origin    string
	Recipient string
	Password  string
	SignupKey string
	Capture   VerificationMailCapture
}

// VerifiedUserResult identifies the subject disclosed by one fresh, committed
// public verification confirmation. UserID is canonical metadata, not a session,
// current account eligibility, authentication proof or authorization capability.
// The caller owns the isolated database/account lifetime; test cleanup does not
// delete server records or invalidate this historical identifier.
type VerifiedUserResult struct {
	UserID identity.UserID
}

// Format prevents diagnostics from traversing private fixture inputs.
func (VerifiedUserRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.VerifiedUserRequest([REDACTED])")
}

// MarshalJSON denies implicit export of credentials, client and mailbox custody.
func (VerifiedUserRequest) MarshalJSON() ([]byte, error) {
	return nil, errors.New("identitytest: verified user serialization denied")
}

// MarshalText denies implicit export of fixture inputs.
func (VerifiedUserRequest) MarshalText() ([]byte, error) {
	return nil, errors.New("identitytest: verified user serialization denied")
}

// Format keeps subject metadata out of incidental fixture diagnostics.
func (VerifiedUserResult) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.VerifiedUserResult([REDACTED])")
}

type verifiedUserSignupBody struct {
	FlowID      identity.PreAuthTransactionID `json:"flowID"`
	Email       string                        `json:"email"`
	Password    string                        `json:"password"`
	CallbackURL string                        `json:"callbackURL"`
}

// IdentitytestVerifiedUser performs one named signup preauth, one keyed public
// password signup and one captured-token confirmation using the original browser
// and exact Origin. It is unavailable outside tests. Both callbacks are fixed
// to the baseline: /confirm and verification-link /email/confirm. It creates
// exactly one confirmation CommandID and requires that exact committed response.
// No alternate route, database write, provider, session or bypass is selected.
//
// Every prerequisite and confirmation must succeed freshly and unambiguously;
// unknown commitment, replay, redirects and malformed/unsafe mail fail closed
// without retry or recovery. A failure is not proof of rollback: signup or
// verification may already have committed, and the original key must be retained.
// The returned subject is only the native confirmation snapshot, not login.
//
// All IO is bounded by the shared eight-second helper deadline or the earlier
// caller deadline. Response bodies are bounded and closed. Cleanup immediately
// owns cancellation and cloned idle connections, not the original jar, mailbox
// or server records. Errors and formatting never disclose credentials, keys,
// recipient, request/response bodies, origins or transport diagnostics.
func IdentitytestVerifiedUser(owner testing.TB, ctx context.Context, req VerifiedUserRequest) (VerifiedUserResult, error) {
	if !testing.Testing() || owner == nil || (reflect.ValueOf(owner).Kind() == reflect.Pointer && reflect.ValueOf(owner).IsNil()) {
		return VerifiedUserResult{}, identity.InvalidInputError{Field: "owner"}
	}
	owner.Helper()
	if ctx == nil {
		return VerifiedUserResult{}, identity.InvalidInputError{Field: "context"}
	}
	if err := ctx.Err(); err != nil {
		return VerifiedUserResult{}, err
	}
	origin, transport, err := validateVerifiedUser(req)
	if err != nil {
		return VerifiedUserResult{}, err
	}
	ctx, cancel, client := newLoginClient(owner, ctx, req.Client, transport)
	defer cancel()
	callback, err := canonicalVerificationCallback(origin.String() + "/email/confirm")
	if err != nil {
		return VerifiedUserResult{}, identity.InvalidInputError{Field: "user"}
	}
	if err := req.Capture.state.check(ctx); err != nil {
		return VerifiedUserResult{}, err
	}
	previous, err := req.Capture.state.scan(ctx, req.Recipient, callback)
	if err != nil {
		return VerifiedUserResult{}, err
	}
	if previous.token != "" {
		return VerifiedUserResult{}, identity.ConflictError{}
	}
	command, err := identity.NewCommandID()
	if err != nil {
		return VerifiedUserResult{}, identity.UnavailableError{}
	}
	flow, err := verifiedUserPreauth(ctx, client, origin)
	if err != nil {
		return VerifiedUserResult{}, err
	}
	if err := verifiedUserSignup(ctx, client, origin, req, flow); err != nil {
		return VerifiedUserResult{}, err
	}
	verification, err := req.Capture.Wait(ctx, VerificationMailRequest{Recipient: req.Recipient, CallbackURL: callback.String()})
	if err != nil {
		return VerifiedUserResult{}, err
	}
	token, err := verification.Token()
	if err != nil {
		return VerifiedUserResult{}, err
	}
	return verifiedUserConfirm(ctx, client, origin, req.Recipient, token, command)
}

func validateVerifiedUser(req VerifiedUserRequest) (*url.URL, *http.Transport, error) {
	invalid := identity.InvalidInputError{Field: "user"}
	if req.Capture.state == nil || len(req.Recipient) < 1 || len(req.Recipient) > 1024 || len(req.Password) < 1 || len(req.Password) > maximumPasswordLoginBytes {
		return nil, nil, invalid
	}
	if _, err := identity.NewIdempotencyKey([]byte(req.SignupKey)); err != nil {
		return nil, nil, invalid
	}
	origin, transport, err := validateLoginClient(req.Client, req.Origin)
	if err != nil {
		return nil, nil, err
	}
	// The native baseline caps the encoded request at 16 KiB. JSON escaping
	// counts too; a canonical flow adds 22 unescaped bytes (identity/id.go).
	body, err := json.Marshal(verifiedUserSignupBody{Email: req.Recipient, Password: req.Password, CallbackURL: origin.String() + "/confirm"})
	if err != nil || len(body)+22 > maximumPasswordLoginBytes {
		return nil, nil, invalid
	}
	return origin, transport, nil
}

func verifiedUserPreauth(ctx context.Context, client *http.Client, origin *url.URL) (identity.PreAuthTransactionID, error) {
	response, err := loginPost(ctx, client, origin, "/v1/session/preauth-issue", []byte(`{"method":"signup"}`), "")
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return "", errors.New("identitytest: verified user preauth denied")
	}
	body, err := readVerifiedUserBody(ctx, response)
	if err != nil {
		return "", err
	}
	var flow struct {
		Issued        bool   `json:"issued"`
		FlowID        string `json:"flowID"`
		CommitOutcome string `json:"commitOutcome"`
		Error         string `json:"error"`
	}
	if len(body) > maximumPasswordLoginBytes || json.Unmarshal(body, &flow) != nil || !flow.Issued || flow.CommitOutcome != "committed" || flow.Error != "" {
		return "", errors.New("identitytest: verified user preauth invalid")
	}
	id, err := identity.ParsePreAuthTransactionID(flow.FlowID)
	if err != nil {
		return "", errors.New("identitytest: verified user preauth invalid")
	}
	return id, nil
}

func verifiedUserSignup(ctx context.Context, client *http.Client, origin *url.URL, req VerifiedUserRequest, flow identity.PreAuthTransactionID) error {
	body, err := json.Marshal(verifiedUserSignupBody{flow, req.Recipient, req.Password, origin.String() + "/confirm"})
	if err != nil || len(body) > maximumPasswordLoginBytes {
		return identity.InvalidInputError{Field: "user"}
	}
	response, err := loginPost(ctx, client, origin, "/v1/password/signup", body, req.SignupKey)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return errors.New("identitytest: verified user signup denied")
	}
	body, err = readVerifiedUserBody(ctx, response)
	if err != nil {
		return err
	}
	var signup struct {
		VerificationRequired bool   `json:"verificationRequired"`
		CommandID            string `json:"commandID"`
		CommitOutcome        string `json:"commitOutcome"`
		Replayed             bool   `json:"replayed"`
		Error                string `json:"error"`
	}
	if len(body) > maximumPasswordLoginBytes || json.Unmarshal(body, &signup) != nil || !signup.VerificationRequired || signup.CommitOutcome != "committed" || signup.Replayed || signup.Error != "" || len(response.Header.Values("Set-Cookie")) != 0 || response.Header.Get("X-CSRF-Token") != "" {
		return errors.New("identitytest: verified user signup invalid")
	}
	if _, err := identity.ParseCommandID(signup.CommandID); err != nil {
		return errors.New("identitytest: verified user signup invalid")
	}
	return nil
}

func verifiedUserConfirm(ctx context.Context, client *http.Client, origin *url.URL, recipient, token string, command identity.CommandID) (VerifiedUserResult, error) {
	body, err := json.Marshal(struct {
		Token     string             `json:"token"`
		Callback  string             `json:"callback"`
		CommandID identity.CommandID `json:"commandID"`
	}{token, origin.String() + "/confirm", command})
	if err != nil || len(body) > maximumPasswordLoginBytes {
		return VerifiedUserResult{}, identity.InvalidInputError{Field: "user"}
	}
	response, err := loginPost(ctx, client, origin, "/v1/email/verification-confirm", body, "")
	if err != nil {
		return VerifiedUserResult{}, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return VerifiedUserResult{}, errors.New("identitytest: verified user confirmation denied")
	}
	body, err = readVerifiedUserBody(ctx, response)
	if err != nil {
		return VerifiedUserResult{}, err
	}
	// http/email.ConfirmedAddress discloses a snapshot, not AddressView or a
	// session. Email is optional; do not infer a value from undisclosed metadata.
	var confirmed struct {
		Confirmed     bool               `json:"confirmed"`
		CommandID     identity.CommandID `json:"commandID"`
		CommitOutcome string             `json:"commitOutcome"`
		Replayed      bool               `json:"replayed"`
		Error         string             `json:"error"`
		Signin        *json.RawMessage   `json:"signin"`
		Address       *struct {
			UserID string `json:"userID"`
			Email  string `json:"email"`
		} `json:"address"`
	}
	invalid := errors.New("identitytest: verified user confirmation invalid")
	if len(body) > maximumPasswordLoginBytes || json.Unmarshal(body, &confirmed) != nil || !confirmed.Confirmed || confirmed.CommandID != command || confirmed.CommitOutcome != "committed" || confirmed.Replayed || confirmed.Error != "" || confirmed.Signin != nil || confirmed.Address == nil || len(response.Header.Values("Set-Cookie")) != 0 || response.Header.Get("X-CSRF-Token") != "" {
		return VerifiedUserResult{}, invalid
	}
	if confirmed.Address.Email != "" && confirmed.Address.Email != recipient {
		return VerifiedUserResult{}, invalid
	}
	user, err := identity.ParseSubjectID(confirmed.Address.UserID)
	if err != nil {
		return VerifiedUserResult{}, invalid
	}
	return VerifiedUserResult{UserID: identity.UserID(user)}, nil
}

func readVerifiedUserBody(ctx context.Context, response *http.Response) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(response.Body, maximumPasswordLoginBytes+1))
	if err != nil {
		return nil, passwordLoginError(ctx)
	}
	return body, nil
}
