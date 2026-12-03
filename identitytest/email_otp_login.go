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

// EmailOTPLoginRequest selects only the Reference baseline's native email OTP
// sign-in dialog. Client and Origin have the same verified loopback transport,
// isolated browser jar and no-concurrent-mutation requirements as
// PasswordLoginRequest. The helper borrows that original jar and clones only
// the client/transport; it never creates another browser identity.
//
// Recipient must be an exact, already confirmed disposable fixture address.
// SendKey is the caller's stable native Send key, never generated or replaced
// here. Capture must read that same fixture's private Reference mailbox. Use a
// fresh recipient with no pending or concurrent OTP dialog. A live code already
// present before this call is rejected; the mailbox has no Send-command metadata
// and cannot prove that a later arriving code belongs to this Send command.
type EmailOTPLoginRequest struct {
	Client    *http.Client
	Origin    string
	Recipient string
	SendKey   string
	Capture   VerificationMailCapture
}

// Format prevents diagnostics from traversing fixture and credential custody.
func (EmailOTPLoginRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.EmailOTPLoginRequest([REDACTED])")
}

// MarshalJSON denies implicit export of the recipient, key or browser client.
func (EmailOTPLoginRequest) MarshalJSON() ([]byte, error) {
	return nil, errors.New("identitytest: email OTP login serialization denied")
}

// MarshalText denies implicit export of the request's credential custody.
func (EmailOTPLoginRequest) MarshalText() ([]byte, error) {
	return nil, errors.New("identitytest: email OTP login serialization denied")
}

type emailOTPLoginSendBody struct {
	FlowID identity.PreAuthTransactionID `json:"flowID"`
	Email  string                        `json:"email"`
}

type emailOTPLoginSigninBody struct {
	FlowID        identity.PreAuthTransactionID `json:"flowID"`
	SendCommandID identity.CommandID            `json:"sendCommandID"`
	Code          string                        `json:"code"`
}

// IdentitytestEmailOTPLogin performs one omitted-method native preauth, one
// keyed Send and one consuming email OTP signin, using the original browser
// cookies and exact Origin. It is unavailable outside tests. It never creates
// an account, supplies a replacement flow/code, retries, follows redirects,
// registers routes or bypasses native authorization.
//
// Preauth must issue a committed canonical flow, and Send must accept a committed
// canonical command, before WaitOTP selects the one current exact-recipient
// code. Recognized registration-link mail may coexist. Existing live code,
// malformed or ambiguous expected mail fails closed; the code's original
// delivered expiry is not renewed. Server signin owns code/command binding and
// consumption; mailbox capture alone cannot establish either.
//
// The final *http.Response is returned untouched, including denials/challenges
// and redirects. A nil error proves only that the HTTP dialog completed, not
// authentication or commitment. Assert its native outcome before adopting it.
// Its Request can retain code/body custody and must never be logged.
//
// The complete dialog and final body reads share the password helper's
// eight-second maximum, with earlier caller deadlines preserved. The caller
// owns prompt body closure and server logout. Test cleanup closes the final
// body, cancels remaining IO and closes only cloned idle connections; it does
// not clear the original jar or change caller-owned mail/server state. Errors
// contain fixed stage text or context errors, never fixture or HTTP details.
func IdentitytestEmailOTPLogin(owner testing.TB, ctx context.Context, req EmailOTPLoginRequest) (*http.Response, error) {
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
	origin, transport, err := validateEmailOTPLogin(req)
	if err != nil {
		return nil, err
	}
	ctx, cancel, client := newLoginClient(owner, ctx, req.Client, transport)
	callback, err := canonicalVerificationCallback(origin.String() + "/email/confirm")
	if err != nil {
		cancel()
		return nil, identity.InvalidInputError{Field: "login"}
	}
	if err := req.Capture.state.check(ctx); err != nil {
		cancel()
		return nil, err
	}
	previous, err := req.Capture.state.scanOTP(ctx, req.Recipient, callback)
	if err != nil {
		cancel()
		return nil, err
	}
	if previous.code != "" {
		cancel()
		return nil, identity.ConflictError{}
	}

	flow, err := emailOTPLoginPreauth(ctx, client, origin)
	if err != nil {
		cancel()
		return nil, err
	}
	command, err := emailOTPLoginSend(ctx, client, origin, req, flow)
	if err != nil {
		cancel()
		return nil, err
	}
	captured, err := req.Capture.WaitOTP(ctx, OTPMailRequest{Recipient: req.Recipient, VerificationCallbackURL: callback.String()})
	if err != nil {
		cancel()
		return nil, err
	}
	code, err := captured.Code()
	if err != nil {
		cancel()
		return nil, err
	}
	body, err := json.Marshal(emailOTPLoginSigninBody{flow, command, code})
	if err != nil || len(body) > maximumPasswordLoginBytes {
		cancel()
		return nil, identity.InvalidInputError{Field: "login"}
	}
	response, err := loginPost(ctx, client, origin, "/v1/otp/signin", body, "")
	if err != nil {
		cancel()
		return nil, err
	}
	owner.Cleanup(func() { _ = response.Body.Close() })
	return response, nil
}

func validateEmailOTPLogin(req EmailOTPLoginRequest) (*url.URL, *http.Transport, error) {
	invalid := identity.InvalidInputError{Field: "login"}
	if req.Capture.state == nil || len(req.Recipient) < 1 || len(req.Recipient) > 1024 {
		return nil, nil, invalid
	}
	if _, err := identity.NewIdempotencyKey([]byte(req.SendKey)); err != nil {
		return nil, nil, invalid
	}
	origin, transport, err := validateLoginClient(req.Client, req.Origin)
	if err != nil {
		return nil, nil, err
	}
	// Match the existing 16-KiB baseline request limit before any network IO;
	// the canonical native flow adds 22 unescaped bytes to this exact encoding.
	body, err := json.Marshal(emailOTPLoginSendBody{Email: req.Recipient})
	if err != nil || len(body)+22 > maximumPasswordLoginBytes {
		return nil, nil, invalid
	}
	return origin, transport, nil
}

func emailOTPLoginPreauth(ctx context.Context, client *http.Client, origin *url.URL) (identity.PreAuthTransactionID, error) {
	// http/session's native OTP profile is selected by omitting method, not by
	// inventing a named OTP method or sending method with an empty value.
	response, err := loginPost(ctx, client, origin, "/v1/session/preauth-issue", []byte(`{}`), "")
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return "", errors.New("identitytest: email OTP preauth denied")
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maximumPasswordLoginBytes+1))
	if err != nil {
		return "", passwordLoginError(ctx)
	}
	var flow struct {
		Issued        bool   `json:"issued"`
		FlowID        string `json:"flowID"`
		CommitOutcome string `json:"commitOutcome"`
		Error         string `json:"error"`
	}
	if len(body) > maximumPasswordLoginBytes || json.Unmarshal(body, &flow) != nil || !flow.Issued || flow.CommitOutcome != "committed" || flow.Error != "" {
		return "", errors.New("identitytest: email OTP preauth invalid")
	}
	id, err := identity.ParsePreAuthTransactionID(flow.FlowID)
	if err != nil {
		return "", errors.New("identitytest: email OTP preauth invalid")
	}
	return id, nil
}

func emailOTPLoginSend(ctx context.Context, client *http.Client, origin *url.URL, req EmailOTPLoginRequest, flow identity.PreAuthTransactionID) (identity.CommandID, error) {
	body, err := json.Marshal(emailOTPLoginSendBody{flow, req.Recipient})
	if err != nil || len(body) > maximumPasswordLoginBytes {
		return "", identity.InvalidInputError{Field: "login"}
	}
	response, err := loginPost(ctx, client, origin, "/v1/otp/send", body, req.SendKey)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusAccepted {
		return "", errors.New("identitytest: email OTP Send denied")
	}
	body, err = io.ReadAll(io.LimitReader(response.Body, maximumPasswordLoginBytes+1))
	if err != nil {
		return "", passwordLoginError(ctx)
	}
	var sent struct {
		Accepted      bool   `json:"accepted"`
		CommandID     string `json:"commandID"`
		CommitOutcome string `json:"commitOutcome"`
		Error         string `json:"error"`
	}
	if len(body) > maximumPasswordLoginBytes || json.Unmarshal(body, &sent) != nil || !sent.Accepted || sent.CommitOutcome != "committed" || sent.Error != "" || len(response.Header.Values("Set-Cookie")) != 0 || response.Header.Get("X-CSRF-Token") != "" {
		return "", errors.New("identitytest: email OTP Send invalid")
	}
	command, err := identity.ParseCommandID(sent.CommandID)
	if err != nil {
		return "", errors.New("identitytest: email OTP Send invalid")
	}
	return command, nil
}
