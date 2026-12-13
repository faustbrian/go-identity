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
	"unicode/utf8"

	identity "github.com/faustbrian/go-identity"
)

// PhoneOTPLoginRequest selects only the Reference baseline's native phone OTP
// signin. Client and Origin have PasswordLoginRequest's verified loopback TLS,
// original isolated standard cookie jar and no-concurrent-mutation contract.
// Number must be the exact already verified disposable fixture number; it is
// sent unchanged, not normalized or used to establish phone ownership. Remember
// explicitly selects browser (false) or persistent (true) native preauth policy.
// SendKey is the caller's original stable native Send key, never replaced here.
//
// Capture is called synchronously once, only after an accepted, committed Send
// returns its canonical command. It must read only that exact disposable
// fixture's original SMS capture for that command, not a stale or unrelated
// delivery. It must honor the bounded context and return; the helper cannot
// interrupt a callback that ignores cancellation. Ownership of returned code
// bytes transfers to the helper, which clears them even on callback failure.
// Do not retain, log or concurrently mutate them. Native signin alone owns
// command/code binding, expiry and consumption; Send is not delivery or login.
type PhoneOTPLoginRequest struct {
	Client   *http.Client
	Origin   string
	Number   string
	Remember bool
	SendKey  string
	Capture  func(context.Context, identity.CommandID) ([]byte, error)
}

// Format withholds fixture, caller key and original browser custody.
func (PhoneOTPLoginRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.PhoneOTPLoginRequest([REDACTED])")
}

// MarshalJSON denies implicit export of fixture and browser custody.
func (PhoneOTPLoginRequest) MarshalJSON() ([]byte, error) {
	return nil, errors.New("identitytest: phone OTP login serialization denied")
}

// MarshalText denies implicit textual export of original fixture custody.
func (PhoneOTPLoginRequest) MarshalText() ([]byte, error) {
	return nil, errors.New("identitytest: phone OTP login serialization denied")
}

type phoneOTPLoginSendBody struct {
	FlowID identity.PreAuthTransactionID `json:"flowID"`
	Number string                        `json:"number"`
}

type phoneOTPLoginSigninBody struct {
	FlowID        identity.PreAuthTransactionID `json:"flowID"`
	SendCommandID identity.CommandID            `json:"sendCommandID"`
	Code          string                        `json:"code"`
}

// IdentitytestPhoneOTPLogin performs one method=phone-otp native preauth, one
// keyed /v1/phone/send-signin request, one original-command Capture callback and
// one /v1/phone/signin. It is unavailable outside tests. It borrows the original
// browser jar and exact Origin, cloning only the client/transport. It never
// creates accounts, verifies phones, retries, follows redirects, registers
// routes, chooses another authentication method or bypasses native admission.
// Earlier denials, malformed/unknown commitment and capture failures stop the
// dialog without a successor request, second callback or replacement Send.
//
// The final *http.Response is returned unread and unchanged, including native
// denial, challenge, redirect and uncertain outcomes. Nil error means only HTTP
// completion, not authentication or commitment. Assert the native outcome
// before adopting its original cookie with NewSessionFixture. Its Request can
// retain code and browser custody and must never be logged.
//
// The dialog and final response reads share an eight-second maximum; earlier
// caller/client deadlines win. Consumed bodies are bounded to the baseline's
// 16 KiB envelope and closed. The caller owns prompt final body closure and
// server logout. Test cleanup closes the body, clears helper-owned wire copies,
// cancels remaining IO and closes only cloned idle connections. It neither
// clears the caller's jar nor renews native code/session expiry. Errors contain
// only fixed stage text or context errors, never callback or HTTP details.
func IdentitytestPhoneOTPLogin(owner testing.TB, ctx context.Context, req PhoneOTPLoginRequest) (*http.Response, error) {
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
	origin, transport, err := validatePhoneOTPLogin(req)
	if err != nil {
		return nil, err
	}
	ctx, cancel, client := newLoginClient(owner, ctx, req.Client, transport)
	flow, err := phoneOTPLoginPreauth(ctx, client, origin, req)
	if err != nil {
		cancel()
		return nil, err
	}
	command, err := phoneOTPLoginSend(ctx, client, origin, req, flow)
	if err != nil {
		cancel()
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		cancel()
		return nil, err
	}
	code, err := req.Capture(ctx, command)
	defer clear(code)
	if ctx.Err() != nil {
		cancel()
		return nil, ctx.Err()
	}
	if err != nil {
		cancel()
		return nil, errors.New("identitytest: phone OTP capture unavailable")
	}
	// http/otp.Signin decodes through auth.NewOneTimeCode's native 4..128
	// visible-ASCII envelope. Do not select or normalize an OTP profile here.
	if len(code) < 4 || len(code) > 128 {
		cancel()
		return nil, identity.InvalidInputError{Field: "login"}
	}
	for _, symbol := range code {
		if symbol < 0x21 || symbol > 0x7e {
			cancel()
			return nil, identity.InvalidInputError{Field: "login"}
		}
	}
	body, err := json.Marshal(phoneOTPLoginSigninBody{flow, command, string(code)})
	if err != nil || len(body) > maximumPasswordLoginBytes {
		clear(body)
		cancel()
		return nil, identity.InvalidInputError{Field: "login"}
	}
	response, err := loginPost(ctx, client, origin, "/v1/phone/signin", body, "")
	if err != nil {
		clear(body)
		cancel()
		return nil, err
	}
	owner.Cleanup(func() {
		_ = response.Body.Close()
		clear(body)
	})
	return response, nil
}

func validatePhoneOTPLogin(req PhoneOTPLoginRequest) (*url.URL, *http.Transport, error) {
	invalid := identity.InvalidInputError{Field: "login"}
	if req.Capture == nil || len(req.Number) < 1 || len(req.Number) > 1024 || !utf8.ValidString(req.Number) {
		return nil, nil, invalid
	}
	if _, err := identity.NewIdempotencyKey([]byte(req.SendKey)); err != nil {
		return nil, nil, invalid
	}
	return validateLoginClient(req.Client, req.Origin)
}

func phoneOTPLoginPreauth(ctx context.Context, client *http.Client, origin *url.URL, req PhoneOTPLoginRequest) (identity.PreAuthTransactionID, error) {
	requestBody, err := json.Marshal(struct {
		Method     string `json:"method"`
		Identifier string `json:"identifier"`
		Remember   bool   `json:"remember"`
	}{Method: "phone-otp", Identifier: req.Number, Remember: req.Remember})
	defer clear(requestBody)
	if err != nil || len(requestBody) > maximumPasswordLoginBytes {
		return "", identity.InvalidInputError{Field: "login"}
	}
	response, err := loginPost(ctx, client, origin, "/v1/session/preauth-issue", requestBody, "")
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return "", errors.New("identitytest: phone OTP preauth denied")
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maximumPasswordLoginBytes+1))
	defer clear(body)
	if err != nil {
		return "", passwordLoginError(ctx)
	}
	var flow struct {
		Issued        bool   `json:"issued"`
		FlowID        string `json:"flowID"`
		CommitOutcome string `json:"commitOutcome"`
		Error         string `json:"error"`
	}
	invalid := errors.New("identitytest: phone OTP preauth invalid")
	if len(body) > maximumPasswordLoginBytes || !utf8.Valid(body) || json.Unmarshal(body, &flow) != nil || !flow.Issued || flow.CommitOutcome != "committed" || flow.Error != "" {
		return "", invalid
	}
	id, err := identity.ParsePreAuthTransactionID(flow.FlowID)
	if err != nil {
		return "", invalid
	}
	return id, nil
}

func phoneOTPLoginSend(ctx context.Context, client *http.Client, origin *url.URL, req PhoneOTPLoginRequest, flow identity.PreAuthTransactionID) (identity.CommandID, error) {
	requestBody, err := json.Marshal(phoneOTPLoginSendBody{flow, req.Number})
	defer clear(requestBody)
	if err != nil || len(requestBody) > maximumPasswordLoginBytes {
		return "", identity.InvalidInputError{Field: "login"}
	}
	response, err := loginPost(ctx, client, origin, "/v1/phone/send-signin", requestBody, req.SendKey)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusAccepted {
		return "", errors.New("identitytest: phone OTP Send denied")
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maximumPasswordLoginBytes+1))
	defer clear(body)
	if err != nil {
		return "", passwordLoginError(ctx)
	}
	var sent struct {
		Accepted      bool   `json:"accepted"`
		CommandID     string `json:"commandID"`
		CommitOutcome string `json:"commitOutcome"`
		Error         string `json:"error"`
	}
	invalid := errors.New("identitytest: phone OTP Send invalid")
	if len(body) > maximumPasswordLoginBytes || !utf8.Valid(body) || json.Unmarshal(body, &sent) != nil || !sent.Accepted || sent.CommitOutcome != "committed" || sent.Error != "" || len(response.Header.Values("Set-Cookie")) != 0 || response.Header.Get("X-CSRF-Token") != "" {
		return "", invalid
	}
	command, err := identity.ParseCommandID(sent.CommandID)
	if err != nil {
		return "", invalid
	}
	return command, nil
}
