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

// PhoneSignupRequest selects only the Reference baseline's public SMS signup.
// Client and Origin have PasswordLoginRequest's verified loopback TLS, original
// isolated standard cookie jar and no-concurrent-mutation requirements. Native
// preauth supplies the original flow/device cookies to that jar; the helper
// neither creates nor replaces them. An ambient ordinary session can select
// enrollment instead of signup; no alternative browser or fallback is created.
// Number is the unchanged disposable fixture input, bounded to the demonstrated
// Reference phone-signup profile's 64 bytes. Native policy owns normalization,
// eligibility and ownership. Remember explicitly selects browser (false) or
// persistent (true) preauth policy. SendKey is the caller's original stable
// HTTP-token Send key, never generated or replaced here.
//
// Capture runs synchronously once, after accepted committed Send returns its
// canonical command. It must read only that exact disposable fixture's original
// private SMS capture for that command, honor the bounded context and return.
// A callback that ignores cancellation cannot be interrupted. Ownership of
// returned code bytes transfers to the helper, which clears them even when
// Capture fails; do not retain, log or concurrently mutate them. Only native
// Verify owns code binding, expiry, consumption and initial-account issuance.
type PhoneSignupRequest struct {
	Client   *http.Client
	Origin   string
	Number   string
	Remember bool
	SendKey  string
	Capture  func(context.Context, identity.CommandID) ([]byte, error)
}

// Format withholds fixture, original key, callback and browser custody.
func (PhoneSignupRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.PhoneSignupRequest([REDACTED])")
}

// MarshalJSON denies implicit fixture and browser-custody export.
func (PhoneSignupRequest) MarshalJSON() ([]byte, error) {
	return nil, errors.New("identitytest: phone signup serialization denied")
}

// MarshalText denies implicit textual export of original signup custody.
func (PhoneSignupRequest) MarshalText() ([]byte, error) {
	return nil, errors.New("identitytest: phone signup serialization denied")
}

// IdentitytestPhoneSignup performs one method=phone-signup preauth, one keyed
// POST /v1/phone/send-verification, one original-command Capture and one unkeyed
// POST /v1/phone/verify. It is unavailable outside tests. It borrows the original
// jar and exact Origin, cloning only the client/transport. It never signs or
// mints credentials, follows redirects, retries, resends, selects enrollment or
// another authentication method, or bypasses native routes. Earlier denials,
// invalid/unknown commitment and capture failures stop before successor work.
//
// The final response is returned unread and unchanged, including denial,
// redirect and uncertain outcomes. Nil error proves only HTTP completion, not
// account creation, verification or session commitment. Assert the native
// outcome before adopting its original cookie with NewSessionFixture. Its
// Request can retain code/browser custody and must never be logged. Any
// deliberate original-input retry remains caller-owned; Verify is a new native
// counted attempt, not an idempotent retry or outcome-recovery operation.
//
// The dialog and final response reads share an eight-second maximum; earlier
// caller/client deadlines win. Consumed bodies are bounded to 16 KiB and closed.
// The caller owns prompt final body closure and server logout. Test cleanup
// closes the final body, clears helper-owned wire bytes, cancels remaining IO
// and closes only cloned idle connections, not the original jar or server
// session. Errors disclose fixed stage text or original context errors, never
// callback/transport details, numbers, codes, URLs, keys or cookie values.
func IdentitytestPhoneSignup(owner testing.TB, ctx context.Context, req PhoneSignupRequest) (*http.Response, error) {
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
	origin, transport, err := validatePhoneSignup(req)
	if err != nil {
		return nil, err
	}
	ctx, cancel, client := newLoginClient(owner, ctx, req.Client, transport)
	flow, err := phoneSignupPreauth(ctx, client, origin, req)
	if err != nil {
		cancel()
		return nil, err
	}
	command, err := phoneSignupSend(ctx, client, origin, req, flow)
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
		return nil, errors.New("identitytest: phone signup capture unavailable")
	}
	// http/phone's signup decoder uses the native 4..128 visible-ASCII
	// OneTimeCode envelope, not a client-selected six-digit OTP profile.
	if len(code) < 4 || len(code) > 128 {
		cancel()
		return nil, identity.InvalidInputError{Field: "phone_signup"}
	}
	for _, symbol := range code {
		if symbol < '!' || symbol > '~' {
			cancel()
			return nil, identity.InvalidInputError{Field: "phone_signup"}
		}
	}
	body, err := json.Marshal(struct {
		FlowID        identity.PreAuthTransactionID `json:"flowID"`
		SendCommandID identity.CommandID            `json:"sendCommandID"`
		Code          string                        `json:"code"`
	}{flow, command, string(code)})
	if err != nil || len(body) > maximumPasswordLoginBytes {
		clear(body)
		cancel()
		return nil, identity.InvalidInputError{Field: "phone_signup"}
	}
	response, err := loginPost(ctx, client, origin, "/v1/phone/verify", body, "")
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

func validatePhoneSignup(req PhoneSignupRequest) (*url.URL, *http.Transport, error) {
	invalid := identity.InvalidInputError{Field: "phone_signup"}
	// reference/phone_signup_https_integration_test.go selects this 64-byte
	// NumberPolicy input bound; canonicalization remains server-owned.
	if req.Capture == nil || len(req.Number) < 1 || len(req.Number) > 64 || !utf8.ValidString(req.Number) {
		return nil, nil, invalid
	}
	if _, err := identity.NewIdempotencyKey([]byte(req.SendKey)); err != nil {
		return nil, nil, invalid
	}
	return validateLoginClient(req.Client, req.Origin)
}

func phoneSignupPreauth(ctx context.Context, client *http.Client, origin *url.URL, req PhoneSignupRequest) (identity.PreAuthTransactionID, error) {
	requestBody, err := json.Marshal(struct {
		Method     string `json:"method"`
		Identifier string `json:"identifier"`
		Remember   bool   `json:"remember"`
	}{Method: "phone-signup", Identifier: req.Number, Remember: req.Remember})
	defer clear(requestBody)
	if err != nil || len(requestBody) > maximumPasswordLoginBytes {
		return "", identity.InvalidInputError{Field: "phone_signup"}
	}
	response, err := loginPost(ctx, client, origin, "/v1/session/preauth-issue", requestBody, "")
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return "", errors.New("identitytest: phone signup preauth denied")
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
	invalid := errors.New("identitytest: phone signup preauth invalid")
	if len(body) > maximumPasswordLoginBytes || !utf8.Valid(body) || json.Unmarshal(body, &flow) != nil || !flow.Issued || flow.CommitOutcome != "committed" || flow.Error != "" {
		return "", invalid
	}
	id, err := identity.ParsePreAuthTransactionID(flow.FlowID)
	if err != nil {
		return "", invalid
	}
	return id, nil
}

func phoneSignupSend(ctx context.Context, client *http.Client, origin *url.URL, req PhoneSignupRequest, flow identity.PreAuthTransactionID) (identity.CommandID, error) {
	requestBody, err := json.Marshal(struct {
		FlowID identity.PreAuthTransactionID `json:"flowID"`
		Number string                        `json:"number"`
	}{flow, req.Number})
	defer clear(requestBody)
	if err != nil || len(requestBody) > maximumPasswordLoginBytes {
		return "", identity.InvalidInputError{Field: "phone_signup"}
	}
	response, err := loginPost(ctx, client, origin, "/v1/phone/send-verification", requestBody, req.SendKey)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusAccepted {
		return "", errors.New("identitytest: phone signup Send denied")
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
	invalid := errors.New("identitytest: phone signup Send invalid")
	if len(body) > maximumPasswordLoginBytes || !utf8.Valid(body) || json.Unmarshal(body, &sent) != nil || !sent.Accepted || sent.CommitOutcome != "committed" || sent.Error != "" || len(response.Header.Values("Set-Cookie")) != 0 || response.Header.Get("X-CSRF-Token") != "" {
		return "", invalid
	}
	command, err := identity.ParseCommandID(sent.CommandID)
	if err != nil {
		return "", invalid
	}
	return command, nil
}
