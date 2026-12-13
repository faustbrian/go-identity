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

// EmailOTPChangeRequest consumes an original genuine already-committed native
// fresh-password email change. FlowID, OriginCommandID and AddressID are its
// unchanged session flow, origin command and pending candidate, not newly
// generated authority. Client and Origin retain PasswordLoginRequest's verified
// loopback TLS, original isolated standard browser jar and immutable caller
// configuration contract. The jar must contain the original ordinary session
// and signed device cookie; CSRF is its original native synchronizer. SendKey
// is the caller's original stable Send key. No input creates or renews proof.
//
// Capture is called synchronously once only after the documented committed Send
// receipt discloses its canonical command. It must read only that command's
// original delivered code from the private disposable fixture and honor the
// bounded context. The helper cannot interrupt an uncooperative callback.
// Ownership of returned code bytes transfers to the helper, which clears them
// even on failure. Do not retain, log or concurrently mutate them. Native
// confirmation alone owns code binding, expiry, consumption and replacement.
type EmailOTPChangeRequest struct {
	Client          *http.Client
	Origin          string
	CSRF            string
	FlowID          string
	OriginCommandID identity.CommandID
	AddressID       identity.IdentifierID
	SendKey         string
	Capture         func(context.Context, identity.CommandID) ([]byte, error)
}

// Format withholds browser, candidate, command and synchronizer custody.
func (EmailOTPChangeRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.EmailOTPChangeRequest([REDACTED])")
}

// MarshalJSON denies implicit export of original change and browser custody.
func (EmailOTPChangeRequest) MarshalJSON() ([]byte, error) {
	return nil, errors.New("identitytest: email OTP change serialization denied")
}

// MarshalText denies implicit textual export of original change custody.
func (EmailOTPChangeRequest) MarshalText() ([]byte, error) {
	return nil, errors.New("identitytest: email OTP change serialization denied")
}

type emailOTPChangeSendBody struct {
	FlowID          string                `json:"flowID"`
	OriginCommandID identity.CommandID    `json:"originCommandID"`
	AddressID       identity.IdentifierID `json:"addressID"`
}

type emailOTPChangeConfirmBody struct {
	FlowID        string             `json:"flowID"`
	SendCommandID identity.CommandID `json:"sendCommandID"`
	Code          string             `json:"code"`
}

// IdentitytestEmailOTPChange sends one keyed /v1/otp/email-change-request using
// the original committed change, then captures one original delivered code and
// submits /v1/otp/email-change-confirm once without an idempotency key. It is
// unavailable outside tests. It does not issue preauth, acquire fresh-password
// authority, create candidates, select routes, retry, follow redirects, recover
// uncertainty, replace cookies or renew native validity. Earlier refusal,
// malformed or uncertain Send and capture failure stop before confirmation.
//
// The final response is returned unread and unchanged, including native denial,
// redirect and unknown outcome. Nil error means HTTP completion, not a primary
// replacement. Assert native commitment and the genuine original candidate; do
// not retry a consuming confirmation to determine its outcome. Never log the
// response, whose Request retains code and original browser custody.
//
// Both requests and final body reads share the existing eight-second bound;
// earlier caller/client deadlines win. Consumed bodies are limited to 16 KiB
// and closed. The caller owns prompt final body closure. Test cleanup also
// closes it, clears helper-owned wire copies, cancels remaining IO and closes
// only cloned idle connections. It does not clear or refresh the caller's jar.
// Errors contain only fixed stage text or context errors, never HTTP or capture
// details. Caller-owned strings remain the caller's responsibility.
func IdentitytestEmailOTPChange(owner testing.TB, ctx context.Context, req EmailOTPChangeRequest) (*http.Response, error) {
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
	origin, transport, err := validateEmailOTPChange(req)
	if err != nil {
		return nil, err
	}
	ctx, cancel, client := newLoginClient(owner, ctx, req.Client, transport)
	// The selected change profile never emits credentials (http/otp/README.md).
	// Borrow exact original cookies but do not let an invalid response replace
	// the caller's browser authority before its receipt can be checked.
	client.Jar = emailOTPChangeJar{original: req.Client.Jar}
	command, err := emailOTPChangeSend(ctx, client, origin, req)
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
		return nil, errors.New("identitytest: email OTP change capture unavailable")
	}
	// The consuming HTTP owner uses auth.NewOneTimeCode's 4..128 visible-ASCII
	// envelope. Keep the exact code, without selecting or normalizing a profile.
	if len(code) < 4 || len(code) > 128 {
		cancel()
		return nil, identity.InvalidInputError{Field: "change"}
	}
	for _, symbol := range code {
		if symbol < 0x21 || symbol > 0x7e {
			cancel()
			return nil, identity.InvalidInputError{Field: "change"}
		}
	}
	body, err := json.Marshal(emailOTPChangeConfirmBody{req.FlowID, command, string(code)})
	if err != nil || len(body) > maximumPasswordLoginBytes {
		clear(body)
		cancel()
		return nil, identity.InvalidInputError{Field: "change"}
	}
	response, err := emailOTPChangePost(ctx, client, origin, "/v1/otp/email-change-confirm", body, req.CSRF, "")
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

type emailOTPChangeJar struct{ original http.CookieJar }

func (j emailOTPChangeJar) Cookies(u *url.URL) []*http.Cookie { return j.original.Cookies(u) }
func (emailOTPChangeJar) SetCookies(*url.URL, []*http.Cookie) {}

func validateEmailOTPChange(req EmailOTPChangeRequest) (*url.URL, *http.Transport, error) {
	invalid := identity.InvalidInputError{Field: "change"}
	if req.Capture == nil || len(req.FlowID) < 1 || len(req.FlowID) > 128 {
		return nil, nil, invalid
	}
	// This selected HTTP operation documents flowID as 1..128 visible ASCII
	// (http/otp/email_verification_feature.go), not as a preauth ID.
	for _, symbol := range []byte(req.FlowID) {
		if symbol < 0x21 || symbol > 0x7e {
			return nil, nil, invalid
		}
	}
	if _, err := identity.ParseCommandID(string(req.OriginCommandID)); err != nil {
		return nil, nil, invalid
	}
	if _, err := identity.ParseIdentifierID(string(req.AddressID)); err != nil {
		return nil, nil, invalid
	}
	if _, err := identity.NewIdempotencyKey([]byte(req.SendKey)); err != nil {
		return nil, nil, invalid
	}
	if _, err := session.ParseCSRFToken(req.CSRF); err != nil {
		return nil, nil, invalid
	}
	return validateLoginClient(req.Client, req.Origin)
}

func emailOTPChangeSend(ctx context.Context, client *http.Client, origin *url.URL, req EmailOTPChangeRequest) (identity.CommandID, error) {
	body, err := json.Marshal(emailOTPChangeSendBody{req.FlowID, req.OriginCommandID, req.AddressID})
	defer clear(body)
	if err != nil || len(body) > maximumPasswordLoginBytes {
		return "", identity.InvalidInputError{Field: "change"}
	}
	response, err := emailOTPChangePost(ctx, client, origin, "/v1/otp/email-change-request", body, req.CSRF, req.SendKey)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusAccepted {
		return "", errors.New("identitytest: email OTP change Send denied")
	}
	wire, err := io.ReadAll(io.LimitReader(response.Body, maximumPasswordLoginBytes+1))
	defer clear(wire)
	if err != nil {
		return "", passwordLoginError(ctx)
	}
	var sent struct {
		Accepted      *bool  `json:"accepted"`
		Changed       *bool  `json:"changed"`
		CommandID     string `json:"commandID"`
		CommitOutcome string `json:"commitOutcome"`
		Error         string `json:"error"`
	}
	invalid := errors.New("identitytest: email OTP change Send invalid")
	decoder := json.NewDecoder(bytes.NewReader(wire))
	decoder.DisallowUnknownFields()
	if len(wire) > maximumPasswordLoginBytes || !utf8.Valid(wire) || decoder.Decode(&sent) != nil || decoder.Decode(new(any)) != io.EOF || sent.Accepted == nil || !*sent.Accepted || sent.Changed == nil || *sent.Changed || sent.CommitOutcome != "committed" || sent.Error != "" || len(response.Header.Values("Set-Cookie")) != 0 || len(response.Header.Values("X-CSRF-Token")) != 0 {
		return "", invalid
	}
	command, err := identity.ParseCommandID(sent.CommandID)
	if err != nil {
		return "", invalid
	}
	return command, nil
}

func emailOTPChangePost(ctx context.Context, client *http.Client, origin *url.URL, path string, body []byte, csrf, key string) (*http.Response, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, origin.String()+path, bytes.NewReader(body))
	if err != nil {
		return nil, identity.InvalidInputError{Field: "change"}
	}
	request.Header.Set("Origin", origin.String())
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-CSRF-Token", csrf)
	if key != "" {
		request.Header.Set("Idempotency-Key", key)
	}
	// Preserve native keyed Send without permitting net/http to replay a body
	// after a lost connection. Consuming confirmation never has a request key.
	request.GetBody = nil
	response, err := client.Do(request)
	if err != nil {
		return nil, passwordLoginError(ctx)
	}
	return response, nil
}
