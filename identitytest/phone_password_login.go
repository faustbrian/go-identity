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

// PhonePasswordLoginRequest selects only the existing Reference baseline's
// public verified-phone/password preauth and signin dialog. Client and Origin
// have PasswordLoginRequest's verified loopback TLS, isolated standard cookie
// jar and no-concurrent-mutation requirements. CallbackURL is empty or an
// absolute same-origin path without query/fragment; the server must select it.
//
// PhoneNumber is sent unchanged as the preauth identifier and signin phoneNumber.
// The server owns its configured phone-number profile and verification policy;
// this helper does not canonicalize a number or establish phone ownership.
// Remember is optional: nil preserves the native default, false requests a
// browser session, and true requests a persistent session. The helper captures
// that choice once for both requests. All credentials belong to a disposable
// local fixture. Never log the returned response: its Request can retain them.
type PhonePasswordLoginRequest struct {
	Client      *http.Client
	Origin      string
	PhoneNumber string
	Password    string
	CallbackURL string
	Remember    *bool
}

// Format prevents diagnostics from traversing credentials and client custody.
func (PhonePasswordLoginRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.PhonePasswordLoginRequest([REDACTED])")
}

// MarshalJSON denies implicit export of the original credential custody.
func (PhonePasswordLoginRequest) MarshalJSON() ([]byte, error) {
	return nil, errors.New("identitytest: phone password login serialization denied")
}

// MarshalText denies implicit export of the original credential custody.
func (PhonePasswordLoginRequest) MarshalText() ([]byte, error) {
	return nil, errors.New("identitytest: phone password login serialization denied")
}

// Projection of http/password's phone-specific native request. It deliberately
// has no identifier alias, endpoint selector, CAPTCHA or alternate preauth mode.
type phonePasswordLoginBody struct {
	FlowID      identity.PreAuthTransactionID `json:"flowID"`
	PhoneNumber string                        `json:"phoneNumber"`
	Password    string                        `json:"password"`
	CallbackURL string                        `json:"callbackURL"`
	Remember    *bool                         `json:"remember,omitempty"`
}

// IdentitytestPhonePasswordLogin performs one native phone-password preauth and
// one /v1/phone/password-signin request with the original jar and exact Origin.
// It is unavailable outside tests. It does not create accounts, verify phones,
// retry, follow redirects, select other login methods or bypass admission.
// Password submission requires an issued, committed canonical preauth flow.
//
// The final *http.Response is returned unread and unchanged, including native
// denials, challenges, redirects, TLS and cookies. A nil error means only HTTP
// completion, not authentication or commitment. Assert the native outcome before
// adopting its original cookie with NewSessionFixture.
//
// The entire dialog and final response reads share an eight-second maximum;
// earlier caller deadlines and shorter client timeouts win. Consumed preauth
// and encoded request bodies are bounded to the baseline's 16 KiB envelope.
// The caller owns prompt response-body closure and server logout. Test cleanup
// closes the body, cancels IO and closes only cloned idle connections; it does
// not clear the original jar or change the caller's client. Errors contain only
// fixed stage text or context errors, never credentials, URLs or response data.
func IdentitytestPhonePasswordLogin(owner testing.TB, ctx context.Context, req PhonePasswordLoginRequest) (*http.Response, error) {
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
	if req.Remember != nil {
		remember := *req.Remember
		req.Remember = &remember
	}
	origin, transport, err := validatePhonePasswordLogin(req)
	if err != nil {
		return nil, err
	}
	ctx, cancel, client := newLoginClient(owner, ctx, req.Client, transport)
	flow, err := phonePasswordLoginPreauth(ctx, client, origin, req.PhoneNumber, req.Remember)
	if err != nil {
		cancel()
		return nil, err
	}
	body, err := json.Marshal(phonePasswordLoginBody{flow, req.PhoneNumber, req.Password, req.CallbackURL, req.Remember})
	if err != nil || len(body) > maximumPasswordLoginBytes {
		cancel()
		return nil, identity.InvalidInputError{Field: "login"}
	}
	response, err := loginPost(ctx, client, origin, "/v1/phone/password-signin", body, "")
	if err != nil {
		cancel()
		return nil, err
	}
	owner.Cleanup(func() { _ = response.Body.Close() })
	return response, nil
}

func validatePhonePasswordLogin(req PhonePasswordLoginRequest) (*url.URL, *http.Transport, error) {
	// The native phone request shares password signin's trust, callback and
	// bounded identifier contract (http/password/signin_wire.go). Preserve the
	// supplied identifier rather than imposing another NumberPolicy here.
	origin, transport, err := validatePasswordLogin(PasswordLoginRequest{
		Client: req.Client, Origin: req.Origin, Identifier: req.PhoneNumber,
		Password: req.Password, CallbackURL: req.CallbackURL, Remember: req.Remember,
	})
	if err != nil {
		return nil, nil, err
	}
	// phoneNumber is a different wire key from identifier. Bound its actual JSON
	// before preauth; the canonical native flow adds 22 bytes (identity/id.go).
	body, err := json.Marshal(phonePasswordLoginBody{PhoneNumber: req.PhoneNumber, Password: req.Password, CallbackURL: req.CallbackURL, Remember: req.Remember})
	if err != nil || len(body)+22 > maximumPasswordLoginBytes {
		return nil, nil, identity.InvalidInputError{Field: "login"}
	}
	return origin, transport, nil
}

func phonePasswordLoginPreauth(ctx context.Context, client *http.Client, origin *url.URL, phone string, remember *bool) (identity.PreAuthTransactionID, error) {
	body, err := json.Marshal(struct {
		Method     string `json:"method"`
		Identifier string `json:"identifier"`
		Remember   *bool  `json:"remember,omitempty"`
	}{Method: "phone-password", Identifier: phone, Remember: remember})
	if err != nil || len(body) > maximumPasswordLoginBytes {
		return "", identity.InvalidInputError{Field: "login"}
	}
	response, err := loginPost(ctx, client, origin, "/v1/session/preauth-issue", body, "")
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return "", errors.New("identitytest: phone password preauth denied")
	}
	body, err = readVerifiedUserBody(ctx, response)
	if err != nil {
		return "", err
	}
	var flow struct {
		Issued        bool   `json:"issued"`
		FlowID        string `json:"flowID"`
		CommitOutcome string `json:"commitOutcome"`
		Error         string `json:"error"`
	}
	invalid := errors.New("identitytest: phone password preauth invalid")
	if len(body) > maximumPasswordLoginBytes || json.Unmarshal(body, &flow) != nil || !flow.Issued || flow.CommitOutcome != "committed" || flow.Error != "" {
		return "", invalid
	}
	id, err := identity.ParsePreAuthTransactionID(flow.FlowID)
	if err != nil {
		return "", invalid
	}
	return id, nil
}
