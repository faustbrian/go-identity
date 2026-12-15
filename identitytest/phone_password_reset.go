package identitytest

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"testing"
	"unicode/utf8"

	identity "github.com/faustbrian/go-identity"
)

// PhonePasswordResetRequest selects one native phone password-reset request.
// Client and Origin have PasswordLoginRequest's verified loopback TLS, original
// isolated standard cookie jar and no-concurrent-mutation requirements. The jar
// must already hold the original phone-reset preauth and signed device cookies
// from the same browser. FlowID is that issued preauth, not a session ID.
// CommandID, RiskIssuanceCommandID and RequestKey are the caller's original
// attempt identities; preserve them, the exact number and browser after uncertain
// IO. Number selects the unchanged international ASCII dial-string profile;
// native policy alone owns number validity and eligibility.
type PhonePasswordResetRequest struct {
	Client                *http.Client
	Origin                string
	FlowID                identity.PreAuthTransactionID
	CommandID             identity.CommandID
	RiskIssuanceCommandID identity.CommandID
	RequestKey            string
	Number                string
}

// Format withholds the original browser, number and attempt custody.
func (PhonePasswordResetRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.PhonePasswordResetRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed fixture custody.
func (PhonePasswordResetRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "phone_password_reset_serialization"}
}

// MarshalText denies implicit textual export of borrowed fixture custody.
func (PhonePasswordResetRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "phone_password_reset_serialization"}
}

// PhonePasswordResetCompleteRequest selects one native reset completion using
// PhonePasswordResetRequest's original browser and flow. Token and PhoneCode are
// the original capability and code captured from that disposable fixture's two
// private SMS deliveries. TOTPCode is the original independent confirmed TOTP
// factor's code, not an SMS substitute. The caller owns exact delivery selection;
// the request acknowledgment cannot correlate or prove delivery. No URL is
// fetched, code generated, challenge renewed or native authority inferred here.
//
// CommandID and RiskIssuanceCommandID are the original completion attempt's
// distinct canonical identities. Native replay requires every original input,
// including the new password and codes, unchanged. There is deliberately no
// Idempotency-Key: the native completion command owns replay identity.
type PhonePasswordResetCompleteRequest struct {
	Client                *http.Client
	Origin                string
	FlowID                identity.PreAuthTransactionID
	CommandID             identity.CommandID
	RiskIssuanceCommandID identity.CommandID
	Token                 string
	PhoneCode             string
	TOTPCode              string
	NewPassword           string
}

// Format withholds proof, codes, password, attempt and browser custody.
func (PhonePasswordResetCompleteRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.PhonePasswordResetCompleteRequest([REDACTED])")
}

// MarshalJSON denies implicit export of original reset credentials.
func (PhonePasswordResetCompleteRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "phone_password_reset_serialization"}
}

// MarshalText denies implicit textual export of original reset credentials.
func (PhonePasswordResetCompleteRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "phone_password_reset_serialization"}
}

// IdentitytestPhonePasswordResetRequest sends exactly one native POST
// /v1/phone/password-reset-request with the caller's original jar, exact Origin,
// command/risk/flow/number JSON and required Idempotency-Key. It is unavailable
// outside tests. It never issues preauth/device custody, retries, follows
// redirects, captures SMS, changes credentials or continues to completion.
// Native response cookies follow the original jar's policy.
//
// The response is returned unread and unchanged, including denials, redirects
// and uncertain results. Nil error means only HTTP completion. Even an accepted
// 202 is enumeration-safe public acknowledgment, NOT commitment, eligibility or
// delivery evidence. The caller must assert native outcomes, close the body
// promptly and own any deliberate original-input retry. Never log the response:
// its Request retains private fixture and browser custody.
//
// Earlier context/client deadlines win over the shared eight-second maximum,
// including response reads. Encoded requests are bounded to 16 KiB. Test cleanup
// closes the response, clears helper-owned wire bytes, cancels remaining IO and
// closes only cloned idle connections, not the original jar or server records.
// Errors expose only fixed text or original context errors, never transport,
// response, URL, number, key or credential details. Failure is not rollback.
func IdentitytestPhonePasswordResetRequest(owner testing.TB, ctx context.Context, req PhonePasswordResetRequest) (*http.Response, error) {
	if err := phoneVerificationOwner(owner, ctx); err != nil {
		return nil, err
	}
	invalid := identity.InvalidInputError{Field: "phone_password_reset"}
	if !phonePasswordResetAttempt(req.FlowID, req.CommandID, req.RiskIssuanceCommandID) || !phoneVerificationInternationalNumber(req.Number) {
		return nil, invalid
	}
	if _, err := identity.NewIdempotencyKey([]byte(req.RequestKey)); err != nil {
		return nil, invalid
	}
	body, err := json.Marshal(struct {
		CommandID             identity.CommandID            `json:"commandID"`
		RiskIssuanceCommandID identity.CommandID            `json:"riskIssuanceCommandID"`
		FlowID                identity.PreAuthTransactionID `json:"flowID"`
		Number                string                        `json:"number"`
	}{req.CommandID, req.RiskIssuanceCommandID, req.FlowID, req.Number})
	if err != nil {
		return nil, invalid
	}
	return postPhonePasswordReset(owner, ctx, req.Client, req.Origin, "/v1/phone/password-reset-request", req.RequestKey, body)
}

// IdentitytestPhonePasswordResetComplete sends exactly one native POST
// /v1/phone/password-reset-complete with the original capability, SMS code,
// independent TOTP code, new password and command/risk/flow identities. It sends
// no Idempotency-Key, Authorization or CSRF header and has the request helper's
// unread-response, deadline, cleanup and caller-owned-retry contracts. Native
// completion alone owns eligibility, all proof binding/expiry/consumption,
// password screening, atomic credential replacement and session revocation.
// Nil error does not establish any of those effects or authenticate a session.
func IdentitytestPhonePasswordResetComplete(owner testing.TB, ctx context.Context, req PhonePasswordResetCompleteRequest) (*http.Response, error) {
	if err := phoneVerificationOwner(owner, ctx); err != nil {
		return nil, err
	}
	invalid := identity.InvalidInputError{Field: "phone_password_reset"}
	if !phonePasswordResetAttempt(req.FlowID, req.CommandID, req.RiskIssuanceCommandID) {
		return nil, invalid
	}
	if len(req.Token) < 32 || len(req.Token) > 4096 || !utf8.ValidString(req.Token) {
		return nil, invalid
	}
	if !phonePasswordResetCode(req.PhoneCode) || !phonePasswordResetCode(req.TOTPCode) {
		return nil, invalid
	}
	if len(req.NewPassword) == 0 || len(req.NewPassword) > maximumPasswordLoginBytes || !utf8.ValidString(req.NewPassword) {
		return nil, invalid
	}
	body, err := json.Marshal(struct {
		CommandID             identity.CommandID            `json:"commandID"`
		RiskIssuanceCommandID identity.CommandID            `json:"riskIssuanceCommandID"`
		FlowID                identity.PreAuthTransactionID `json:"flowID"`
		Token                 string                        `json:"token"`
		PhoneCode             string                        `json:"phoneCode"`
		TOTPCode              string                        `json:"totpCode"`
		NewPassword           string                        `json:"newPassword"`
	}{req.CommandID, req.RiskIssuanceCommandID, req.FlowID, req.Token, req.PhoneCode, req.TOTPCode, req.NewPassword})
	if err != nil {
		return nil, invalid
	}
	return postPhonePasswordReset(owner, ctx, req.Client, req.Origin, "/v1/phone/password-reset-complete", "", body)
}

func phonePasswordResetAttempt(flow identity.PreAuthTransactionID, command, issuance identity.CommandID) bool {
	if _, err := identity.ParsePreAuthTransactionID(string(flow)); err != nil {
		return false
	}
	if _, err := identity.ParseCommandID(string(command)); err != nil {
		return false
	}
	if _, err := identity.ParseCommandID(string(issuance)); err != nil {
		return false
	}
	return command != issuance
}

func phonePasswordResetCode(code string) bool {
	// The native OneTimeCode decoder admits 4..128 visible ASCII bytes, not
	// just six decimal digits. Preserve leading zeros and the original profile.
	if len(code) < 4 || len(code) > 128 {
		return false
	}
	for i := range len(code) {
		if code[i] < '!' || code[i] > '~' {
			return false
		}
	}
	return true
}

func postPhonePasswordReset(owner testing.TB, ctx context.Context, original *http.Client, originValue, path, key string, body []byte) (*http.Response, error) {
	if len(body) > maximumPasswordLoginBytes {
		clear(body)
		return nil, identity.InvalidInputError{Field: "phone_password_reset"}
	}
	origin, transport, err := validateLoginClient(original, originValue)
	if err != nil {
		clear(body)
		return nil, err
	}
	ctx, cancel, client := newLoginClient(owner, ctx, original, transport)
	owner.Cleanup(func() { clear(body) })
	response, err := loginPost(ctx, client, origin, path, body, key)
	if err != nil {
		clear(body)
		cancel()
		return nil, err
	}
	owner.Cleanup(func() { _ = response.Body.Close() })
	return response, nil
}
