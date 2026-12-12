package identitytest

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// PhoneVerificationSendRequest selects one native existing-account phone
// enrollment send. Client and Origin use PasswordLoginRequest's verified
// loopback TLS profile. Session is the original adopted ordinary session for
// that origin; Client.Jar is neither read nor updated. Device borrows the exact
// parsed original __Host-identity_device Set-Cookie from the same browser's
// deliberate native initialization, retaining its security and expiry metadata.
// Structural checks do not authenticate that cookie; only the server does.
//
// FlowID is the original session ID, not a new command. Number is an unchanged
// ASCII international E.164 dial string; native policy owns number validity.
// ProofID is the preissued native proof for identity.phone.send-verification.
// CSRF is the original session's current native synchronizer. RequestKey is the
// explicit original HTTP-token send key. Preserve every original input after
// uncertain IO. Do not mutate borrowed inputs or client configuration during use.
type PhoneVerificationSendRequest struct {
	Client     *http.Client
	Origin     string
	Session    SessionFixture
	Device     *http.Cookie
	CSRF       string
	RequestKey string
	FlowID     string
	Number     string
	ProofID    string
}

// Format withholds phone, proof, key, synchronizer and browser custody.
func (PhoneVerificationSendRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.PhoneVerificationSendRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed credentials and intent.
func (PhoneVerificationSendRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "phone_verification_send_serialization"}
}

// MarshalText denies implicit textual export of borrowed credentials and intent.
func (PhoneVerificationSendRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "phone_verification_send_serialization"}
}

// PhoneVerificationRequest selects one counted native phone verification
// attempt. Client, Origin, Session and CSRF have PhoneVerificationSendRequest's
// custody requirements. FlowID is the original session ID; SendCommandID is the
// exact original native send command returned to the caller. Code is borrowed
// original challenge custody: 4..128 visible ASCII bytes, preserving leading
// zeros, as accepted by http/phone's native OneTimeCode decoder. The server alone
// owns comparison, attempts, expiry, consumption and authority. There is no
// device, idempotency key, new command, version or recovery selection here.
type PhoneVerificationRequest struct {
	Client        *http.Client
	Origin        string
	Session       SessionFixture
	CSRF          string
	FlowID        string
	SendCommandID identity.CommandID
	Code          string
}

// Format withholds code, challenge, synchronizer and original session custody.
func (PhoneVerificationRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.PhoneVerificationRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed credentials and intent.
func (PhoneVerificationRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "phone_verification_serialization"}
}

// MarshalText denies implicit textual export of borrowed credentials and intent.
func (PhoneVerificationRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "phone_verification_serialization"}
}

// IdentitytestPhoneVerificationSend sends exactly one native POST
// /v1/phone/send-verification with flowID/number/proofID JSON, exact Origin,
// original ordinary session and native device cookies, caller CSRF and explicit
// send Idempotency-Key. It is unavailable outside tests. It never issues a
// proof, initializes a device, sends a verification attempt, follows redirects,
// retries, resends, interprets authority or adopts replacement cookies.
//
// The original response is returned unread and untouched, including denials,
// redirects and uncertain outcomes. Nil error means HTTP completed, not that an
// SMS was delivered or enrollment committed. The caller must interpret native
// results and promptly close the body. Never log or serialize the response:
// its Request retains phone, proof, key, cookies and synchronizer. The helper
// neither consumes nor adopts response cookies, CSRF, challenge or proof data.
//
// Earlier context/client deadlines win over the shared eight-second bound,
// including response reads. Test cleanup closes the response, cancels remaining
// IO and closes only cloned idle connections, not borrowed custody or the server
// session. Errors disclose only fixed text or original context errors, never
// private inputs, URLs, transport details or response data. Uncertain IO does
// not prove rollback; any intentional original-key retry remains caller-owned.
func IdentitytestPhoneVerificationSend(owner testing.TB, ctx context.Context, req PhoneVerificationSendRequest) (*http.Response, error) {
	if err := phoneVerificationOwner(owner, ctx); err != nil {
		return nil, err
	}
	invalid := identity.InvalidInputError{Field: "phone_verification_send"}
	body, err := phoneVerificationSendBody(req)
	if err != nil {
		return nil, err
	}
	if _, err := identity.NewIdempotencyKey([]byte(req.RequestKey)); err != nil {
		return nil, invalid
	}
	device, err := originalPhoneVerificationDevice(req.Device)
	if err != nil {
		return nil, err
	}
	return postPhoneVerification(owner, ctx, req.Client, req.Origin, req.Session, req.CSRF,
		"/v1/phone/send-verification", req.RequestKey, &device, body)
}

// IdentitytestPhoneVerification sends exactly one native POST /v1/phone/verify
// with flowID/sendCommandID/code JSON and only the original ordinary session,
// exact Origin and caller CSRF. Each call is a new native counted attempt, not
// an idempotent retry. It never adds a device or key, computes a code, selects
// recovery, resends, retries or continues the enrollment workflow. Its unread
// response, deadlines, cleanup, no-adoption and diagnostic contracts are those
// of IdentitytestPhoneVerificationSend. Nil error does not establish verification
// or a durable identifier effect; native results remain caller-owned.
func IdentitytestPhoneVerification(owner testing.TB, ctx context.Context, req PhoneVerificationRequest) (*http.Response, error) {
	if err := phoneVerificationOwner(owner, ctx); err != nil {
		return nil, err
	}
	body, err := phoneVerificationBody(req)
	if err != nil {
		return nil, err
	}
	return postPhoneVerification(owner, ctx, req.Client, req.Origin, req.Session, req.CSRF,
		"/v1/phone/verify", "", nil, body)
}

func phoneVerificationOwner(owner testing.TB, ctx context.Context) error {
	if !testing.Testing() || owner == nil || (reflect.ValueOf(owner).Kind() == reflect.Pointer && reflect.ValueOf(owner).IsNil()) {
		return identity.InvalidInputError{Field: "owner"}
	}
	owner.Helper()
	if ctx == nil {
		return identity.InvalidInputError{Field: "context"}
	}
	return ctx.Err()
}

func phoneVerificationSendBody(req PhoneVerificationSendRequest) ([]byte, error) {
	invalid := identity.InvalidInputError{Field: "phone_verification_send"}
	if !phoneVerificationFlowID(req.FlowID) || !phoneVerificationInternationalNumber(req.Number) {
		return nil, invalid
	}
	if _, err := identity.ParseCommandID(req.ProofID); err != nil {
		return nil, invalid
	}
	return json.Marshal(struct {
		FlowID  string `json:"flowID"`
		Number  string `json:"number"`
		ProofID string `json:"proofID"`
	}{req.FlowID, req.Number, req.ProofID})
}

func phoneVerificationBody(req PhoneVerificationRequest) ([]byte, error) {
	invalid := identity.InvalidInputError{Field: "phone_verification"}
	if !phoneVerificationFlowID(req.FlowID) || len(req.Code) < 4 || len(req.Code) > 128 {
		return nil, invalid
	}
	if _, err := identity.ParseCommandID(string(req.SendCommandID)); err != nil {
		return nil, invalid
	}
	// http/phone uses auth.NewOneTimeCode, not a six-digit-only client policy.
	for i := range len(req.Code) {
		if req.Code[i] < '!' || req.Code[i] > '~' {
			return nil, invalid
		}
	}
	return json.Marshal(struct {
		FlowID        string             `json:"flowID"`
		SendCommandID identity.CommandID `json:"sendCommandID"`
		Code          string             `json:"code"`
	}{req.FlowID, req.SendCommandID, req.Code})
}

func phoneVerificationFlowID(id string) bool {
	// otp.NewSessionSendFlow admits bounded UTF-8 session IDs, not command IDs.
	if len(id) == 0 || len(id) > 128 || !utf8.ValidString(id) {
		return false
	}
	for _, r := range id {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func phoneVerificationInternationalNumber(number string) bool {
	// This finite consumer selects phone.NumberPolicy's ASCII international
	// profile, without normalizing or importing the server's number authority.
	if len(number) < 2 || len(number) > 16 || number[0] != '+' || number[1] == '0' {
		return false
	}
	for i := 1; i < len(number); i++ {
		if number[i] < '0' || number[i] > '9' {
			return false
		}
	}
	return true
}

func originalPhoneVerificationDevice(original *http.Cookie) (http.Cookie, error) {
	invalid := identity.InvalidInputError{Field: "phone_verification_device"}
	if original == nil || original.Valid() != nil || original.Name != "__Host-identity_device" || original.Path != "/" || original.Domain != "" || !original.Secure || !original.HttpOnly || original.Partitioned || original.Quoted || len(original.Unparsed) != 0 {
		return http.Cookie{}, invalid
	}
	// session.BrowserDeviceCodec issues exactly this native persistent profile
	// and a canonical 85-byte token. Shape is not signature or origin validation.
	if original.SameSite != http.SameSiteLaxMode && original.SameSite != http.SameSiteStrictMode || original.MaxAge < 3600 || original.MaxAge > 7*24*3600 || original.Expires.IsZero() || len(original.Value) != 114 {
		return http.Cookie{}, invalid
	}
	wire, err := base64.RawURLEncoding.Strict().DecodeString(original.Value)
	if err != nil || len(wire) != 85 {
		return http.Cookie{}, invalid
	}
	if !time.Now().Before(original.Expires) {
		return http.Cookie{}, identity.ConflictError{}
	}
	return http.Cookie{Name: original.Name, Value: original.Value}, nil
}

func postPhoneVerification(owner testing.TB, ctx context.Context, original *http.Client, selectedOrigin string, fixture SessionFixture, csrf, path, key string, device *http.Cookie, body []byte) (*http.Response, error) {
	invalid := identity.InvalidInputError{Field: "phone_verification"}
	if _, err := session.ParseCSRFToken(csrf); err != nil {
		return nil, invalid
	}
	origin, transport, err := validateVerifiedLoopbackClient(original, selectedOrigin)
	if err != nil {
		return nil, invalid
	}
	cookie, err := originalRefreshCookie(fixture, origin)
	if err != nil {
		return nil, err
	}
	// SessionFixture validates host-cookie custody, not which native profile
	// its policy names. Keep this caller on the ordinary-session selection.
	if !isOriginalAuditReadCookie(cookie.Name) || cookie.Name == "__Host-identity_device" {
		return nil, invalid
	}
	if _, err := session.ParseToken(cookie.Value); err != nil {
		return nil, invalid
	}
	ctx, cancel, client := newLoginClient(owner, ctx, original, transport)
	client.Jar = nil
	response, err := sendPhoneVerification(owner, ctx, client, origin, csrf, path, key, cookie, device, body)
	if err != nil {
		cancel()
		return nil, err
	}
	return response, nil
}

// Only the two typed operations select these fixed routes and closed bodies.
func sendPhoneVerification(owner testing.TB, ctx context.Context, client *http.Client, origin *url.URL, csrf, path, key string, cookie http.Cookie, device *http.Cookie, body []byte) (*http.Response, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, origin.String()+path, bytes.NewReader(body))
	if err != nil {
		return nil, identity.InvalidInputError{Field: "phone_verification"}
	}
	request.Header.Set("Origin", origin.String())
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-CSRF-Token", csrf)
	if key != "" {
		request.Header.Set("Idempotency-Key", key)
	}
	request.AddCookie(&cookie)
	if device != nil {
		request.AddCookie(device)
	}
	// A send key coordinates original native intent, not net/http's replay of
	// a proof/code-bearing POST after uncertain IO. Retry remains caller-owned.
	request.GetBody = nil
	response, err := client.Do(request)
	if err != nil {
		return nil, passwordLoginError(ctx)
	}
	owner.Cleanup(func() { _ = response.Body.Close() })
	return response, nil
}
