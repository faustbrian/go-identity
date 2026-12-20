package identitytest

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// MFATOTPURIRequest selects disclosure of an already-created pending enrollment.
// Client and Origin use PasswordLoginRequest's verified loopback TLS profile.
// Session and CSRF are the original ordinary session and synchronizer; CommandID
// and EnrollmentID are distinct canonical native identities. The caller owns
// original intent and any explicit recovery after uncertain IO. Do not mutate
// inputs or the client concurrently, or log request/response custody.
type MFATOTPURIRequest struct {
	Client       *http.Client
	Origin       string
	Session      SessionFixture
	CSRF         string
	CommandID    string
	EnrollmentID string
}

// Format withholds borrowed enrollment and session custody.
func (MFATOTPURIRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.MFATOTPURIRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed credentials and intent.
func (MFATOTPURIRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "mfa_totp_enrollment_serialization"}
}

// MarshalText denies implicit textual export of borrowed credentials and intent.
func (MFATOTPURIRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "mfa_totp_enrollment_serialization"}
}

// MFATOTPConfirmRequest selects confirmation of the original pending factor.
// Client, Origin, Session and CSRF have MFATOTPURIRequest's ownership semantics.
// CommandID and FactorID are distinct canonical native identities. Code is a
// caller-supplied disposable six- or eight-ASCII-digit authenticator observation,
// preserving leading zeros. The helper does not generate a code, secret or
// factor, or establish that the observation is valid. Native policy owns code
// comparison, replay, enrollment lifetime, atomic activation and authorization.
type MFATOTPConfirmRequest struct {
	Client    *http.Client
	Origin    string
	Session   SessionFixture
	CSRF      string
	CommandID string
	FactorID  string
	Code      string
}

// Format withholds borrowed authenticator, enrollment and session custody.
func (MFATOTPConfirmRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.MFATOTPConfirmRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed credentials and intent.
func (MFATOTPConfirmRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "mfa_totp_enrollment_serialization"}
}

// MarshalText denies implicit textual export of borrowed credentials and intent.
func (MFATOTPConfirmRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "mfa_totp_enrollment_serialization"}
}

// IdentitytestMFATOTPURI sends exactly one POST /v1/mfa/totp-uri with the
// original commandID/enrollmentID, cookie, Origin and CSRF. It is test-only,
// selects no enrollment or alternate authority and never retries, follows
// redirects, consults Client.Jar or makes the POST body replayable.
//
// The original response is returned unread, including denials, uncertainty and
// one-time URI delivery. Nil error means HTTP completed, not that disclosure
// committed. The caller must interpret and promptly close the response; never
// log or serialize it, as its body and Request can retain credentials. It does
// not adopt cookies, parse URI material or start confirmation. Earlier caller
// and client deadlines win over the shared eight-second bound, including body
// reads. Test cleanup closes responses, cancels IO and closes only cloned idle
// connections, without mutating the caller's client or revoking native state.
func IdentitytestMFATOTPURI(owner testing.TB, ctx context.Context, req MFATOTPURIRequest) (*http.Response, error) {
	if !distinctTOTPEnrollmentIDs(req.CommandID, req.EnrollmentID) {
		return nil, identity.InvalidInputError{Field: "mfa_totp_enrollment"}
	}
	body, err := json.Marshal(struct {
		CommandID    string `json:"commandID"`
		EnrollmentID string `json:"enrollmentID"`
	}{req.CommandID, req.EnrollmentID})
	if err != nil {
		return nil, identity.InvalidInputError{Field: "mfa_totp_enrollment"}
	}
	return sendTOTPEnrollment(owner, ctx, req.Client, req.Origin, req.Session, req.CSRF, "/v1/mfa/totp-uri", "", body)
}

// IdentitytestMFATOTPConfirm sends one POST /v1/mfa/totp-verify with exactly
// commandID/factorID/code and the singleton X-MFA-Variant: enrollment. It has
// IdentitytestMFATOTPURI's transport, response, cleanup and uncertainty contract.
// It never selects login or step-up, supplies purpose/Idempotency-Key authority,
// generates an authenticator observation or upgrades the ordinary session.
func IdentitytestMFATOTPConfirm(owner testing.TB, ctx context.Context, req MFATOTPConfirmRequest) (*http.Response, error) {
	invalid := identity.InvalidInputError{Field: "mfa_totp_enrollment"}
	if !distinctTOTPEnrollmentIDs(req.CommandID, req.FactorID) || len(req.Code) != 6 && len(req.Code) != 8 {
		return nil, invalid
	}
	for i := range len(req.Code) {
		if req.Code[i] < '0' || req.Code[i] > '9' {
			return nil, invalid
		}
	}
	body, err := json.Marshal(struct {
		CommandID string `json:"commandID"`
		FactorID  string `json:"factorID"`
		Code      string `json:"code"`
	}{req.CommandID, req.FactorID, req.Code})
	if err != nil {
		return nil, invalid
	}
	return sendTOTPEnrollment(owner, ctx, req.Client, req.Origin, req.Session, req.CSRF, "/v1/mfa/totp-verify", "enrollment", body)
}

func distinctTOTPEnrollmentIDs(command, enrollment string) bool {
	if _, err := identity.ParseCommandID(command); err != nil {
		return false
	}
	_, err := identity.ParseCommandID(enrollment)
	// The native http/mfa pending-factor decoder requires distinct canonical
	// command and factor identities; neither is allocated by this consumer.
	return err == nil && enrollment != command
}

func sendTOTPEnrollment(owner testing.TB, ctx context.Context, supplied *http.Client, originText string, fixture SessionFixture, csrf, path, variant string, body []byte) (*http.Response, error) {
	invalid := identity.InvalidInputError{Field: "mfa_totp_enrollment"}
	if !testing.Testing() || owner == nil || reflect.ValueOf(owner).Kind() == reflect.Pointer && reflect.ValueOf(owner).IsNil() {
		return nil, identity.InvalidInputError{Field: "owner"}
	}
	owner.Helper()
	if ctx == nil {
		return nil, identity.InvalidInputError{Field: "context"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if _, err := session.ParseCSRFToken(csrf); err != nil {
		return nil, invalid
	}
	origin, transport, err := validateVerifiedLoopbackClient(supplied, originText)
	if err != nil {
		return nil, invalid
	}
	cookie, err := originalRefreshCookie(fixture, origin)
	if err != nil {
		return nil, err
	}
	ctx, cancel, client := newLoginClient(owner, ctx, supplied, transport)
	client.Jar = nil
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, origin.String()+path, bytes.NewReader(body))
	if err != nil {
		cancel()
		return nil, invalid
	}
	request.Header.Set("Origin", origin.String())
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-CSRF-Token", csrf)
	if variant != "" {
		request.Header.Set("X-MFA-Variant", variant)
	}
	request.AddCookie(&cookie)
	request.GetBody = nil
	response, err := client.Do(request)
	if err != nil {
		failure := passwordLoginError(ctx)
		cancel()
		return nil, failure
	}
	owner.Cleanup(func() { _ = response.Body.Close() })
	return response, nil
}
