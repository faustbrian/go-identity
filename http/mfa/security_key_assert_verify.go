package mfahttp

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/session"
)

// SecurityKeyVerifyService borrows the native security-key completion owner.
// The rate source authenticates the continuation's subject, child and
// lifetime without verifying an assertion or granting completion. Both calls
// are bounded, concurrent-safe and owned by the same long-lived service.
type SecurityKeyVerifyService interface {
	AssertVerify(context.Context, mfa.SecurityKeyAssertVerifyRequest) (mfa.SecurityKeyAssertVerifyResult, error)
	SecurityKeyVerificationRateSource(context.Context, mfa.SecurityKeyAssertVerifyRequest) (identity.UserID, string, time.Duration, error)
}

// SecurityKeyAssertVerifyConfig selects password-origin security-key login
// completion. Network, the original cookies, callback, audience and actor
// policy must match native issuance. Service, Rate and Now are borrowed and
// concurrent-safe. MaximumDuration is 1ms..30s; earlier inbound deadlines
// win. Construction performs no IO. Trusted devices are not selected.
type SecurityKeyAssertVerifyConfig struct {
	Network         identityhttp.NetworkConfig
	Service         SecurityKeyVerifyService
	Rate            *identityhttp.ChallengeVerificationRateLimiter
	Origin          identityhttp.Origin
	CallbackURL     string
	SessionCookie   session.CookiePolicy
	Device          session.BrowserDeviceConfig
	ActorID         identity.ActorID
	PolicyRevision  authorization.Revision
	Audience        string
	Now             func() time.Time
	MaximumDuration time.Duration
	// LogoutCSRFCookie selects the readable logout synchronizer cookie on a
	// fresh committed completion; see TOTPVerifyConfig.LogoutCSRFCookie.
	LogoutCSRFCookie *session.CSRFCookiePolicy
}

// SecurityKeyAssertVerifyResponse contains no-store outcome metadata, never
// an assertion, proof, bearer or synchronizer. SignedIn denotes fresh
// credential delivery only.
type SecurityKeyAssertVerifyResponse = TOTPVerifyResponse

// NewSecurityKeyAssertVerifyHandler selects POST
// /v1/mfa/security-key-assert-verify for password-origin login. Closed JSON
// contains commandID, preAuthID, continuationID, token, ceremonyID,
// credential (the WebAuthn assertion object) and callbackURL. The native
// owner selects the account's one confirmed key; caller identity, factor,
// credential version and remember-policy overrides are forbidden.
func NewSecurityKeyAssertVerifyHandler(c SecurityKeyAssertVerifyConfig) (http.Handler, error) {
	return NewSecurityKeyAssertVerifyHandlerWithMiddleware(c, nil)
}

// NewSecurityKeyAssertVerifyHandlerWithMiddleware binds hooks to the decode,
// IP and continuation admission and native verification phases.
func NewSecurityKeyAssertVerifyHandlerWithMiddleware(c SecurityKeyAssertVerifyConfig, m []identityhttp.MiddlewareDescriptor) (http.Handler, error) {
	if c.Service == nil {
		return nil, identityhttp.ErrInvalidInput
	}
	selected := TOTPVerifyConfig{PasswordPrimary: true, Network: c.Network, Rate: c.Rate, Origin: c.Origin, CallbackURL: c.CallbackURL, SessionCookie: c.SessionCookie, Device: c.Device, ActorID: c.ActorID, PolicyRevision: c.PolicyRevision, Audience: c.Audience, Now: c.Now, MaximumDuration: c.MaximumDuration, LogoutCSRFCookie: c.LogoutCSRFCookie, securityKey: c.Service}
	//glippy:ignore nil-flow -- the completion handler selects its variant by which service is present; the security-key variant has no recovery or OTP owner.
	return newNativeCompletionHandler(selected, nil, nil, m)
}

// Format redacts borrowed owners, credentials and configuration.
func (SecurityKeyAssertVerifyConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfahttp.SecurityKeyAssertVerifyConfig(redacted)"))
}

// MarshalJSON rejects implicit configuration export.
func (SecurityKeyAssertVerifyConfig) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalText rejects implicit text/map-key export.
func (SecurityKeyAssertVerifyConfig) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// LogValue emits only a fixed redacted marker.
func (SecurityKeyAssertVerifyConfig) LogValue() slog.Value {
	return slog.StringValue("mfahttp.SecurityKeyAssertVerifyConfig(redacted)")
}
