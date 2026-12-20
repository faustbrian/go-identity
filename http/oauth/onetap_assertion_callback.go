package oauthhttp

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-identity/oauth/onetap"
	"github.com/faustbrian/go-identity/session"
)

// OneTapAssertionHTTPInput borrows the exact decoded direct assertion and
// trusted original browser facts. Complete must not retain or mutate assertion
// bytes; the transport clears its owned custody when the handler returns.
type OneTapAssertionHTTPInput struct {
	FlowID     identity.PreAuthTransactionID
	FlowCookie auth.BearerCredential
	Callback   onetap.AssertionCallback
	Network    netip.Addr
	Device     string
}

// OneTapAssertionCallbackConfig explicitly selects callback-only generic OIDC
// direct assertions. All values are trusted startup configuration, never claims
// or browser choices. Complete is the sole bounded native owner; shared rate,
// original cookie/device, synchronizer and delivery rules are OneTapCallbackConfig's.
// This selects no named driver, exchange, signup, linking or MFA bypass.
type OneTapAssertionCallbackConfig struct {
	Network            identityhttp.NetworkConfig
	Provider           oauth.ProviderProfile
	Complete           func(context.Context, OneTapAssertionHTTPInput) (OneTapCallbackHTTPResult, error)
	Rate               *identityhttp.AuthRateLimiter
	Cookie, FlowCookie session.CookiePolicy
	Device             session.BrowserDeviceConfig
	CSRFCookie         session.CSRFCookiePolicy
	Origin             identityhttp.Origin
	TenantID           identity.TenantID
	Audience           string
	Now                func() time.Time
	MaximumDuration    time.Duration
}

func (c OneTapAssertionCallbackConfig) transport() OneTapCallbackConfig {
	return OneTapCallbackConfig{Network: c.Network, Provider: c.Provider, Rate: c.Rate, Cookie: c.Cookie, FlowCookie: c.FlowCookie, Device: c.Device, CSRFCookie: c.CSRFCookie, Origin: c.Origin, TenantID: c.TenantID, Audience: c.Audience, Now: c.Now, MaximumDuration: c.MaximumDuration}
}

// NewAssertionOneTapCallbackHandler retains the existing closed JSON callback
// wire and opaque g_csrf_token double-submit name without vendor semantics. Exact
// HTTPS origin, original flow/device and singleton CSRF precede native work.
// Only its fresh exact committed session may deliver cookies; retries/unknown
// outcomes never redeliver. The existing Google-only constructor is unchanged.
func NewAssertionOneTapCallbackHandler(c OneTapAssertionCallbackConfig) (http.Handler, error) {
	if c.Provider.GoogleAccounts || !strings.HasPrefix(c.Provider.Issuer, "https://") {
		return nil, identityhttp.ErrInvalidInput
	}
	return newOneTapCallbackHandler(c.transport(), c.Complete)
}

// NewAssertionOneTapCallbackFeature contributes only the selected neutral
// callback operation. It enables no other OAuth or provider profile.
func NewAssertionOneTapCallbackFeature(c OneTapAssertionCallbackConfig) (identityhttp.Feature, error) {
	h, err := NewAssertionOneTapCallbackHandler(c)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "identity/oauth/onetap", OperationID: "identity.oauth.onetap-callback", Handler: h, CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFExactOrigin, RefererFallback: identityhttp.RefererFallbackDeny}, MaximumSerializedBytes: 16384})
	if err != nil {
		return identityhttp.Feature{}, err
	}
	op.Wire = oneTapAssertionCallbackWire(c.transport())
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/oauth/onetap", Operations: []identityhttp.OperationDescriptor{op}})
}

// Format redacts configured private runtime dependencies.
func (OneTapAssertionCallbackConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauthhttp.OneTapAssertionCallbackConfig(redacted)"))
}

// MarshalJSON refuses accidental private configuration export.
func (OneTapAssertionCallbackConfig) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalText refuses accidental private configuration export.
func (OneTapAssertionCallbackConfig) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// Format redacts original assertion and browser custody.
func (OneTapAssertionHTTPInput) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauthhttp.OneTapAssertionHTTPInput(redacted)"))
}

// MarshalJSON refuses accidental credential export.
func (OneTapAssertionHTTPInput) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalText refuses accidental credential export.
func (OneTapAssertionHTTPInput) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
