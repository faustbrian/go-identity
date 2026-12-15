package phonehttp

import (
	"fmt"
	"io"
	"net/http"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/session"
)

// These transport-only helpers deliberately expose no handler or feature until
// anonymous rate.verify and the adapter-neutral consuming owner are selected.
type signupVerifyDecodeConfig struct {
	Network    identityhttp.NetworkConfig
	Origin     identityhttp.Origin
	FlowCookie session.CookiePolicy
	Device     session.BrowserDeviceConfig
	Now        func() time.Time
}

type signupVerifyInput struct {
	facts  identityhttp.NetworkFacts
	flow   otp.SendFlow
	send   identity.CommandID
	code   auth.OneTimeCode
	device session.BrowserDevice
}

type signupVerifyDecoder struct {
	network        *identityhttp.NetworkResolver
	body           *identityhttp.RequestDecoder
	origin         *identityhttp.OriginGuard
	devices        *session.BrowserDeviceCodec
	now            func() time.Time
	expectedOrigin identityhttp.Origin
}

func newSignupVerifyDecoder(c signupVerifyDecodeConfig) (*signupVerifyDecoder, error) {
	if c.Now == nil {
		return nil, identityhttp.ErrInvalidInput
	}
	flow, err := c.FlowCookie.DeletionAttributes()
	if err != nil || flow.Name != "__Host-identity_flow" {
		return nil, identityhttp.ErrInvalidInput
	}
	network, err := identityhttp.NewNetworkResolver(c.Network)
	if err != nil {
		return nil, err
	}
	body, err := identityhttp.NewRequestDecoder(c.Network.Limits)
	if err != nil {
		return nil, err
	}
	origin, err := identityhttp.NewOriginGuard(identityhttp.OriginGuardConfig{Network: network, TrustedOrigins: []identityhttp.Origin{c.Origin}, RefererFallback: identityhttp.RefererFallbackDeny})
	if err != nil {
		return nil, err
	}
	devices, err := session.NewBrowserDeviceCodec(c.Device)
	if err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	return &signupVerifyDecoder{network: network, body: body, origin: origin, devices: devices, now: c.Now, expectedOrigin: c.Origin}, nil
}

// decode acquires transport custody only. A successful result grants no rate
// admission, original-source authority or permission to consume a challenge.
// The consuming pipeline must provide its bounded request context and retain
// the same decoded input through original-source/rate/native execution phases.
func (d *signupVerifyDecoder) decode(r *http.Request) (signupVerifyInput, error) {
	var zero signupVerifyInput
	if d == nil || d.network == nil || d.body == nil || d.origin == nil || d.devices == nil || d.now == nil || r == nil || r.URL == nil {
		return zero, identityhttp.ErrInvalidInput
	}
	if r.Context().Err() != nil {
		return zero, identityhttp.ErrUnavailable
	}
	if r.URL.Path != "/v1/phone/verify" || r.URL.EscapedPath() != r.URL.Path {
		return zero, failure{404, "not_found", 0}
	}
	if r.Method != http.MethodPost {
		return zero, failure{405, "method_not_allowed", 0}
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Trailer) != 0 {
		return zero, identityhttp.ErrInvalidInput
	}
	if _, _, err := d.body.IdempotencyKey(r, identityhttp.HeaderForbidden); err != nil {
		return zero, identityhttp.ErrInvalidInput
	}
	facts, err := d.network.Resolve(r)
	if err != nil || facts.Realm() != identityhttp.RealmTenant {
		return zero, failure{421, "misdirected_request", 0}
	}
	if facts.Scheme() != "https" {
		return zero, identityhttp.ErrInvalidInput
	}
	if _, err := d.origin.Check(r); err != nil {
		return zero, failure{403, "origin_denied", 0}
	}
	bearer, found, err := d.body.CookieBearer(r, "__Host-identity_flow", identityhttp.HeaderRequired)
	if err != nil || !found {
		return zero, identityhttp.ErrInvalidInput
	}
	deviceCookie, found, err := d.body.CookieBearer(r, "__Host-identity_device", identityhttp.HeaderRequired)
	if err != nil || !found {
		return zero, identityhttp.ErrInvalidInput
	}
	device, err := d.devices.Resolve(r.Context(), d.now(), facts.TenantID(), string(d.expectedOrigin), deviceCookie.Token())
	if err != nil {
		return zero, identityhttp.ErrInvalidInput
	}
	input, err := decodeSignupVerifyBody(d.body, r, bearer)
	if err != nil {
		return zero, err
	}
	if r.Context().Err() != nil {
		return zero, identityhttp.ErrUnavailable
	}
	input.facts, input.device = facts, device
	return input, nil
}

func (signupVerifyInput) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "phonehttp.signupVerifyInput(redacted)")
}
func (signupVerifyInput) MarshalJSON() ([]byte, error) { return nil, otp.ErrSensitiveSerialization }
func (signupVerifyInput) MarshalText() ([]byte, error) { return nil, otp.ErrSensitiveSerialization }
