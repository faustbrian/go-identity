package sessionhttp

import (
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

type accountSetPreAuthRuntime struct {
	codec    *AccountSetBrowserCookieCodec
	audience string
}

func (s accountSetPreAuthRuntime) scope(facts identityhttp.NetworkFacts) session.SessionSetScope {
	return session.SessionSetScope{TenantID: facts.TenantID(), Origin: facts.Origin(), Audience: s.audience}
}

// NewPreAuthFeatureWithAccountSet selects pending container custody only for
// the configured named ordinary password method at the exact HTTPS origin.
// It uses the original authenticated tenant routing, origin guard, rate
// admission and acknowledged flow issuance. It does not enroll accounts,
// authenticate users or enable the switch route. Bootstrap must use a stable
// deployment key independent from native container lookup or device keys.
// A nil device configuration retains the flow without device correlation.
func NewPreAuthFeatureWithAccountSet(c PreAuthConfig, devices *session.BrowserDeviceConfig, bootstrap session.DigestKey, audience string, middleware []identityhttp.MiddlewareDescriptor) (identityhttp.Feature, error) {
	if _, err := session.NewSessionTransferTarget(string(c.Origin), audience, session.TransferResponseOnly); err != nil {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	codec, err := NewAccountSetBrowserCookieCodec(bootstrap)
	if err != nil {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	var deviceCodec *session.BrowserDeviceCodec
	if devices != nil {
		deviceCodec, err = session.NewBrowserDeviceCodec(*devices)
		if err != nil {
			return identityhttp.Feature{}, identityhttp.ErrInvalidInput
		}
	}
	accounts := accountSetPreAuthRuntime{codec: codec, audience: audience}
	h, err := newPreAuthHandler(c, middleware, deviceCodec, &accounts)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	return preAuthFeatureOptions(h, devices != nil, true, c)
}
