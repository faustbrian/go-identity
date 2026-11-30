package oauthserverhttp

import (
	"net/http"
	"net/url"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/http/oauthserver/internal/transport"
	"github.com/faustbrian/go-oauth-server/device"
)

func transportConfig(c FeatureConfig) transport.FeatureConfig {
	return transport.FeatureConfig{Service: c.Service, Token: c.Token, Introspect: c.Introspect, Revoke: c.Revoke,
		Network: c.Network, Rate: transport.RateConfig(c.Rate), Now: c.Now, MaximumDuration: c.MaximumDuration}
}

type deviceSelection struct {
	config   FeatureConfig
	selected DeviceFeatureConfig
}

func (s deviceSelection) Validate(issuer string) error {
	if !s.selected.Service.Enabled() || s.selected.Service.Metadata().TokenEndpoint != issuer+"/oauth2/token" {
		return identityhttp.ErrInvalidInput
	}
	return nil
}

func (deviceSelection) SelectsToken(fields url.Values) bool {
	return fields.Get("grant_type") == device.GrantType
}

func (s deviceSelection) DecodeToken(fields url.Values, authorization []string, headerCount int, facts identityhttp.NetworkFacts) (transport.DevicePoll, error) {
	if headerCount > 1 || headerCount == 1 && len(authorization) == 0 {
		return nil, device.ErrInvalidRequest
	}
	exchange, err := device.ParseTokenExchange(fields.Encode(), authorization)
	if err != nil {
		return nil, err
	}
	exchange.Network = facts.ClientIP().String()
	// Capture only this bounded parsed request. The native owner still performs
	// current-client authentication and atomic polling admission on invocation.
	return func(w http.ResponseWriter, r *http.Request) {
		out, err := s.selected.Service.Poll(r.Context(), exchange)
		writeDevicePoll(w, r, s.config.Now(), out, err)
	}, nil
}

func (deviceSelection) Reject(w http.ResponseWriter, r *http.Request, err error) {
	rejectDevice(w, r, err)
}

func (deviceSelection) TokenWire(workload, first bool) *identityhttp.WireOperation {
	return tokenWireWithDevice(workload, first)
}

func (s deviceSelection) Feature(issuer string, network *identityhttp.NetworkResolver, decoder *identityhttp.RequestDecoder, rate *transport.Rate) (identityhttp.Feature, error) {
	browser := DeviceConsentConfig{Service: s.selected.Service, SessionCookie: s.selected.SessionCookie,
		Origin: identityhttp.Origin(issuer), Network: s.config.Network, Now: s.config.Now, MaximumDuration: s.config.MaximumDuration}
	return newDeviceFeature(browser, network, decoder, rate)
}
