package passwordpostgres

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"

	identity "github.com/faustbrian/go-identity"
	password "github.com/faustbrian/go-identity/password"
)

func resetRequestDeliveryLocaleProfile(profile [32]byte, c SignupDeliveryConfig) ([32]byte, error) {
	if !c.RequestLocales {
		return profile, nil
	}
	frame, err := json.Marshal(struct {
		Profile [32]byte
		Policy  string
	}{profile, "identity-password-reset-request-delivery-locales-v1"})
	if err != nil {
		return [32]byte{}, password.ErrPasswordWork
	}
	defer clear(frame)
	return sha256.Sum256(frame), nil
}

func (r *resetRequestRuntime) intentFields(input password.ResetRequestRequest, key [32]byte) ([]identity.FeatureField, error) {
	// Preserve the shipped frame when selection is disabled. The opt-in mode
	// binds the effective chain, so an omitted default and that exact explicit
	// default share intent, while another order or subset conflicts before work.
	type requestInput struct {
		Profile                                       [32]byte
		Tenant                                        identity.TenantID
		Command                                       identity.CommandID
		Identifier, Callback, Origin, Network, Device string
	}
	frame := requestInput{r.profile, input.TenantID, input.CommandID, string(input.Identifier), input.CallbackURL, input.Origin, input.Network, input.Device}
	var wire []byte
	var err error
	if r.config.Delivery.RequestLocales {
		locales := input.DeliveryLocales
		if len(locales) == 0 {
			locales = r.config.Delivery.Locales
		}
		wire, err = json.Marshal(struct {
			Input           requestInput
			DeliveryLocales []string
		}{frame, locales})
	} else {
		wire, err = json.Marshal(frame)
	}
	if err != nil {
		return nil, password.ErrPasswordWork
	}
	defer clear(wire)
	mac := hmac.New(sha256.New, key[:])
	_, _ = mac.Write([]byte("identity-password-reset-request-input-v1\x00"))
	_, _ = mac.Write(wire)
	return []identity.FeatureField{{Name: "request.intent", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: hex.EncodeToString(mac.Sum(nil))}}, {Name: "request.configuration", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: hex.EncodeToString(r.profile[:])}}}, nil
}

func (r *resetRequestRuntime) deliveryForRequest(locales []string) resetRequestDeliveryPreparation {
	delivery := r.delivery
	if len(locales) == 0 {
		locales = delivery.locales
	}
	delivery.locales = slices.Clone(locales)
	return delivery
}
