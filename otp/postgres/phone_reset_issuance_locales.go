package postgres

import (
	"encoding/json"
	"reflect"
	"slices"

	identity "github.com/faustbrian/go-identity"
)

const phoneResetDeliveryLocalesField = "phone.reset.delivery-locales"

// otp.SendPreparationConfig bounds a chain to eight 35-byte entries. JSON
// string-array framing adds three bytes per entry plus the surrounding array;
// configured tags need no escapes. Bound before decoding caller-owned bytes.
const maximumPhoneResetDeliveryLocales = 1 + 8*(35+3)

// DeliveryLocaleField freezes a trusted, already-negotiated delivery selection
// for the original native request. With RequestLocales enabled, an empty chain
// encodes the configured default explicitly; other chains must be distinct,
// exact entries from the frozen LocaleChain and retain their supplied order.
// The returned bytes are caller-owned. No header parsing, preference lookup,
// entropy, IO, permission or persistent state is involved; calls are concurrent-
// safe. With the policy disabled, empty input returns a zero field to omit and
// nonempty input is rejected. Invalid input returns zero and ErrInvalidCommand.
func (s *PhonePasswordResetIssuer) DeliveryLocaleField(locales []string) (identity.FeatureField, error) {
	p := s.state()
	if p == nil {
		return identity.FeatureField{}, ErrInvalidCommand
	}
	return p.deliveryLocaleField(locales)
}

func (p *phonePasswordResetIssuer) deliveryLocaleField(locales []string) (identity.FeatureField, error) {
	if !p.requestLocales {
		if len(locales) != 0 {
			return identity.FeatureField{}, ErrInvalidCommand
		}
		return identity.FeatureField{}, nil
	}
	if len(locales) == 0 {
		locales = p.store.send.locales
	}
	if len(locales) > 8 {
		return identity.FeatureField{}, ErrInvalidCommand
	}
	for i, locale := range locales {
		if len(locale) == 0 || len(locale) > 35 || !slices.Contains(p.store.send.locales, locale) || slices.Contains(locales[:i], locale) {
			return identity.FeatureField{}, ErrInvalidCommand
		}
	}
	wire, err := json.Marshal(locales)
	if err != nil || len(wire) > maximumPhoneResetDeliveryLocales {
		return identity.FeatureField{}, ErrInvalidCommand
	}
	return identity.FeatureField{Name: phoneResetDeliveryLocalesField, Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: wire}}, nil
}

func (p *phonePasswordResetIssuer) deliveryLocales(fields []identity.FeatureField) ([]string, error) {
	var selected *identity.FeatureField
	for i := range fields {
		if fields[i].Name != phoneResetDeliveryLocalesField {
			continue
		}
		if !p.requestLocales || selected != nil {
			return nil, ErrInvalidCommand
		}
		selected = &fields[i]
	}
	if !p.requestLocales {
		return nil, nil
	}
	if selected == nil || selected.Value.Kind != identity.FeatureBytes || len(selected.Value.Bytes) == 0 || len(selected.Value.Bytes) > maximumPhoneResetDeliveryLocales {
		return nil, ErrInvalidCommand
	}
	var locales []string
	if json.Unmarshal(selected.Value.Bytes, &locales) != nil || len(locales) == 0 {
		return nil, ErrInvalidCommand
	}
	canonical, err := p.deliveryLocaleField(locales)
	if err != nil || !reflect.DeepEqual(*selected, canonical) {
		return nil, ErrInvalidCommand
	}
	return locales, nil
}
