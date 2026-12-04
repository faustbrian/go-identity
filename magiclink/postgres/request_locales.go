package magiclinkpostgres

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"slices"
	"strings"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	"github.com/faustbrian/go-identity/i18n"
	"github.com/faustbrian/go-identity/magiclink"
)

func validateRequestDeliveryLocalePolicy(c RequestDeliveryConfig) error {
	if !c.RequestLocales {
		return nil
	}
	if len(c.Locales) == 0 || len(c.Locales) > 8 {
		return invalid()
	}
	for i, locale := range c.Locales {
		// Delivery's locale contract is narrower than general BCP 47 tags.
		if len(locale) == 0 || len(locale) > 35 || slices.Contains(c.Locales[:i], locale) {
			return invalid()
		}
		canonical, err := i18n.CanonicalLocale(locale)
		if err != nil || string(canonical) != locale {
			return invalid()
		}
	}
	return nil
}

func validateRequestDeliveryLocaleTemplates(c RequestDeliveryConfig, issuerTokenLimit int) error {
	if !c.RequestLocales {
		return nil
	}
	endpoint, err := url.Parse(c.Endpoint)
	if err != nil {
		return invalid()
	}
	// An explicitly selected locale may be the only acceptable one. Check
	// the largest supported rendered link, not just template presence: the
	// real issuer's URL-safe token can fill this configured byte budget.
	sampleBytes := min(issuerTokenLimit, deliveryLinkTokenCapacity(c.Endpoint), deliveryLinkTokenCapacity(endpoint.String()))
	if sampleBytes < 1 {
		return invalid()
	}
	link, err := c.linkForToken(strings.Repeat("a", sampleBytes))
	if err != nil {
		return err
	}
	recipient := delivery.Recipient{Channel: delivery.ChannelEmail, Address: "template-check@example.invalid", ScopeDigest: strings.Repeat("0", sha256.Size*2)}
	for _, locale := range c.Locales {
		message := c.message(requestOperation().OperationID, recipient, []string{locale}, link)
		if _, err := c.Renderer.Render(context.Background(), message); err != nil {
			return invalid()
		}
	}
	return nil
}

func selectRequestDeliveryLocales(locales []string, c RequestDeliveryConfig) ([]string, error) {
	if len(locales) == 0 {
		return slices.Clone(c.Locales), nil
	}
	if !c.RequestLocales || len(locales) > 8 {
		return nil, invalid()
	}
	for i, locale := range locales {
		if len(locale) == 0 || len(locale) > 35 || !slices.Contains(c.Locales, locale) || slices.Contains(locales[:i], locale) {
			return nil, invalid()
		}
	}
	return slices.Clone(locales), nil
}

func requestDeliveryLocaleProfile(profile [32]byte, c RequestDeliveryConfig) ([32]byte, error) {
	if !c.RequestLocales {
		return profile, nil
	}
	frame, err := json.Marshal(struct {
		Profile [32]byte
		Policy  string
	}{profile, "identity-magic-link-request-delivery-locales-v1"})
	if err != nil {
		return [32]byte{}, invalid()
	}
	defer clear(frame)
	return sha256.Sum256(frame), nil
}

func (s *RequestService) intentFields(r magiclink.RequestRequest, locales []string) ([]identity.FeatureField, error) {
	type requestInput struct {
		Profile                                          [32]byte
		Tenant                                           identity.TenantID
		Command                                          identity.CommandID
		Flow                                             identity.PreAuthTransactionID
		Email, Callback, Cookie, Origin, Network, Device string
		Intent                                           magiclink.Intent
	}
	input := requestInput{s.configuration, r.TenantID, r.CommandID, r.PreAuthID, string(r.Email), r.Callback, r.Cookie.Token(), r.Origin, r.Network, r.Device, r.Intent}
	c := s.config()
	var frame []byte
	var err error
	if c.Delivery.RequestLocales {
		profile, e := requestDeliveryLocaleProfile(s.configuration, c.Delivery)
		if e != nil {
			return nil, e
		}
		// Bind only opted-in display selection inside the existing keyed intent.
		// The credential profile and origin-output AAD retain their shipped scope.
		frame, err = json.Marshal(struct {
			Input           requestInput
			DeliveryProfile [32]byte
			DeliveryLocales []string
		}{input, profile, locales})
	} else {
		frame, err = json.Marshal(input)
	}
	if err != nil {
		return nil, invalid()
	}
	defer clear(frame)
	mac := hmac.New(sha256.New, c.IntentKey[:])
	_, _ = mac.Write([]byte("identity-magic-link-request-input-v1\x00"))
	_, _ = mac.Write(frame)
	return []identity.FeatureField{{Name: "request.intent", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: hex.EncodeToString(mac.Sum(nil))}}, {Name: "request.configuration", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: hex.EncodeToString(s.configuration[:])}}}, nil
}
