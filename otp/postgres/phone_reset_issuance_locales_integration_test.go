//go:build integration

package postgres

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

func TestPhoneResetRequestLocalesNativeSMSAndOriginalCustody(t *testing.T) {
	ctx, _, _, legacy, original, input := phoneResetIssuanceNativeFixture(t)
	config := phoneResetLocaleConfig(t, true)
	config.Store.Codec = legacy.state().store.codec
	config.Delivery = legacy.DeliveryContributor()
	issuer, err := NewPhonePasswordResetIssuer(config)
	if err != nil {
		t.Fatal(err)
	}
	legacyConfiguration, _ := legacy.Configuration()
	configuration, _ := issuer.Configuration()
	if configuration == legacyConfiguration {
		t.Fatal("opted-in policy did not bind its configuration")
	}
	metadata := phoneResetLocaleMetadata(t, input)
	for _, tc := range []struct {
		name           string
		locales        []string
		locale, prefix string
	}{
		{"Finnish", []string{"fi", "en"}, "fi", "Suomi "},
		{"English", []string{"en", "fi"}, "en", "English "},
		{"effective-default", nil, "en", "English "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			field, err := issuer.DeliveryLocaleField(tc.locales)
			if err != nil {
				t.Fatal(err)
			}
			root := phoneResetLocaleRoot(t, original, field)
			wire, err := issuer.Generate(ctx, root, input, 1)
			if err != nil {
				t.Fatal("localized native SMS did not generate", err)
			}
			defer clear(wire)
			prepared, err := issuer.Restore(ctx, root, input, 1, wire)
			if err != nil {
				t.Fatal("exact localized output did not restore", err)
			}
			message := phoneResetLocaleMessage(t, ctx, issuer, prepared)
			if message.Channel != delivery.ChannelSMS || message.Locale != tc.locale || !strings.HasPrefix(message.Body, tc.prefix) || message.Address != "+358401234567" {
				t.Fatal("actual encrypted SMS changed locale, template or destination")
			}
			code, err := auth.NewOneTimeCode(strings.TrimPrefix(message.Body, tc.prefix))
			challenge, _ := prepared.state().custody.challenge.Bindings()
			scope, _ := challenge.Continuation.DigestScope()
			matches, compareErr := issuer.state().store.codec.verifier.Compare(scope, challenge.Digest, code)
			if err != nil || compareErr != nil || !matches {
				t.Fatal("localized SMS did not contain the exact generated digest's code")
			}
			again, err := issuer.Restore(ctx, root, input, 1, wire)
			firstPlan, _ := prepared.Plan()
			secondPlan, _ := again.Plan()
			if err != nil || !reflect.DeepEqual(firstPlan, secondPlan) {
				t.Fatal("localized retry changed original delivery", err)
			}
			id, at, until, err := issuer.ReadOriginalMetadata(ctx, root, metadata, 1, wire)
			if err != nil || id != string(input.state().binding.CommandID) || !at.Equal(input.state().record.issuedAt) || !until.Equal(input.state().record.expiresAt) {
				t.Fatal("localized output lost original authenticated metadata", err)
			}
			changed, _ := issuer.DeliveryLocaleField([]string{"fi"})
			if _, err := issuer.Restore(ctx, phoneResetLocaleRoot(t, original, changed), input, 1, wire); err == nil {
				t.Fatal("retained output accepted another canonical locale field")
			}
			if _, err := legacy.Restore(ctx, root, input, 1, wire); err == nil {
				t.Fatal("default-off issuer accepted opted-in output")
			}
		})
	}
	for name, field := range map[string]identity.FeatureField{
		"unsupported":       {Name: "phone.reset.delivery-locales", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: []byte(`["de"]`)}},
		"noncanonical-json": {Name: "phone.reset.delivery-locales", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: []byte(`[ "fi" ]`)}},
		"duplicate":         {Name: "phone.reset.delivery-locales", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: []byte(`["fi","fi"]`)}},
		"null":              {Name: "phone.reset.delivery-locales", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: []byte(`null`)}},
		"wrong-kind":        {Name: "phone.reset.delivery-locales", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "fi"}},
	} {
		t.Run(name, func(t *testing.T) {
			if wire, err := issuer.Generate(ctx, phoneResetLocaleRoot(t, original, field), input, 1); err == nil || len(wire) != 0 {
				t.Fatal("invalid locale field entered native generation")
			}
		})
	}
	if wire, err := issuer.Generate(ctx, original, input, 1); err == nil || len(wire) != 0 {
		t.Fatal("opted-in request omitted its effective locale field")
	}
	field, _ := issuer.DeliveryLocaleField([]string{"fi"})
	if wire, err := legacy.Generate(ctx, phoneResetLocaleRoot(t, original, field), input, 1); err == nil || len(wire) != 0 {
		t.Fatal("default-off request accepted a locale field")
	}
	legacyWire, err := legacy.Generate(ctx, original, input, 1)
	if err != nil {
		t.Fatal("default-off original stopped generating", err)
	}
	defer clear(legacyWire)
	if _, err := legacy.Restore(ctx, original, input, 1, legacyWire); err != nil {
		t.Fatal("default-off original stopped restoring", err)
	}
	if _, _, _, err := legacy.ReadOriginalMetadata(ctx, original, metadata, 1, legacyWire); err != nil {
		t.Fatal("default-off historical metadata stopped authenticating", err)
	}
}

func phoneResetLocaleMetadata(t *testing.T, input PhonePasswordResetSendInput) PhonePasswordResetMetadataInput {
	t.Helper()
	i := input.state()
	continuation, _ := i.record.continuation.Bindings()
	flow, _ := continuation.Authorization.PreAuthTransaction()
	factor, _ := i.factor.Metadata()
	sealed, _ := i.factor.Envelope()
	wire, err := sealed.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	recipient := *i.record.recipient
	recipient.Query.UserID = ""
	metadata, err := NewPhonePasswordResetMetadataInput(flow, recipient, i.record.authority, factor, wire, i.record.issuedAt, i.record.expiresAt, recipient.ObservedAt)
	if err != nil {
		t.Fatal(err)
	}
	return metadata
}

func phoneResetLocaleRoot(t *testing.T, original identity.Command, field identity.FeatureField) identity.Command {
	t.Helper()
	spec, _ := original.Feature()
	spec.Fields = append(spec.Fields, field)
	cookie, _ := original.PreAuthCookie()
	root, err := identity.NewFeaturePreAuthCommand(spec, cookie)
	if err != nil {
		t.Fatal(err)
	}
	return root
}

// Decode only the existing authenticated delivery checkpoint and pinned test
// envelope. Assertions observe actual Generate output, not a second renderer.
func phoneResetLocaleMessage(t *testing.T, ctx context.Context, issuer *PhonePasswordResetIssuer, prepared PreparedPhonePasswordResetSend) struct {
	Channel               delivery.Channel
	Address, Locale, Body string
} {
	t.Helper()
	wire, err := issuer.DeliveryContributor().CheckpointPreparation(ctx, prepared.state().phase.prepared, 1)
	if err != nil || len(wire) < 19 || string(wire[:5]) != "IDDP1" || binary.BigEndian.Uint16(wire[17:19]) != 1 {
		t.Fatal("invalid actual delivery checkpoint", err)
	}
	defer clear(wire)
	rest := wire[19:]
	read := func() []byte {
		if len(rest) < 4 {
			t.Fatal("truncated actual delivery checkpoint")
		}
		n := uint64(binary.BigEndian.Uint32(rest[:4]))
		rest = rest[4:]
		if n > uint64(len(rest)) {
			t.Fatal("invalid actual delivery checkpoint length")
		}
		field := rest[:n]
		rest = rest[n:]
		return field
	}
	aad := read()
	_ = read()
	ciphertext := read()
	values := map[string]string{}
	for len(aad) > 0 {
		var pair [2]string
		for i := range pair {
			if len(aad) < 4 {
				t.Fatal("truncated delivery context")
			}
			n := uint64(binary.BigEndian.Uint32(aad[:4]))
			aad = aad[4:]
			if n > uint64(len(aad)) {
				t.Fatal("invalid delivery context length")
			}
			pair[i], aad = string(aad[:n]), aad[n:]
		}
		values[pair[0]] = pair[1]
	}
	bound, err := envelope.NewContext(values)
	if err != nil || len(ciphertext) < 41 || string(ciphertext[:5]) != "IDEP1" {
		t.Fatal("invalid existing delivery custody", err)
	}
	sealed, err := envelope.ParseEnvelope(ciphertext[9 : len(ciphertext)-32])
	if err != nil {
		t.Fatal("invalid existing envelope")
	}
	keys, err := keyring.New(map[string][]byte{"issue-envelope": bytes.Repeat([]byte{0x71}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	service, err := envelope.NewService(keys)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := service.Decrypt(ctx, envelope.DecryptRequest{Envelope: sealed, Context: bound})
	defer clear(plain)
	if err != nil {
		t.Fatal("actual encrypted SMS did not decrypt")
	}
	var message struct {
		Channel               delivery.Channel
		Address, Locale, Body string
	}
	if json.Unmarshal(plain, &message) != nil {
		t.Fatal("invalid actual SMS payload")
	}
	return message
}
