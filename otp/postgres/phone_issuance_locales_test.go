package postgres

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	authentication "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	"github.com/faustbrian/go-identity/otp"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func phoneEnrollmentLocaleFixture(t *testing.T) (PhoneEnrollmentIssuerConfig, identity.Command, PhoneEnrollmentSendInput) {
	t.Helper()
	codec, draft, spec, bearer, authority := phoneEnrollmentIssuanceFixture(t)
	native, _, _, _ := nativeSessionFixture(t)
	native.Codec = codec
	challenge, _ := draft.Bindings()
	candidate := kernel.PhoneEnrollmentIntent{Change: identity.IdentifierChange{
		TenantID: spec.Binding.TenantID, UserID: spec.Binding.UserID, ID: identity.IdentifierID(spec.Binding.RecordID),
		Action: identity.IdentifierAttach, Kind: identity.IdentifierPhone, CanonicalValue: "+12025550123",
		NormalizationProfile: "identity.phone.e164-ascii-v1.metadata-v9.0.40", NormalizationVersion: 1,
		ExpectedUserVersion: 9, ExpectedAuthorityVersion: authority.IdentifierAuthorityVersion,
	}}
	fields, err := kernel.PhoneEnrollmentFields(candidate)
	if err != nil {
		t.Fatal(err)
	}
	spec.Fields = append(fields, identity.FeatureField{Name: "phone.factor-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 9}})
	root, err := identity.NewFeatureSessionCommand(spec, bearer)
	if err != nil {
		t.Fatal(err)
	}
	templates := preparedSendTemplates("English {{.code}}")
	templates[0].Channel, templates[0].Subject = delivery.ChannelSMS, ""
	finnish := templates[0]
	finnish.Locale, finnish.Body = "fi", "Suomi {{.code}}"
	config := PhoneEnrollmentIssuerConfig{Store: native.ContributorConfig, Session: *native.Session, Delivery: issuanceDeliveryOwner(t), Policy: challenge.Policy, TemplateID: "otp-code", TemplateVersion: 1, ProviderVersion: 1, LocaleChain: []string{"en", "fi"}, Templates: append(templates, finnish)}
	input := newPhoneEnrollmentSendInput(phoneEnrollmentSendInput{Candidate: candidate, Continuation: challenge.Continuation, Authority: authority, IssuedAt: challenge.IssuedAt, ExpiresAt: challenge.ExpiresAt})
	return config, root, input
}

func TestPhoneEnrollmentPreferredLocalePreparation(t *testing.T) {
	for _, tc := range []struct{ name, preference, want string }{
		{"saved Finnish", "fi", "fi"}, {"missing preference", "", "en"}, {"unsupported preference", "de", "en"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config, root, input := phoneEnrollmentLocaleFixture(t)
			spec, _ := root.Feature()
			bearer, _ := root.SessionToken()
			preference, calls := tc.preference, 0
			config.PreferredLocale = func(ctx context.Context, tenant identity.TenantID, user identity.UserID, credential authentication.BearerCredential) (string, error) {
				calls++
				if tenant != spec.Binding.TenantID || user != spec.Binding.UserID || credential.Token() != bearer.Token() {
					t.Fatal("locale lookup lost original authenticated scope")
				}
				return preference, ctx.Err()
			}
			issuer, err := NewPhoneEnrollmentIssuer(config)
			if err != nil {
				t.Fatal(err)
			}
			invocation, err := issuer.PrepareGeneration(context.Background(), root, input)
			if err != nil || calls != 1 {
				t.Fatal("locale lookup did not finish before generation", err)
			}
			preference = "en"
			state := invocation.state()
			_, err = state.preparer.Prepare(context.Background(), input.state().Continuation, input.state().IssuedAt, input.state().ExpiresAt, func(_ context.Context, _ otp.Challenge, recipient delivery.Recipient, message delivery.RenderedMessage) error {
				if message.Locale != tc.want || recipient.Address != "+12025550123" || !strings.Contains(message.Body, " ") {
					t.Fatal("prepared invocation did not retain selected SMS language and destination")
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			wire, err := invocation.Generate(context.Background(), 1)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(wire)
			if _, err := issuer.Restore(context.Background(), root, input, 1, wire); err != nil || calls != 1 {
				t.Fatal("generation or restoration reread preference", err)
			}
			if !reflect.DeepEqual(issuer.state().store.send.locales, []string{"en", "fi"}) {
				t.Fatal("invocation mutated shared locale defaults")
			}
		})
	}
}

func TestPhoneEnrollmentPreferenceFailureStopsPreparation(t *testing.T) {
	for _, mode := range []string{"error", "panic", "canceled"} {
		t.Run(mode, func(t *testing.T) {
			config, root, input := phoneEnrollmentLocaleFixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			config.PreferredLocale = func(context.Context, identity.TenantID, identity.UserID, authentication.BearerCredential) (string, error) {
				if mode == "panic" {
					panic("private preference failure")
				}
				if mode == "canceled" {
					cancel()
				}
				return "", errors.New("private preference failure")
			}
			issuer, err := NewPhoneEnrollmentIssuer(config)
			if err != nil {
				t.Fatal(err)
			}
			invocation, err := issuer.PrepareGeneration(ctx, root, input)
			want := ErrUnavailable
			if mode == "canceled" {
				want = context.Canceled
			}
			if !errors.Is(err, want) || invocation.state() != nil {
				t.Fatal("preference failure returned generation custody or leaked its cause", err)
			}
		})
	}
}

func TestPhoneEnrollmentPreferredLocalesRequireCompleteCanonicalSMS(t *testing.T) {
	for _, mode := range []string{"missing template", "noncanonical"} {
		config, _, _ := phoneEnrollmentLocaleFixture(t)
		config.PreferredLocale = func(context.Context, identity.TenantID, identity.UserID, authentication.BearerCredential) (string, error) {
			return "fi", nil
		}
		if mode == "missing template" {
			config.Templates = config.Templates[:1]
		} else {
			config.LocaleChain[1], config.Templates[1].Locale = "FI", "FI"
		}
		if issuer, err := NewPhoneEnrollmentIssuer(config); !errors.Is(err, ErrInvalidConfiguration) || issuer != nil {
			t.Fatal("selected locale policy accepted an incomplete or noncanonical SMS template")
		}
	}
}
