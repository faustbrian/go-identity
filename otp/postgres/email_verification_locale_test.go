package postgres

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	bearerauth "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	"github.com/faustbrian/go-identity/otp"
)

func TestEmailVerificationPreferredLocalePreparation(t *testing.T) {
	for _, tc := range []struct {
		name, preference, wantLocale string
		unavailable, canceled        bool
	}{
		{name: "saved Finnish", preference: "fi", wantLocale: "fi"},
		{name: "absent preference", wantLocale: "en"},
		{name: "unsupported preference", preference: "de", wantLocale: "en"},
		{name: "lookup unavailable", unavailable: true},
		{name: "caller cancellation", unavailable: true, canceled: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, original, _ := preparedSendFixture(t)
			r, _, err := p.originalPreparedSend(context.Background(), original)
			if err != nil {
				t.Fatal(err)
			}
			templates := preparedSendTemplates("English {{.code}}")
			finnish := templates[0]
			finnish.Locale, finnish.Subject, finnish.Body = "fi", "Vahvistus", "Suomi {{.code}}"
			templates = append(templates, finnish)
			p, err = newPreparedSendContributor(p, p.send.delivery, preparedSendConfig{preparation: otp.SendPreparationConfig{Policy: p.send.policy, TemplateID: p.send.template, TemplateVersion: p.send.templateVersion, LocaleChain: []string{"en", "fi"}}, provider: p.send.provider, contributors: p.send.contributors, templates: templates})
			if err != nil {
				t.Fatal(err)
			}
			spec, _ := original.Feature()
			bearer, _ := original.SessionToken()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			config := EmailVerificationConfig{PreferredLocale: func(call context.Context, tenant identity.TenantID, user identity.UserID, possession bearerauth.BearerCredential) (string, error) {
				if call != ctx || tenant != spec.Binding.TenantID || user != spec.Binding.UserID || possession.Token() != bearer.Token() {
					t.Fatal("locale lookup lost original session scope")
				}
				if tc.canceled {
					cancel()
				}
				if tc.unavailable {
					return "", errors.New("private preference failure")
				}
				return tc.preference, nil
			}}
			p.emailVerification = &emailVerificationProfile{preferredLocale: config.PreferredLocale}
			original, err = p.mapPreparedSendRequest(ctx, r, spec.Binding, bearer)
			if err != nil {
				t.Fatal(err)
			}
			preparer, err := p.prepareEmailVerificationSend(ctx, original)
			if tc.unavailable {
				want := ErrUnavailable
				if tc.canceled {
					want = context.Canceled
				}
				if !errors.Is(err, want) || preparer != nil {
					t.Fatal("lookup failure did not stop preparation with its redacted outcome")
				}
				return
			}
			if err != nil || preparer == nil {
				t.Fatal("preferred-locale preparation failed", err)
			}
			_, err = preparer.Prepare(ctx, r.continuation, r.issuedAt, r.expiresAt, func(_ context.Context, challenge otp.Challenge, recipient delivery.Recipient, message delivery.RenderedMessage) error {
				if message.Locale != tc.wantLocale {
					t.Fatal("message did not use selected locale")
				}
				prefix := "English "
				if tc.wantLocale == "fi" {
					prefix = "Suomi "
				}
				code, err := auth.NewOneTimeCode(strings.TrimPrefix(message.Body, prefix))
				if err != nil || !strings.HasPrefix(message.Body, prefix) {
					t.Fatal("localized message did not carry its code")
				}
				scope, _ := r.continuation.DigestScope()
				stored, _ := challenge.Bindings()
				matches, err := p.codec.verifier.Compare(scope, stored.Digest, code)
				binding, _ := r.continuation.Bindings()
				if err != nil || !matches || recipient.Address != binding.Scope.Destination.Value() {
					t.Fatal("localized rendering changed code or destination")
				}
				return nil
			})
			if err != nil {
				t.Fatal("localized generation failed", err)
			}
			if !reflect.DeepEqual(p.send.locales, []string{"en", "fi"}) {
				t.Fatal("request locale mutated immutable defaults")
			}
		})
	}
}
