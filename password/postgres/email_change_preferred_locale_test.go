package passwordpostgres

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	authentication "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	email "github.com/faustbrian/go-identity/email"
	password "github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/risk"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

func emailChangePreferredLocalePhase(t *testing.T, c EmailManagementConfig) *emailManagementPhase {
	t.Helper()
	_, request, fields, binding := phonePrimaryFixture(t, "identity.email.change-request")
	var sessionFields []identity.FeatureField
	for _, field := range fields {
		if strings.HasPrefix(field.Name, "source-session.") {
			sessionFields = append(sessionFields, field)
		}
	}
	original, err := sessionpg.OriginalSessionFromFields(binding.TenantID, binding.UserID, sessionFields)
	if err != nil {
		t.Fatal(err)
	}
	primary := EmailPrimaryRequest{TenantID: binding.TenantID, CommandID: binding.CommandID, Session: request.Session}
	return &emailManagementPhase{service: &EmailManagementService{config: func() EmailManagementConfig { return c }}, primary: EmailPrimaryAdmission{custody: func() emailPrimaryCustody {
		return emailPrimaryCustody{request: primary, original: original}
	}}, link: email.ManagedVerificationSpec{Binding: binding}}
}

func TestEmailChangePreferredLocaleRendersOriginalSubjectLanguage(t *testing.T) {
	for _, tc := range []struct{ name, preference, want string }{
		{"saved Finnish", "fi", "fi"},
		{"absent preference", "", "en"},
		{"unsupported preference", "de", "en"},
		{"noncanonical preference", "FI", "en"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			calls := 0
			c := EmailManagementConfig{
				Delivery:           SignupDeliveryConfig{Locales: []string{"en", "fi"}},
				ChangeNotification: &EmailChangeNotificationConfig{Locales: []string{"sv", "en"}},
			}
			c.PreferredLocale = func(call context.Context, tenant identity.TenantID, user identity.UserID, original authentication.BearerCredential) (string, error) {
				calls++
				if call != ctx || tenant != "tenant" || user != "user" || original.Token() == "" {
					t.Fatal("new-address language lookup lost admitted original subject or session")
				}
				return tc.preference, nil
			}
			locales, err := emailChangePreferredLocalePhase(t, c).deliveryLocales(ctx)
			if err != nil || !slices.Equal(locales, []string{tc.want}) || calls != 1 {
				t.Fatalf("new-address confirmation did not select the original subject language: locales=%v calls=%d err=%v", locales, calls, err)
			}
			renderer, err := delivery.NewTemplateRenderer([]delivery.Template{
				{ID: "change-confirm", Version: 1, Channel: delivery.ChannelEmail, Locale: "en", Body: "Confirm new address", ContentType: "text/plain", MaxRenderedBytes: 128},
				{ID: "change-confirm", Version: 1, Channel: delivery.ChannelEmail, Locale: "fi", Body: "Vahvista uusi osoite", ContentType: "text/plain", MaxRenderedBytes: 128},
			})
			if err != nil {
				t.Fatal(err)
			}
			rendered, err := renderer.Render(ctx, delivery.Message{Purpose: "identity.email.verification-request", Channel: delivery.ChannelEmail, Recipient: delivery.Recipient{Channel: delivery.ChannelEmail, Address: "new@example.test", ScopeDigest: strings.Repeat("a", 64)}, TemplateID: "change-confirm", TemplateVersion: 1, LocaleChain: locales})
			if err != nil || rendered.Locale != tc.want {
				t.Fatal("new-address confirmation template ignored the selected language", err)
			}
			locales[0] = "de"
			if !slices.Equal(c.Delivery.Locales, []string{"en", "fi"}) || !slices.Equal(c.ChangeNotification.Locales, []string{"sv", "en"}) {
				t.Fatal("confirmation language changed configured defaults or the separate old-address notice")
			}
		})
	}
}

func TestEmailChangePreferredLocaleFailuresPrecedeIssuance(t *testing.T) {
	for _, mode := range []string{"read error", "panic", "cancellation"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			calls := 0
			c := EmailManagementConfig{Delivery: SignupDeliveryConfig{Locales: []string{"en", "fi"}}}
			c.PreferredLocale = func(context.Context, identity.TenantID, identity.UserID, authentication.BearerCredential) (string, error) {
				calls++
				if mode == "panic" {
					panic("private preference failure")
				}
				if mode == "cancellation" {
					cancel()
					return "fi", nil
				}
				return "", errors.New("private preference failure")
			}
			wire, err := emailChangePreferredLocalePhase(t, c).generate(ctx, 1, risk.ProtectedProviderAdmission{})
			want := error(identity.UnavailableError{})
			if mode == "cancellation" {
				want = context.Canceled
			}
			if len(wire) != 0 || !errors.Is(err, want) || calls != 1 {
				t.Fatal("unavailable preference reached new-address link issuance or lost error semantics", err)
			}
		})
	}
}

func TestEmailChangePreferredLocaleDefaultAndGenericContractRemainUnchanged(t *testing.T) {
	c := EmailManagementConfig{Delivery: SignupDeliveryConfig{Locales: []string{"en", "fi"}}}
	locales, err := emailChangePreferredLocalePhase(t, c).deliveryLocales(t.Context())
	if err != nil || !slices.Equal(locales, c.Delivery.Locales) {
		t.Fatal("unselected change request lost its existing configured fallback chain", err)
	}
	locales[0] = "sv"
	if !slices.Equal(c.Delivery.Locales, []string{"en", "fi"}) {
		t.Fatal("unselected change request mutated startup locale custody")
	}
	c.PreferredLocale = func(context.Context, identity.TenantID, identity.UserID, authentication.BearerCredential) (string, error) {
		t.Fatal("construction invoked a saved-language reader")
		return "", nil
	}
	source, _, _, _ := phonePrimaryFixture(t, "identity.email.change-request")
	if err := validateEmailManagementPreferredLocales(c, source.primary.config.Action); !errors.Is(err, password.ErrPasswordWork) {
		t.Fatal("generic verification-only locale contract silently enabled change requests", err)
	}
	if service, err := NewEmailManagementService(source.primary, c, nil); service != nil || !errors.Is(err, password.ErrPasswordWork) {
		t.Fatal("generic constructor silently enabled change-request preferences", err)
	}
}

func TestEmailChangePreferredLocaleRejectsInvalidConfiguredLanguages(t *testing.T) {
	for _, locales := range [][]string{nil, {"FI"}, {"en_US"}, {"en", "en"}, {""}} {
		c := EmailManagementConfig{Delivery: SignupDeliveryConfig{Locales: locales}}
		c.PreferredLocale = func(context.Context, identity.TenantID, identity.UserID, authentication.BearerCredential) (string, error) {
			t.Fatal("invalid configured language policy reached preference storage")
			return "fi", nil
		}
		if result, err := emailChangePreferredLocalePhase(t, c).deliveryLocales(t.Context()); !errors.Is(err, password.ErrPasswordWork) || len(result) != 0 {
			t.Fatal("invalid configured language policy enabled new-address rendering", err)
		}
	}
}
