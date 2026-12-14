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

func managedEmailLocalePhase(t *testing.T, c EmailManagementConfig) *emailManagementPhase {
	t.Helper()
	_, request, fields, binding := phonePrimaryFixture(t, "identity.email.verification-send")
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

func TestManagedEmailPreferredLocaleRendersSavedLanguage(t *testing.T) {
	for _, tc := range []struct{ name, preference, want string }{
		{"saved Finnish", "fi", "fi"},
		{"absent preference", "", "en"},
		{"unsupported preference", "de", "en"},
		{"noncanonical preference", "FI", "en"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			calls := 0
			c := EmailManagementConfig{Delivery: SignupDeliveryConfig{Locales: []string{"en", "fi"}}}
			c.PreferredLocale = func(call context.Context, tenant identity.TenantID, user identity.UserID, bearer authentication.BearerCredential) (string, error) {
				calls++
				if call != ctx || tenant != "tenant" || user != "user" || bearer.Token() == "" {
					t.Fatal("preference lookup lost original tenant, user or bearer")
				}
				return tc.preference, nil
			}
			phase := managedEmailLocalePhase(t, c)
			locales, err := phase.deliveryLocales(ctx)
			if err != nil || !slices.Equal(locales, []string{tc.want}) || calls != 1 {
				t.Fatalf("saved language was not selected: locales=%v calls=%d err=%v", locales, calls, err)
			}
			renderer, err := delivery.NewTemplateRenderer([]delivery.Template{
				{ID: "verify", Version: 1, Channel: delivery.ChannelEmail, Locale: "en", Body: "Verify", ContentType: "text/plain", MaxRenderedBytes: 128},
				{ID: "verify", Version: 1, Channel: delivery.ChannelEmail, Locale: "fi", Body: "Vahvista", ContentType: "text/plain", MaxRenderedBytes: 128},
			})
			if err != nil {
				t.Fatal(err)
			}
			rendered, err := renderer.Render(ctx, delivery.Message{Purpose: "identity.email.verification-request", Channel: delivery.ChannelEmail, Recipient: delivery.Recipient{Channel: delivery.ChannelEmail, Address: "person@example.test", ScopeDigest: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}, TemplateID: "verify", TemplateVersion: 1, LocaleChain: locales})
			if err != nil || rendered.Locale != tc.want {
				t.Fatal("verification template did not use the saved language", err)
			}
			locales[0] = "sv"
			if !slices.Equal(c.Delivery.Locales, []string{"en", "fi"}) {
				t.Fatal("saved language mutated startup defaults")
			}
		})
	}
}

func TestManagedEmailPreferredLocaleFailuresDenyPreparation(t *testing.T) {
	for _, failure := range []string{"read error", "panic", "cancellation"} {
		t.Run(failure, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			c := EmailManagementConfig{Delivery: SignupDeliveryConfig{Locales: []string{"en", "fi"}}}
			c.PreferredLocale = func(context.Context, identity.TenantID, identity.UserID, authentication.BearerCredential) (string, error) {
				if failure == "panic" {
					panic("private preference failure")
				}
				if failure == "cancellation" {
					cancel()
				}
				return "", errors.New("private preference failure")
			}
			locales, err := managedEmailLocalePhase(t, c).deliveryLocales(ctx)
			want := error(identity.UnavailableError{})
			if failure == "cancellation" {
				want = context.Canceled
			}
			if len(locales) != 0 || !errors.Is(err, want) {
				t.Fatal("failed preference read admitted delivery or exposed a diagnostic", err)
			}
		})
	}
}

func TestManagedEmailPreferredLocaleRequiresOriginalSubject(t *testing.T) {
	c := EmailManagementConfig{Delivery: SignupDeliveryConfig{Locales: []string{"en", "fi"}}, PreferredLocale: func(context.Context, identity.TenantID, identity.UserID, authentication.BearerCredential) (string, error) {
		t.Fatal("unbound original reached preference storage")
		return "", nil
	}}
	for _, change := range []func(*emailManagementPhase){
		func(p *emailManagementPhase) { p.primary = EmailPrimaryAdmission{} },
		func(p *emailManagementPhase) { p.link.Binding.UserID = "other" },
		func(p *emailManagementPhase) { p.link.Binding.TenantID = "other" },
	} {
		p := managedEmailLocalePhase(t, c)
		change(p)
		if locales, err := p.deliveryLocales(context.Background()); err == nil || len(locales) != 0 {
			t.Fatal("unbound original admitted preference selection")
		}
	}
	if locales, err := managedEmailLocalePhase(t, c).deliveryLocales(nil); !errors.Is(err, password.ErrPasswordWork) || len(locales) != 0 {
		t.Fatal("nil context admitted preference selection", err)
	}
}

func TestManagedEmailPreferredLocaleFailurePrecedesIssuance(t *testing.T) {
	calls := 0
	c := EmailManagementConfig{Delivery: SignupDeliveryConfig{Locales: []string{"en", "fi"}}, PreferredLocale: func(context.Context, identity.TenantID, identity.UserID, authentication.BearerCredential) (string, error) {
		calls++
		return "", errors.New("private preference failure")
	}}
	wire, err := managedEmailLocalePhase(t, c).generate(context.Background(), 1, risk.ProtectedProviderAdmission{})
	if len(wire) != 0 || !errors.Is(err, identity.UnavailableError{}) || calls != 1 {
		t.Fatal("fresh generation reached issuance before resolving saved language", err)
	}
}

func TestManagedEmailUnselectedLocalePreservesFallbackChain(t *testing.T) {
	c := EmailManagementConfig{Delivery: SignupDeliveryConfig{Locales: []string{"en", "fi"}}}
	p := managedEmailLocalePhase(t, c)
	locales, err := p.deliveryLocales(context.Background())
	if err != nil || !slices.Equal(locales, c.Delivery.Locales) {
		t.Fatal("unselected configuration changed original locale chain", err)
	}
	locales[0] = "sv"
	if !slices.Equal(c.Delivery.Locales, []string{"en", "fi"}) {
		t.Fatal("invocation mutated configured fallback chain")
	}
}

func TestManagedEmailPreferredLocalePolicyRequiresCanonicalVerificationProfile(t *testing.T) {
	preferred := func(context.Context, identity.TenantID, identity.UserID, authentication.BearerCredential) (string, error) {
		t.Fatal("construction read a preference")
		return "", nil
	}
	for _, locales := range [][]string{nil, {"FI"}, {"en_US"}, {"en", "en"}, {""}, {"*"}, {"en;q=1"}} {
		c := EmailManagementConfig{Delivery: SignupDeliveryConfig{Locales: locales}, PreferredLocale: preferred}
		if !errors.Is(validateEmailManagementPreferredLocales(c, "identity.email.verification-send"), password.ErrPasswordWork) {
			t.Fatal("noncanonical configured locale admitted saved preference selection")
		}
		c.PreferredLocale = nil
		if err := validateEmailManagementPreferredLocales(c, "identity.email.verification-send"); err != nil {
			t.Fatal("unselected configuration changed legacy validation", err)
		}
	}
	c := EmailManagementConfig{Delivery: SignupDeliveryConfig{Locales: []string{"en", "fi"}}, PreferredLocale: preferred}
	if err := validateEmailManagementPreferredLocales(c, "identity.email.verification-send"); err != nil {
		t.Fatal("canonical saved-language policy rejected", err)
	}
	if err := validateEmailManagementPreferredLocales(c, "identity.email.change-request"); !errors.Is(err, password.ErrPasswordWork) {
		t.Fatal("verification-language selection enabled the change profile", err)
	}
}
