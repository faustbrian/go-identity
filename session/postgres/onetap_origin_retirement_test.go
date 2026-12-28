package postgres

import (
	"testing"

	"github.com/faustbrian/go-authorization/v3"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

func oneTapRetirementPreAuthFixture(t *testing.T) (kernel.OneTapOriginRetirementScope, identity.CommandBinding, session.PreAuthTransaction, session.PreAuthProviderBinding) {
	t.Helper()
	b, record, provider := oneTapStorageFixture(t)
	b.CommandID = "AgICAgICAgICAgICAgICAg"
	b.CorrelationID = string(b.CommandID)
	bound, err := record.ProviderBindings()
	if err != nil {
		t.Fatal(err)
	}
	provider.ProviderID = "test-issuer"
	bound.Provider = provider
	record, err = session.NewProviderPreAuthTransaction(bound)
	if err != nil {
		t.Fatal(err)
	}
	scope := kernel.OneTapOriginRetirementScope{TenantID: b.TenantID, OriginCommandID: b.CommandID, FlowID: bound.Transaction.Binding.ID,
		GrantPurpose: "identity.oauth.onetap-callback", Source: kernel.OneTapOriginRetirementSource{ProviderID: provider.ProviderID, ProviderVersion: provider.ProviderVersion, ProviderEpoch: 11, DisabledVersion: 12, SourceGeneration: 1}}
	return scope, b, record, provider
}

func TestOneTapOriginRetirementPreAuthKeepsOriginalSelectedScope(t *testing.T) {
	scope, original, record, provider := oneTapRetirementPreAuthFixture(t)
	if err := validateOneTapRetirementPreAuth(scope, original, record, provider); err != nil {
		t.Fatal("original flow did not match its retained Start and provider", err)
	}
	for _, kind := range []string{"origin", "tenant", "flow", "provider", "profile", "purpose", "policy", "correlation", "record", "anonymous", "actor", "user", "selected"} {
		t.Run(kind, func(t *testing.T) {
			candidate, binding, chosen := scope, original, provider
			switch kind {
			case "origin":
				candidate.OriginCommandID = "AwMDAwMDAwMDAwMDAwMDAw"
			case "tenant":
				candidate.TenantID = "foreign-tenant"
			case "flow":
				candidate.FlowID = "BAQEBAQEBAQEBAQEBAQEBA"
			case "provider":
				candidate.Source.ProviderID = "other-provider"
			case "profile":
				candidate.Source.ProviderVersion++
			case "purpose":
				candidate.GrantPurpose = "identity.oauth.callback"
			case "policy":
				binding.PolicyVersion--
			case "correlation":
				binding.CorrelationID = "BQUFBQUFBQUFBQUFBQUFBQ"
			case "record":
				binding.RecordID = "BgYGBgYGBgYGBgYGBgYGBg"
			case "anonymous":
				binding.AnonymousFlowID = "BgYGBgYGBgYGBgYGBgYGBg"
			case "actor":
				binding.ActorKind = authorization.SubjectUser
			case "user":
				binding.UserID = "onetap-user"
			case "selected":
				chosen.ClientID = "other-client"
			}
			if validateOneTapRetirementPreAuth(candidate, binding, record, chosen) == nil {
				t.Fatal("foreign original selection acquired pre-auth retirement")
			}
		})
	}
	if err := RetireAssertionOneTapPreAuth(t.Context(), kernel.Work{}, nil, identity.Command{}, Config{}, original, record, provider); err == nil {
		t.Fatal("original scalar metadata manufactured native retirement authority")
	}
	if _, err := OneTapOriginPreAuthSettled(t.Context(), kernel.Work{}, nil, identity.Command{}, Config{}); err == nil {
		t.Fatal("structural Work read original settlement")
	}
}

// A link origin's retirement admits only that user's own link start and a
// flow committed to that user.
func TestOneTapLinkOriginRetirementPreAuthKeepsTheUsersScope(t *testing.T) {
	start, link, provider, _ := oneTapLinkPreAuthFixture(t)
	bound, err := link.ProviderBindings()
	if err != nil {
		t.Fatal(err)
	}
	scope := kernel.OneTapOriginRetirementScope{TenantID: start.TenantID, OriginCommandID: start.CommandID, FlowID: bound.Transaction.Binding.ID,
		GrantPurpose: "identity.oauth.onetap-link-callback", OriginUserID: start.UserID,
		Source: kernel.OneTapOriginRetirementSource{ProviderID: provider.ProviderID, ProviderVersion: provider.ProviderVersion, ProviderEpoch: 11, DisabledVersion: 12, SourceGeneration: 1}}
	if err := validateOneTapRetirementPreAuth(scope, start, link, provider); err != nil {
		t.Fatal("the user's own link flow did not match its link start", err)
	}
	_, anonymousStart, anonymousRecord, _ := oneTapRetirementPreAuthFixture(t)
	for name, alter := range map[string]func(*kernel.OneTapOriginRetirementScope, *identity.CommandBinding, *session.PreAuthTransaction){
		"another user": func(s *kernel.OneTapOriginRetirementScope, b *identity.CommandBinding, _ *session.PreAuthTransaction) {
			s.OriginUserID = "member-b"
		},
		"another user's start": func(_ *kernel.OneTapOriginRetirementScope, b *identity.CommandBinding, _ *session.PreAuthTransaction) {
			b.UserID, b.ActorID = "member-b", "member-b"
		},
		"sign-in purpose": func(s *kernel.OneTapOriginRetirementScope, _ *identity.CommandBinding, _ *session.PreAuthTransaction) {
			s.GrantPurpose = "identity.oauth.onetap-callback"
		},
		"anonymous record": func(_ *kernel.OneTapOriginRetirementScope, _ *identity.CommandBinding, r *session.PreAuthTransaction) {
			*r = anonymousRecord
		},
		"anonymous start": func(_ *kernel.OneTapOriginRetirementScope, b *identity.CommandBinding, _ *session.PreAuthTransaction) {
			*b = anonymousStart
		},
		"no user": func(s *kernel.OneTapOriginRetirementScope, _ *identity.CommandBinding, _ *session.PreAuthTransaction) {
			s.OriginUserID = ""
		},
	} {
		t.Run(name, func(t *testing.T) {
			candidate, binding, record := scope, start, link
			alter(&candidate, &binding, &record)
			if validateOneTapRetirementPreAuth(candidate, binding, record, provider) == nil {
				t.Fatal("a mismatched link retirement was admitted")
			}
		})
	}
}

// Retirement admits a direct assertion flow of any registered provider and a
// Google redirect-mode flow; a redirect flow of another provider or another
// mode is refused.
func TestOneTapRetirementAdmitsAssertionAndGoogleRedirectProviders(t *testing.T) {
	for _, tc := range []struct {
		name     string
		provider session.PreAuthProviderBinding
		ok       bool
	}{
		{"assertion", session.PreAuthProviderBinding{ProviderID: "test-issuer", ProviderVersion: 2, ClientID: "client", Mode: session.PreAuthProviderCallback}, true},
		{"google redirect", session.PreAuthProviderBinding{ProviderID: "google", ProviderVersion: 2, ClientID: "client", Mode: session.PreAuthProviderRedirect}, true},
		{"other redirect", session.PreAuthProviderBinding{ProviderID: "test-issuer", ProviderVersion: 2, ClientID: "client", Mode: session.PreAuthProviderRedirect}, false},
		{"no mode", session.PreAuthProviderBinding{ProviderID: "google", ProviderVersion: 2, ClientID: "client"}, false},
		{"no version", session.PreAuthProviderBinding{ProviderID: "test-issuer", ClientID: "client", Mode: session.PreAuthProviderCallback}, false},
	} {
		if retirableOneTapProvider(tc.provider) != tc.ok {
			t.Fatal(tc.name)
		}
	}
}
