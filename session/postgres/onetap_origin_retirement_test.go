package postgres

import (
	"testing"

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
	for _, kind := range []string{"origin", "tenant", "flow", "provider", "profile", "purpose", "policy"} {
		t.Run(kind, func(t *testing.T) {
			candidate, binding := scope, original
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
			}
			if validateOneTapRetirementPreAuth(candidate, binding, record, provider) == nil {
				t.Fatal("foreign original selection acquired pre-auth retirement")
			}
		})
	}
	if err := RetireAssertionOneTapPreAuth(t.Context(), kernel.Work{}, nil, identity.Command{}, Config{}, original, record, provider); err == nil {
		t.Fatal("original scalar metadata manufactured native retirement authority")
	}
}
