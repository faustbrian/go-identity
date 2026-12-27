package postgres

import (
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

func TestOneTapOriginRetirementReadsSealedMetadataWithoutCallbackAuthority(t *testing.T) {
	keys, err := keyring.New(map[string][]byte{"retirement-test": make([]byte, 32)})
	if err != nil {
		t.Fatal(err)
	}
	crypto, err := envelope.NewService(keys)
	if err != nil {
		t.Fatal(err)
	}
	c := OneTapStartConfig{CurrentEnvelopeKey: "retirement-test"}
	s := &OneTapStartService{config: func() OneTapStartConfig { return c }, envelopes: crypto, profile: [32]byte{51},
		profileAt: func(version uint64) ([32]byte, error) { return [32]byte{50 + byte(version)}, nil }}
	op := kernel.OneTapStartOperation()
	b := identity.CommandBinding{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", CorrelationID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: "tenant-a",
		ActorID: "native-onetap", ActorKind: authorization.SubjectServiceAccount, AnonymousFlowID: "AgICAgICAgICAgICAgICAg", RecordID: "AgICAgICAgICAgICAgICAg",
		PolicyID: "onetap", PolicyVersion: 1, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion}
	expired := time.Date(2020, 1, 1, 0, 5, 0, 0, time.UTC)
	grant := kernel.CapabilityPlan{Purpose: oneTapCallbackPurpose, MaxUses: 1, ExpiresAt: expired}
	aad, err := s.callbackAAD(b, expired)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := s.sealOneTap(t.Context(), aad, oneTapStoredCallbackGrant{Original: rpStoredBinding(b), Grant: rpStoredGrant(grant), Proof: []byte("not-an-authenticating-proof")}, 65536)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	got, err := s.openOneTapRetirementGrant(t.Context(), b, expired, wire)
	if err != nil || got != grant {
		t.Fatal("expired original sealed metadata did not remain available for retirement", err)
	}
	// Custody sealed under an earlier policy version opens with that version's
	// profile, not the service's current one.
	s.profile[0]++
	if got, err := s.openOneTapRetirementGrant(t.Context(), b, expired, wire); err != nil || got != grant {
		t.Fatal("retirement opened custody with the current profile instead of the original's version", err)
	}
	s.profileAt = func(uint64) ([32]byte, error) { return [32]byte{99}, nil }
	if got, err := s.openOneTapRetirementGrant(t.Context(), b, expired, wire); err == nil || got != (kernel.CapabilityPlan{}) {
		t.Fatal("another deployment profile or connection epoch opened original custody")
	}
}

func TestOneTapOriginRetirementRejectsMissingNativeOwner(t *testing.T) {
	for _, s := range []*OneTapStartService{nil, {}} {
		if receipt, err := s.RetireDisabledProviderOrigin(t.Context(), nil, OneTapOriginRetirementRequest{}); err == nil || receipt != (identity.CommandResult{}) {
			t.Fatal("unconfigured owner manufactured a retirement checkpoint")
		}
	}
}

func TestOneTapOriginRetirementSettledAcceptsOnlyTheJournaledCode(t *testing.T) {
	feature := &identity.FeatureReceipt{Operation: kernel.OneTapOriginRetirementOperation()}
	settled := identity.CommandResult{Outcome: identity.CommitOutcomeNotCommitted, Feature: feature}
	if !OneTapOriginRetirementSettled(settled, kernel.TypedFeatureFailureError{Code: kernel.FeatureFailureOneTapOriginAlreadySettled}) {
		t.Fatal("journaled settled outcome was not done")
	}
	committed := settled
	committed.Outcome = identity.CommitOutcomeCommitted
	proxy := settled
	proxy.Feature = &identity.FeatureReceipt{Operation: kernel.OAuthProxyOriginRetirementOperation()}
	for name, test := range map[string]struct {
		result identity.CommandResult
		err    error
	}{
		"bare conflict": {settled, identity.ConflictError{}},
		"proxy code":    {settled, kernel.TypedFeatureFailureError{Code: kernel.FeatureFailureOAuthProxyAlreadyRetired}},
		"committed":     {committed, kernel.TypedFeatureFailureError{Code: kernel.FeatureFailureOneTapOriginAlreadySettled}},
		"other feature": {proxy, kernel.TypedFeatureFailureError{Code: kernel.FeatureFailureOneTapOriginAlreadySettled}},
		"no error":      {settled, nil},
	} {
		if OneTapOriginRetirementSettled(test.result, test.err) {
			t.Fatal("non-settled outcome counted as done:", name)
		}
	}
}

// Retirement admits this service's own flows issued under the current or an
// earlier version of its policy, classifies a later version as a newer
// rollout's, and refuses any other policy or binding.
func TestOneTapRetirementPolicyAdmitsEarlierVersionsOnly(t *testing.T) {
	c := OneTapStartConfig{Issuance: session.PreAuthIssuerConfig{Origin: "https://app.example", PolicyID: "onetap", PolicyVersion: 5}}
	selected := session.PreAuthProviderBinding{ProviderID: "google", ProviderVersion: 2, ClientID: "client"}
	s := &OneTapStartService{config: func() OneTapStartConfig { return c }, selected: selected}
	issued := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	bound := func(policy string, version uint64) session.ProviderPreAuthTransactionSpec {
		return session.ProviderPreAuthTransactionSpec{Provider: selected, Transaction: session.PreAuthTransactionSpec{Binding: session.PreAuthBinding{
			IssuedAt: issued, ExpiresAt: issued.Add(5 * time.Minute),
			Intent: session.PreAuthIntent{Action: oneTapStartOperationID, Origin: c.Issuance.Origin, PolicyID: policy, PolicyVersion: version}}}}
	}
	for _, tc := range []struct {
		name    string
		spec    session.ProviderPreAuthTransactionSpec
		fit     oneTapRetirementPolicyFit
		retires bool
	}{
		{"current version", bound("onetap", 5), oneTapRetirementPolicyAdmitted, true},
		{"earlier version", bound("onetap", 4), oneTapRetirementPolicyAdmitted, true},
		{"first version", bound("onetap", 1), oneTapRetirementPolicyAdmitted, true},
		{"later version", bound("onetap", 6), oneTapRetirementPolicyNewer, false},
		{"zero version", bound("onetap", 0), oneTapRetirementPolicyForeign, false},
		{"another policy", bound("onetap-other", 5), oneTapRetirementPolicyForeign, false},
		{"another policy, later version", bound("onetap-other", 6), oneTapRetirementPolicyForeign, false},
		{"another provider", func() session.ProviderPreAuthTransactionSpec {
			b := bound("onetap", 4)
			b.Provider.ProviderID = "other"
			return b
		}(), oneTapRetirementPolicyForeign, false},
		{"another origin", func() session.ProviderPreAuthTransactionSpec {
			b := bound("onetap", 4)
			b.Transaction.Binding.Intent.Origin = "https://sibling.example"
			return b
		}(), oneTapRetirementPolicyForeign, false},
	} {
		if got := s.oneTapRetirementPolicy(tc.spec); got != tc.fit || s.oneTapRetirementRecordAdmitted(tc.spec) != tc.retires {
			t.Fatal(tc.name, got)
		}
	}
}
