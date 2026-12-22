package postgres

import (
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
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
	s := &OneTapStartService{config: func() OneTapStartConfig { return c }, envelopes: crypto, profile: [32]byte{51}}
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
	s.profile[0]++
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
