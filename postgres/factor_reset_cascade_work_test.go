package postgres

import (
	"bytes"
	"context"
	"math"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func factorResetWorkFixture() (identity.CommandBinding, FeatureRegistration, LifecyclePlan, identity.FeatureReceipt) {
	op := factorResetCascadeOperation()
	b := identity.CommandBinding{CommandID: "AAAAAAAAAAAAAAAAAAAAAQ", TenantID: "tenant", UserID: "target", ActorID: "administrator", ActorKind: authorization.SubjectUser, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: 1, PolicyID: "reset-policy", PolicyVersion: 3, CorrelationID: "reset-correlation", RecordID: "target"}
	registration := FeatureRegistration{Contributor: ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}, Operation: op}
	life := LifecyclePlan{EventType: "factor.reset.v1", BeforeVersion: 7, AfterVersion: 8}
	return b, registration, life, identity.FeatureReceipt{Operation: op, BeforeVersion: 7, AfterVersion: 8}
}

func factorResetWorkPolicyConfig() FactorResetCascadeConfig {
	c := FactorResetCascadeConfig{PolicyVersion: 201, MaximumDuration: time.Hour, ConsumerContracts: map[string]StatusConsumerContract{}}
	for i, consumer := range []string{"identity/mfa", "webauthn", "passkey", "identity/session", "identity/session/valkey", "audit"} {
		c.ConsumerContracts[consumer] = StatusConsumerContract{Version: uint32(i + 1), Fingerprint: [32]byte{byte(i + 1)}}
	}
	return c
}

func TestFactorResetCascadePolicyFreezesCompleteOriginalContracts(t *testing.T) {
	c := factorResetWorkPolicyConfig()
	p, err := NewFactorResetCascadePolicy(c)
	if err != nil {
		t.Fatal(err)
	}
	c.ConsumerContracts["passkey"] = StatusConsumerContract{}
	if p.policy.config.ConsumerContracts["passkey"].Version != 3 || len(p.policy.definition) == 0 || !bytes.Contains(p.policy.definition, []byte("identity-factor-reset-policy-v1")) || p.policy.config.Reasons[0] != "approved-administrative-reset" {
		t.Fatal("original purpose/manifest/contracts were not frozen")
	}
	for name, mutate := range map[string]func(*FactorResetCascadeConfig){
		"missing consumer": func(c *FactorResetCascadeConfig) { delete(c.ConsumerContracts, "webauthn") },
		"extra consumer": func(c *FactorResetCascadeConfig) {
			c.ConsumerContracts["invented"] = StatusConsumerContract{Version: 1, Fingerprint: [32]byte{1}}
		},
		"unversioned": func(c *FactorResetCascadeConfig) {
			c.ConsumerContracts["audit"] = StatusConsumerContract{Fingerprint: [32]byte{1}}
		},
		"unfingerprinted":     func(c *FactorResetCascadeConfig) { c.ConsumerContracts["audit"] = StatusConsumerContract{Version: 1} },
		"zero policy":         func(c *FactorResetCascadeConfig) { c.PolicyVersion = 0 },
		"zero retention":      func(c *FactorResetCascadeConfig) { c.MaximumDuration = 0 },
		"lossy retention":     func(c *FactorResetCascadeConfig) { c.MaximumDuration += time.Nanosecond },
		"unbounded retention": func(c *FactorResetCascadeConfig) { c.MaximumDuration = 87600*time.Hour + time.Microsecond },
	} {
		t.Run(name, func(t *testing.T) {
			c := factorResetWorkPolicyConfig()
			mutate(&c)
			if _, err := NewFactorResetCascadePolicy(c); err == nil {
				t.Fatal("incomplete original cascade policy accepted")
			}
		})
	}
}

func TestFactorResetCascadePolicyIsBoundToOriginalCommand(t *testing.T) {
	config := factorResetWorkPolicyConfig()
	policy, err := NewFactorResetCascadePolicy(config)
	if err != nil {
		t.Fatal(err)
	}
	field, err := FactorResetCascadePolicyField(policy)
	if err != nil {
		t.Fatal(err)
	}
	binding, registration, _, _ := factorResetWorkFixture()
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{
		Binding: binding, Operation: registration.Operation, Fields: []identity.FeatureField{field},
	})
	if err != nil || !factorResetCascadePolicyMatches(command, policy) {
		t.Fatal("original command lost the selected policy", err)
	}
	config.PolicyVersion++
	newVersion, err := NewFactorResetCascadePolicy(config)
	if err != nil || factorResetCascadePolicyMatches(command, newVersion) {
		t.Fatal("policy version could be changed after reservation", err)
	}
	config.PolicyVersion--
	config.MaximumDuration += time.Minute
	newRetention, err := NewFactorResetCascadePolicy(config)
	if err != nil || factorResetCascadePolicyMatches(command, newRetention) {
		t.Fatal("retained policy duration could be changed after reservation", err)
	}
}

func TestFactorResetCascadeActionRequiresExactNativeFactorTransition(t *testing.T) {
	b, registration, life, receipt := factorResetWorkFixture()
	if !factorResetCascadeActionValid(b, registration, life, receipt) {
		t.Fatal("exact native reset transition denied")
	}
	for name, mutate := range map[string]func(*identity.CommandBinding, *FeatureRegistration, *LifecyclePlan, *identity.FeatureReceipt){
		"actor kind": func(b *identity.CommandBinding, _ *FeatureRegistration, _ *LifecyclePlan, _ *identity.FeatureReceipt) {
			b.ActorKind = authorization.SubjectServiceAccount
		},
		"factor target": func(b *identity.CommandBinding, _ *FeatureRegistration, _ *LifecyclePlan, _ *identity.FeatureReceipt) {
			b.RecordID = "AAAAAAAAAAAAAAAAAAAABA"
		},
		"foreign native owner": func(_ *identity.CommandBinding, r *FeatureRegistration, _ *LifecyclePlan, _ *identity.FeatureReceipt) {
			r.Contributor.Version++
		},
		"invented creation": func(_ *identity.CommandBinding, _ *FeatureRegistration, l *LifecyclePlan, r *identity.FeatureReceipt) {
			l.BeforeVersion, l.AfterVersion = 0, 1
			r.BeforeVersion, r.AfterVersion = 0, 1
		},
		"wrong event": func(_ *identity.CommandBinding, _ *FeatureRegistration, l *LifecyclePlan, _ *identity.FeatureReceipt) {
			l.EventType = "identifier.removed.v1"
		},
		"wrong index": func(_ *identity.CommandBinding, _ *FeatureRegistration, l *LifecyclePlan, _ *identity.FeatureReceipt) {
			l.EventIndex++
		},
		"wrong actual receipt": func(_ *identity.CommandBinding, _ *FeatureRegistration, _ *LifecyclePlan, r *identity.FeatureReceipt) {
			r.AfterVersion++
		},
		"wrapped epoch": func(_ *identity.CommandBinding, _ *FeatureRegistration, l *LifecyclePlan, r *identity.FeatureReceipt) {
			l.BeforeVersion, l.AfterVersion = math.MaxUint64, 0
			r.BeforeVersion, r.AfterVersion = math.MaxUint64, 0
		},
	} {
		t.Run(name, func(t *testing.T) {
			b, registration, life, receipt := factorResetWorkFixture()
			mutate(&b, &registration, &life, &receipt)
			if factorResetCascadeActionValid(b, registration, life, receipt) {
				t.Fatal("foreign or fabricated native factor transition accepted")
			}
		})
	}
}

func TestFactorResetCascadeLinksOnlyOriginalUnlinkedFactorEvent(t *testing.T) {
	b, _, life, _ := factorResetWorkFixture()
	original := StagedLifecycle{ID: lifecycleEventID(b.CommandID, 0), CommandID: b.CommandID, TenantID: b.TenantID, UserID: b.UserID, OperationID: b.OperationID, EventType: life.EventType, SubjectType: "factor_authority", SubjectID: string(b.UserID), BeforeVersion: 7, AfterVersion: 8, OccurredAt: time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)}
	if !factorResetCascadeEventValid(b, life, &original) {
		t.Fatal("exact original lifecycle event denied")
	}
	for name, mutate := range map[string]func(*StagedLifecycle){
		"event identity":     func(e *StagedLifecycle) { e.ID = "other" },
		"command":            func(e *StagedLifecycle) { e.CommandID = "AAAAAAAAAAAAAAAAAAAABQ" },
		"actor as target":    func(e *StagedLifecycle) { e.SubjectID = string(b.ActorID) },
		"identifier subject": func(e *StagedLifecycle) { e.SubjectType = "identifier" },
		"wrong tenant":       func(e *StagedLifecycle) { e.TenantID = "other" },
		"wrong authority":    func(e *StagedLifecycle) { e.AfterVersion++ },
		"existing cascade":   func(e *StagedLifecycle) { e.CascadeID = "AAAAAAAAAAAAAAAAAAAABQ"; e.CascadeGeneration = 1 },
		"zero time":          func(e *StagedLifecycle) { e.OccurredAt = time.Time{} },
	} {
		t.Run(name, func(t *testing.T) {
			event := original
			mutate(&event)
			if factorResetCascadeEventValid(b, life, &event) {
				t.Fatal("foreign, relinked or fabricated original event accepted")
			}
		})
	}
}

func TestFactorResetJournalCodecRetainsOriginalPendingCascade(t *testing.T) {
	b, _, _, receipt := factorResetWorkFixture()
	id, err := identity.ParseCascadeID("AAAAAAAAAAAAAAAAAAAABQ")
	if err != nil {
		t.Fatal(err)
	}
	cascade := identity.LifecycleCascadeAdmission{CascadeID: id, Generation: 1, Kind: identity.FactorResetCascade, TenantID: b.TenantID, UserID: b.UserID, AuthorityVersion: 8, ManifestVersion: "identity-lifecycle-consumers-v1", Status: identity.RevocationPending}
	for _, owner := range identity.FactorResetConsumers() {
		cascade.Owners = append(cascade.Owners, identity.RevocationOwnerReceipt{Owner: owner, Status: identity.RevocationPending})
	}
	result := identity.CommandResult{Binding: b, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "audit", Feature: &receipt, Cascade: &cascade}
	op := receipt.Operation
	claim := claimRequest{feature: &op, safeFields: commandSafeFields(b, &op)}
	wire, err := encodeJournalResult(claim, result)
	if err != nil {
		t.Fatal("pending factor reset journal encode failed", err)
	}
	got, err := decodeJournalResult(claim, wire)
	if err != nil || got.Cascade == nil || got.Cascade.CascadeID != id || got.Cascade.Generation != 1 || got.Cascade.AuthorityVersion != 8 || got.Cascade.IdentifierID != "" || len(got.Cascade.Owners) != 6 {
		t.Fatal("journal lost original pending factor reset admission", err)
	}
	got.Cascade.Owners[0].Status = identity.RevocationCompleted
	if cascade.Owners[0].Status != identity.RevocationPending {
		t.Fatal("decoded receipt borrowed caller-owned manifest")
	}
	result.Cascade = nil
	if _, err := encodeJournalResult(claim, result); err == nil {
		t.Fatal("journal invented reset success without cascade")
	}
}

func TestFactorResetWorkDeniesAbsentCapabilityWithoutInventingRecovery(t *testing.T) {
	_, _, _, receipt := factorResetWorkFixture()
	var w Work
	if err := w.RecordAdminMFAResetFactorAction(t.Context(), nil, identity.Command{}, receipt, FactorResetCascadePolicy{}); err == nil {
		t.Fatal("absent Work recorded factor action")
	}
	if status, err := recoverFactorResetCascade(context.Background(), RecoveryWork{}); status != RecoveryUnknown || err == nil {
		t.Fatal("absent recovery capability inferred absence or commitment")
	}
	for _, raw := range []string{"", "0", "01", "-1", "18446744073709551616"} {
		if _, err := canonicalFactorResetVersion(raw); err == nil {
			t.Fatal("noncanonical original authority version admitted")
		}
	}
	if version, err := canonicalFactorResetVersion("18446744073709551615"); err != nil || version != math.MaxUint64 {
		t.Fatal("full-width original version lost", err)
	}
}
