package postgres

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

// These tests prove projection/parser/AAD and denial boundaries, not successful
// native issuer/delivery restoration, PostgreSQL Work or public issuance.
func recoveryIssueOutputFixture(t *testing.T) (adminMFARecoveryIssueOutputCodec, identity.Command, mfa.AdminMFARecoveryIssueIntent, mfa.AdminMFARecoveryCapabilitySpec, kernel.RecipientRecord) {
	t.Helper()
	intent, approval, authority := recoveryIssueExecutionFixture(t)
	binding, err := adminMFARecoveryIssueBinding("AAAAAAAAAAAAAAAAAAAABw", intent, approval, "recovery", 17)
	if err != nil {
		t.Fatal(err)
	}
	command, _, err := adminMFARecoveryIssueCommand(binding, intent, approval, authority)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := keyring.New(map[string][]byte{"issue-output": bytes.Repeat([]byte{27}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	crypto, err := envelope.NewService(keys)
	if err != nil {
		t.Fatal(err)
	}
	c := adminMFARecoveryIssueOutputCodec{crypto: crypto, activeKey: "issue-output", profile: [32]byte{29}}
	s := intent.Spec()
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	r := kernel.RecipientRecord{
		Query:                kernel.RecipientQuery{TenantID: s.TenantID, UserID: s.UserID, Kind: s.IdentifierKind, CanonicalValue: "private@example.test", Eligibility: kernel.RecipientVerified},
		User:                 identity.User{TenantID: s.TenantID, ID: s.UserID, Status: identity.StatusActive, Version: 2},
		Identifier:           identity.Identifier{ID: s.IdentifierID, UserID: s.UserID, Kind: s.IdentifierKind, CanonicalValue: "private@example.test", DisplayValue: "Private@example.test", Verified: true, Primary: true, Version: s.IdentifierVersion},
		Verification:         identity.Verification{IdentifierID: s.IdentifierID, State: identity.VerificationVerified, VerifiedAt: now.Add(-time.Hour), Version: s.VerificationVersion},
		UserAuthorityVersion: authority.UserAuthorityVersion, IdentifierAuthorityVersion: authority.IdentifierAuthorityVersion, CredentialAuthorityVersion: authority.CredentialAuthorityVersion, ObservedAt: now,
	}
	original := mfa.AdminMFARecoveryCapabilitySpec{TenantID: s.TenantID, UserID: s.UserID, IssueCommandID: binding.CommandID, ResetCommandID: s.ResetCommandID, ResetFactorAuthorityVersion: s.ResetFactorAuthorityVersion, ResetCascadeID: s.ResetCascadeID, ResetCascadeGeneration: s.ResetCascadeGeneration, IdentifierKind: s.IdentifierKind, IdentifierID: s.IdentifierID, IdentifierVersion: s.IdentifierVersion, VerificationVersion: s.VerificationVersion, UserAuthorityVersion: r.UserAuthorityVersion, IdentifierAuthorityVersion: r.IdentifierAuthorityVersion, CredentialAuthorityVersion: r.CredentialAuthorityVersion, IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute)}
	if r.Validate() != nil || !adminMFARecoveryIssueOutputScope(command, intent, original, r) {
		t.Fatal("invalid output fixture")
	}
	return c, command, intent, original, r
}

func TestAdminMFARecoveryIssueOutputPreservesFullRecipientSnapshot(t *testing.T) {
	_, _, _, _, recipient := recoveryIssueOutputFixture(t)
	projected := adminMFARecoveryIssueProjectRecipient(recipient)
	plain, err := json.Marshal(projected)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(plain)
	var decoded adminMFARecoveryIssueStoredRecipient
	if err := json.Unmarshal(plain, &decoded); err != nil {
		t.Fatal(err)
	}
	restored, err := adminMFARecoveryIssueRestoreRecipient(decoded)
	if err != nil || !reflect.DeepEqual(recipient, restored) {
		t.Fatal("projection lost full frozen recipient", err)
	}
	for name, mutate := range map[string]func(*adminMFARecoveryIssueStoredRecipient){
		"suppression":         func(r *adminMFARecoveryIssueStoredRecipient) { r.Suppressed = true },
		"invalid observation": func(r *adminMFARecoveryIssueStoredRecipient) { r.ObservedAt = "not-a-time" },
		"verification":        func(r *adminMFARecoveryIssueStoredRecipient) { r.Verification.State = identity.VerificationPending },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := decoded
			mutate(&candidate)
			if _, err := adminMFARecoveryIssueRestoreRecipient(candidate); err == nil {
				t.Fatal("invalid snapshot restored")
			}
		})
	}
}

func TestAdminMFARecoveryIssueOutputAADRejectsChangedGenerationProfileAndFields(t *testing.T) {
	c, command, _, _, _ := recoveryIssueOutputFixture(t)
	aad, err := c.aad(command, 1)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	sealed, err := c.crypto.Encrypt(ctx, envelope.EncryptRequest{Plaintext: []byte("checkpoint"), KeyReference: c.activeKey, Context: aad})
	if err != nil {
		t.Fatal(err)
	}
	spec, _ := command.Feature()
	spec.Fields = append(spec.Fields, identity.FeatureField{Name: "test.changed", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 1}})
	changed, err := identity.NewFeatureCommand(spec)
	if err != nil {
		t.Fatal(err)
	}
	other := c
	other.profile[0]++
	for name, candidate := range map[string]struct {
		codec      adminMFARecoveryIssueOutputCodec
		command    identity.Command
		generation uint64
	}{
		"generation": {c, command, 2}, "profile": {other, command, 1}, "original fields": {c, changed, 1},
	} {
		t.Run(name, func(t *testing.T) {
			aad, err := candidate.codec.aad(candidate.command, candidate.generation)
			if err != nil {
				t.Fatal(err)
			}
			plain, err := c.crypto.Decrypt(ctx, envelope.DecryptRequest{Envelope: sealed, Context: aad})
			defer clear(plain)
			if err == nil || len(plain) != 0 {
				t.Fatal("changed original scope opened output")
			}
		})
	}
	if _, err := c.aad(command, 0); err == nil {
		t.Fatal("zero generation admitted")
	}
}

func TestAdminMFARecoveryIssueOutputStrictVersionedPairProjection(t *testing.T) {
	_, _, _, original, recipient := recoveryIssueOutputFixture(t)
	stored := adminMFARecoveryIssueStoredOutput{Schema: 1, Original: adminMFARecoveryIssueStoredScope(original), Recipient: adminMFARecoveryIssueProjectRecipient(recipient), Issuance: adminMFARecoveryIssueStoredIssuance{Grants: []adminMFARecoveryIssueStoredGrant{{}}}, Delivery: kernel.DeliveryPlan{Intents: []kernel.DeliveryIntentPlan{{}}}, IssuanceWire: []byte("opaque-issuer"), DeliveryWire: []byte("opaque-delivery")}
	canonical, err := json.Marshal(stored)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(canonical)
	if _, err := adminMFARecoveryIssueDecodeOutput(canonical); err != nil {
		t.Fatal("canonical projection rejected", err)
	}
	for name, plain := range map[string][]byte{
		"unknown field":    append([]byte(`{"Unknown":1,`), canonical[1:]...),
		"duplicate field":  append([]byte(`{"Schema":1,`), canonical[1:]...),
		"trailing object":  append(bytes.Clone(canonical), []byte(`{}`)...),
		"whitespace":       append(bytes.Clone(canonical), ' '),
		"version":          bytes.Replace(canonical, []byte(`"Schema":1`), []byte(`"Schema":2`), 1),
		"missing delivery": bytes.Replace(canonical, []byte(`"DeliveryWire":"b3BhcXVlLWRlbGl2ZXJ5"`), []byte(`"DeliveryWire":null`), 1),
		"oversized":        bytes.Repeat([]byte{'x'}, maximumAdminMFARecoveryIssueOutput),
	} {
		t.Run(name, func(t *testing.T) {
			defer clear(plain)
			if _, err := adminMFARecoveryIssueDecodeOutput(plain); err == nil {
				t.Fatal("malformed paired output accepted")
			}
		})
	}
}

func TestAdminMFARecoveryIssueOutputCannotSealZeroNativeOrRestorePartialCustody(t *testing.T) {
	c, command, intent, original, recipient := recoveryIssueOutputFixture(t)
	if wire, err := c.seal(context.Background(), command, 1, intent, original, recipient, mfapg.AdminMFARecoveryIssueDelivery{}); err == nil || len(wire) != 0 {
		t.Fatal("zero native custody produced journal output")
	}
	stored := recoveryIssueOutputPlanProjection()
	stored.Schema, stored.Original, stored.Recipient = 1, adminMFARecoveryIssueStoredScope(original), adminMFARecoveryIssueProjectRecipient(recipient)
	stored.IssuanceWire, stored.DeliveryWire = []byte("invalid-issuer"), []byte("invalid-delivery")
	plain, err := json.Marshal(stored)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(plain)
	aad, err := c.aad(command, 1)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := c.crypto.Encrypt(context.Background(), envelope.EncryptRequest{Plaintext: plain, KeyReference: c.activeKey, Context: aad})
	if err != nil {
		t.Fatal(err)
	}
	wire, err := sealed.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	out, err := c.restore(context.Background(), command, 1, intent, recoveryIssueOutputBasePlan(), wire, mfapg.AdminMFARecoveryIssueDeliveryConfig{})
	if err == nil || !reflect.DeepEqual(out, adminMFARecoveryIssueOutput{}) {
		t.Fatal("native failure exposed partial restored output")
	}
	for _, value := range []any{out, c} {
		if _, err := json.Marshal(value); err == nil {
			t.Fatal("implicit export permitted")
		}
		text := fmt.Sprintf("%+v %#v", value, value)
		if !strings.Contains(text, "redacted") || strings.Contains(text, recipient.Identifier.CanonicalValue) || strings.Contains(text, c.activeKey) {
			t.Fatal("diagnostics exposed custody")
		}
	}
}

func recoveryIssueOutputBasePlan() kernel.CommandPlan {
	reg := adminMFARecoveryIssueRegistration()
	return kernel.CommandPlan{Feature: &reg, Contributors: []kernel.ContributorDescriptor{
		{Owner: "identity/postgres", ContractID: "identity.domain", Version: 1},
		{Owner: "audit/postgres", ContractID: "identity.security_audit", Version: 1},
		{Owner: "outbox/postgres", ContractID: "identity.lifecycle", Version: 1}, reg.Contributor,
		{Owner: "identity/risk/postgres", ContractID: "identity.risk.store", Version: 1},
	}}
}

// Metadata reconstruction fixtures only. Actual grant/effect validity belongs
// to both existing native owners and the kernel's final declaration check.
func recoveryIssueOutputPlanProjection() adminMFARecoveryIssueStoredOutput {
	return adminMFARecoveryIssueStoredOutput{
		Issuance: adminMFARecoveryIssueStoredIssuance{
			Contributor: kernel.ContributorDescriptor{Owner: "capability/postgres", ContractID: "capability.issuance", Version: 1},
			Grants:      []adminMFARecoveryIssueStoredGrant{{CapabilityID: "original-grant", ReplayDigest: [32]byte{3}, ProofFingerprint: [32]byte{4}, ReplayKeyVersion: 5, MaxUses: 1, Purpose: mfa.AdminMFARecoveryCapabilityPurpose}},
		},
		Delivery: kernel.DeliveryPlan{Contributor: kernel.ContributorDescriptor{Owner: "identity/delivery/postgres", ContractID: "identity.delivery.effects", Version: 1}, Intents: []kernel.DeliveryIntentPlan{{EffectID: "original-effect", IntentDigest: [32]byte{6}}}},
	}
}

func TestAdminMFARecoveryIssueOutputReconstructsOnlyAuthenticatedPairAndRetainsBase(t *testing.T) {
	base := recoveryIssueOutputBasePlan()
	base.SubjectType, base.Digest = "factor", [32]byte{42}
	base.Audits = []kernel.AuditPlan{{EventType: "original-event"}}
	base.Lifecycle = &kernel.LifecyclePlan{EventType: "original-lifecycle", BeforeVersion: 8, AfterVersion: 8}
	base.CommandCounters = &kernel.CommandCounterPlan{PolicyVersion: 17, Fingerprint: [32]byte{18}}
	stored := recoveryIssueOutputPlanProjection()
	final, err := adminMFARecoveryIssueOutputPlan(base, stored)
	if err != nil {
		t.Fatal(err)
	}
	if len(final.Contributors) != len(base.Contributors)+2 || final.Contributors[len(base.Contributors)] != stored.Issuance.Contributor || final.Contributors[len(base.Contributors)+1] != stored.Delivery.Contributor {
		t.Fatal("final pair did not append exactly issuer then delivery")
	}
	reduced := final
	reduced.Contributors, reduced.CapabilityIssuance, reduced.Delivery = reduced.Contributors[:len(base.Contributors)], nil, nil
	if !reflect.DeepEqual(reduced, base) {
		t.Fatal("reconstruction changed original base fields")
	}
	if !reflect.DeepEqual(adminMFARecoveryIssueProjectIssuance(*final.CapabilityIssuance), stored.Issuance) || !reflect.DeepEqual(*final.Delivery, stored.Delivery) {
		t.Fatal("reconstruction changed authenticated pair fields")
	}
	final.Contributors[0].Version++
	final.CapabilityIssuance.Grants[0].ReplayKeyVersion++
	final.Delivery.Intents[0].EffectID = "changed"
	if base.Contributors[0].Version != 1 || stored.Issuance.Grants[0].ReplayKeyVersion != 5 || stored.Delivery.Intents[0].EffectID != "original-effect" {
		t.Fatal("reconstruction aliases original pair/contributor slices")
	}
}

func TestAdminMFARecoveryIssueOutputRejectsPreexistingAndAlternateFinishers(t *testing.T) {
	stored := recoveryIssueOutputPlanProjection()
	for name, mutate := range map[string]func(*kernel.CommandPlan){
		"preexisting issuance": func(p *kernel.CommandPlan) { p.CapabilityIssuance = &kernel.CapabilityIssuancePlan{} },
		"preexisting delivery": func(p *kernel.CommandPlan) { p.Delivery = &kernel.DeliveryPlan{} },
		"appended alternate": func(p *kernel.CommandPlan) {
			p.Contributors = append(p.Contributors, kernel.ContributorDescriptor{Owner: "alternate", ContractID: "finisher", Version: 1})
		},
		"replaced owner":    func(p *kernel.CommandPlan) { p.Contributors[4].Owner = "alternate" },
		"foreign operation": func(p *kernel.CommandPlan) { reg := *p.Feature; reg.Operation.SchemaID = "different"; p.Feature = &reg },
	} {
		t.Run(name, func(t *testing.T) {
			base := recoveryIssueOutputBasePlan()
			mutate(&base)
			if _, err := adminMFARecoveryIssueOutputPlan(base, stored); err == nil {
				t.Fatal("alternate/preexisting finisher admitted")
			}
		})
	}
	for name, mutate := range map[string]func(*adminMFARecoveryIssueStoredOutput){
		"issuer":                  func(s *adminMFARecoveryIssueStoredOutput) { s.Issuance.Contributor.Version++ },
		"delivery":                func(s *adminMFARecoveryIssueStoredOutput) { s.Delivery.Contributor.Version++ },
		"foreign target selector": func(s *adminMFARecoveryIssueStoredOutput) { s.Issuance.ResetRecipientUserID = "other" },
		"missing grant":           func(s *adminMFARecoveryIssueStoredOutput) { s.Issuance.Grants = nil },
		"extra delivery": func(s *adminMFARecoveryIssueStoredOutput) {
			s.Delivery.Intents = append(s.Delivery.Intents, kernel.DeliveryIntentPlan{})
		},
	} {
		t.Run(name, func(t *testing.T) {
			candidate := recoveryIssueOutputPlanProjection()
			mutate(&candidate)
			if _, err := adminMFARecoveryIssueOutputPlan(recoveryIssueOutputBasePlan(), candidate); err == nil {
				t.Fatal("alternate pair admitted")
			}
		})
	}
}
