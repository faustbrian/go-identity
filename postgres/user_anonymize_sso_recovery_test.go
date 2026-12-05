package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func anonymizeSSORecoveryHistory(t *testing.T, editBinding func(*identity.CommandBinding)) (identity.CommandBinding, UserAnonymizeSSORecoverySessionMatch, commandObservation) {
	t.Helper()
	binding, intent, _, plan := breakGlassConsumePlanFixture(t)
	if editBinding != nil {
		editBinding(&binding)
	}
	fields, err := SSOBreakGlassConsumeFields(intent)
	if err != nil {
		t.Fatal(err)
	}
	op := SSOBreakGlassConsumeOperation()
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: op, Fields: fields})
	if err != nil {
		t.Fatal(err)
	}
	key := [32]byte{1}
	claim, err := prepareClaim(command, key)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := claimFingerprint(key, claim.canonical)
	encoded, err := encodeFeaturePlan(binding, fingerprint, plan)
	if err != nil {
		t.Fatal("freeze the closed original recovery intent", err)
	}
	receipt := identity.CommandResult{Binding: binding, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "recorded-use-audit", Feature: &identity.FeatureReceipt{
		Operation: op, BeforeVersion: intent.PolicyVersion, AfterVersion: intent.PolicyVersion,
	}}
	body, err := encodeJournalResult(claim, receipt)
	if err != nil {
		t.Fatal("write the original audit-only receipt", err)
	}
	// An expired original grant still has terminal storage custody. This test
	// does not use or renew the grant or the restricted session.
	now := plan.Capability.ExpiresAt.Add(time.Hour)
	state, class, version := "committed", "committed", int32(1)
	observed := commandObservation{tenant: string(binding.TenantID), purpose: op.OperationID, scope: claim.safeFields,
		fingerprint: fingerprint[:], fingerprintKeyVersion: 1, state: &state, until: &now, now: now, resultVersion: &version, class: &class, result: body, plan: encoded}
	match := UserAnonymizeSSORecoverySessionMatch{OrganizationID: binding.RecordID, ConsumeCommandID: binding.CommandID,
		SessionID: intent.SessionID, PreAuthID: intent.PreAuthID, CapabilityID: intent.CapabilityID, PolicyVersion: intent.PolicyVersion,
		CapabilityExpiresAt: plan.Capability.ExpiresAt}
	return binding, match, observed
}

func TestUserAnonymizeSSORecoveryRequiresExactCommittedConsume(t *testing.T) {
	binding, original, history := anonymizeSSORecoveryHistory(t, nil)
	for _, tc := range []struct {
		name string
		edit func(*UserAnonymizeSSORecoverySessionMatch, *commandObservation, *userAnonymizeSessionCommandState)
		want string
	}{
		{"exact terminal", nil, "ok"},
		{"different tenant", func(_ *UserAnonymizeSSORecoverySessionMatch, _ *commandObservation, s *userAnonymizeSessionCommandState) {
			s.scope.TenantID = "other-tenant"
		}, "denied"},
		{"different recipient", func(_ *UserAnonymizeSSORecoverySessionMatch, _ *commandObservation, s *userAnonymizeSessionCommandState) {
			s.scope.UserID = "other-recipient"
		}, "denied"},
		{"different organization", func(m *UserAnonymizeSSORecoverySessionMatch, _ *commandObservation, _ *userAnonymizeSessionCommandState) {
			m.OrganizationID = "other-org"
		}, "denied"},
		{"different session", func(m *UserAnonymizeSSORecoverySessionMatch, _ *commandObservation, _ *userAnonymizeSessionCommandState) {
			m.SessionID = identity.CommandID(m.PreAuthID)
			m.PreAuthID = identity.PreAuthTransactionID(original.SessionID)
		}, "denied"},
		{"different preauth", func(m *UserAnonymizeSSORecoverySessionMatch, _ *commandObservation, _ *userAnonymizeSessionCommandState) {
			m.PreAuthID = identity.PreAuthTransactionID(m.CapabilityID)
			m.CapabilityID = string(original.PreAuthID)
		}, "denied"},
		{"different expiry", func(m *UserAnonymizeSSORecoverySessionMatch, _ *commandObservation, _ *userAnonymizeSessionCommandState) {
			m.CapabilityExpiresAt = m.CapabilityExpiresAt.Add(time.Second)
		}, "denied"},
		{"different policy", func(m *UserAnonymizeSSORecoverySessionMatch, _ *commandObservation, _ *userAnonymizeSessionCommandState) {
			m.PolicyVersion++
		}, "denied"},
		{"retired original", func(_ *UserAnonymizeSSORecoverySessionMatch, o *commandObservation, _ *userAnonymizeSessionCommandState) {
			o.retired = true
		}, "denied"},
		{"damaged original", func(_ *UserAnonymizeSSORecoverySessionMatch, o *commandObservation, _ *userAnonymizeSessionCommandState) {
			o.result = []byte{1}
		}, "denied"},
		{"held", func(_ *UserAnonymizeSSORecoverySessionMatch, _ *commandObservation, s *userAnonymizeSessionCommandState) {
			s.held = true
		}, "held"},
		{"exact pending", func(_ *UserAnonymizeSSORecoverySessionMatch, o *commandObservation, _ *userAnonymizeSessionCommandState) {
			o.state = new("pending")
			o.result, o.resultVersion, o.class = nil, nil, nil
		}, "pending"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			match, observed := original, history
			tx := &anonymizeSessionUpdateTx{}
			state := &userAnonymizeSessionCommandState{ctx: ctx, tx: tx, scope: UserAnonymizeCascadeScope{TenantID: binding.TenantID, UserID: binding.UserID}}
			if tc.edit != nil {
				tc.edit(&match, &observed, state)
			}
			tx.observation = observed
			work := UserAnonymizeSSORecoverySessionWork{state: state}
			err := work.RequireCommittedConsume(t.Context(), match)
			var pending identity.InProgressError
			switch tc.want {
			case "ok":
				if err != nil || tx.reads != 1 {
					t.Fatal("lost exact old committed recovery provenance", err)
				}
			case "pending":
				if !errors.As(err, &pending) || pending.CommandID != match.ConsumeCommandID || pending.RetryAfter <= 0 {
					t.Fatal("pending original could not distinguish unresolved custody", err)
				}
			case "held":
				if err == nil || !work.Held() || tx.reads != 0 {
					t.Fatal("held recipient reached retained command observation", err)
				}
			default:
				if err == nil || errors.As(err, &pending) {
					t.Fatal("nonmatching or damaged command satisfied recovery provenance", err)
				}
			}
		})
	}
}
