package postgres

import (
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// The webauthn and passkey native checkpoints are one plus the erased row
// count, so proved absence is only ever the first checkpoint.
func TestUserAnonymizeWebAuthnAndPasskeyApplicationsAcceptOnlyExactNativeEvidence(t *testing.T) {
	scope := UserAnonymizeCascadeScope{TenantID: "tenant", UserID: "user", CascadeID: "AgICAgICAgICAgICAgICAg", Generation: 1}
	admission := UserAnonymizeConsumerAdmission{EventID: strings.Repeat("a", 64), EventSchemaVersion: 1}
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(7, [32]byte{0x73})
	if err != nil {
		t.Fatal(err)
	}
	for consumer, valid := range map[string]func(identity.LifecycleAcknowledgementV1, UserAnonymizeCascadeScope, UserAnonymizeConsumerAdmission, uint32) bool{
		"webauthn": validUserAnonymizeWebAuthnApplicationAcknowledgement,
		"passkey":  validUserAnonymizePasskeyApplicationAcknowledgement,
	} {
		spec := identity.LifecycleAcknowledgementSpecV1{
			CascadeID: scope.CascadeID, Generation: 1, ConsumerID: consumer, ContractVersion: 3,
			EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: admission.EventID, EventSchemaMajor: 1,
			CheckpointVersion: 4, MutationVersion: 4, Status: identity.LifecycleAcknowledgementApplied,
			OccurredAtMicroseconds: time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC).UnixMicro(),
		}
		for _, variant := range []struct {
			name   string
			want   bool
			change func(*identity.LifecycleAcknowledgementSpecV1)
		}{
			{"applied erasure", true, nil},
			{"proved absence", true, func(s *identity.LifecycleAcknowledgementSpecV1) {
				s.Status, s.CheckpointVersion, s.MutationVersion = identity.LifecycleAcknowledgementNotApplicable, 1, 1
			}},
			{"absence after erasure", false, func(s *identity.LifecycleAcknowledgementSpecV1) {
				s.Status = identity.LifecycleAcknowledgementNotApplicable
			}},
			{"pending", false, func(s *identity.LifecycleAcknowledgementSpecV1) {
				s.Status, s.LimitationCode, s.CheckpointVersion, s.MutationVersion = identity.LifecycleAcknowledgementPending, identity.LifecycleLimitationDependencyUnavailable, 0, 0
			}},
			{"another consumer", false, func(s *identity.LifecycleAcknowledgementSpecV1) { s.ConsumerID = "identity/mfa" }},
			{"another event", false, func(s *identity.LifecycleAcknowledgementSpecV1) { s.EventID = strings.Repeat("b", 64) }},
			{"another contract", false, func(s *identity.LifecycleAcknowledgementSpecV1) { s.ContractVersion++ }},
			{"mismatched revision", false, func(s *identity.LifecycleAcknowledgementSpecV1) { s.MutationVersion-- }},
		} {
			next := spec
			if variant.change != nil {
				variant.change(&next)
			}
			ack, err := identity.SealLifecycleAcknowledgementV1(next, key)
			if err != nil {
				t.Fatal(consumer, variant.name, err)
			}
			if valid(ack, scope, admission, 3) != variant.want {
				t.Fatal("application eligibility", consumer, variant.name)
			}
		}
		if valid(identity.LifecycleAcknowledgementV1{}, scope, admission, 3) {
			t.Fatal("absent evidence implied completion", consumer)
		}
	}
	if got, err := NewUserAnonymizeWebAuthnApplication(nil, UserAnonymizeWebAuthnApplicationConfig{}); err == nil || got != nil {
		t.Fatal("unconfigured webauthn application")
	}
	if got, err := NewUserAnonymizePasskeyApplication(nil, UserAnonymizePasskeyApplicationConfig{}); err == nil || got != nil {
		t.Fatal("unconfigured passkey application")
	}
}
