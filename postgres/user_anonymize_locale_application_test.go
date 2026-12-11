package postgres

import (
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestUserAnonymizeLocaleApplicationAcceptsOnlyCompletedOriginalEvidence(t *testing.T) {
	scope := UserAnonymizeCascadeScope{TenantID: "tenant", UserID: "user", CascadeID: "AgICAgICAgICAgICAgICAg", Generation: 1}
	admission := UserAnonymizeConsumerAdmission{EventID: strings.Repeat("a", 64), EventSchemaVersion: 1}
	spec := identity.LifecycleAcknowledgementSpecV1{
		CascadeID: scope.CascadeID, Generation: scope.Generation, ConsumerID: "identity/i18n", ContractVersion: 3,
		EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: admission.EventID, EventSchemaMajor: 1,
		CheckpointVersion: 4, MutationVersion: 4, Status: identity.LifecycleAcknowledgementApplied,
		OccurredAtMicroseconds: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC).UnixMicro(),
	}
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(5, [32]byte{0x5D})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		change func(*identity.LifecycleAcknowledgementSpecV1)
		want   bool
	}{
		{name: "fourth checkpoint from applied native work", want: true},
		{name: "first checkpoint from proved absence", want: true, change: func(s *identity.LifecycleAcknowledgementSpecV1) {
			s.Status = identity.LifecycleAcknowledgementNotApplicable
			s.CheckpointVersion, s.MutationVersion = 1, 1
		}},
		{name: "absence with an impossible prior checkpoint", change: func(s *identity.LifecycleAcknowledgementSpecV1) {
			s.Status = identity.LifecycleAcknowledgementNotApplicable
		}},
		{name: "pending evidence", change: func(s *identity.LifecycleAcknowledgementSpecV1) {
			s.Status = identity.LifecycleAcknowledgementPending
			s.LimitationCode = identity.LifecycleLimitationDependencyUnavailable
			s.CheckpointVersion, s.MutationVersion = 0, 0
		}},
		{name: "another owner", change: func(s *identity.LifecycleAcknowledgementSpecV1) { s.ConsumerID = "identity/session" }},
		{name: "another event", change: func(s *identity.LifecycleAcknowledgementSpecV1) { s.EventID = strings.Repeat("b", 64) }},
		{name: "other generation", change: func(s *identity.LifecycleAcknowledgementSpecV1) { s.Generation++ }},
		{name: "other contract", change: func(s *identity.LifecycleAcknowledgementSpecV1) { s.ContractVersion++ }},
		{name: "mismatched revision", change: func(s *identity.LifecycleAcknowledgementSpecV1) { s.MutationVersion-- }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			example := spec
			if tc.change != nil {
				tc.change(&example)
			}
			ack, err := identity.SealLifecycleAcknowledgementV1(example, key)
			if err != nil {
				t.Fatal("seal the native test observation", err)
			}
			if got := validUserAnonymizeLocaleApplicationAcknowledgement(ack, scope, admission, 3); got != tc.want {
				t.Fatalf("eligible for owner application = %v, want %v", got, tc.want)
			}
		})
	}
}
