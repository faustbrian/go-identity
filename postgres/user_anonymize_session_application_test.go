package postgres

import (
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestUserAnonymizeSessionCacheApplicationRequiresExactExhaustedEvidence(t *testing.T) {
	cascade := identity.CascadeID("AgICAgICAgICAgICAgICAg")
	scope := UserAnonymizeCascadeScope{TenantID: "tenant", UserID: "user", CascadeID: cascade, Generation: 1}
	admission := UserAnonymizeConsumerAdmission{EventID: strings.Repeat("a", 64), EventSchemaVersion: 1, Held: true}
	spec := identity.LifecycleAcknowledgementSpecV1{
		CascadeID: cascade, Generation: 1, ConsumerID: "identity/session/valkey", ContractVersion: 3,
		EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: admission.EventID, EventSchemaMajor: 1,
		CheckpointVersion: 3, MutationVersion: 3, Status: identity.LifecycleAcknowledgementApplied,
		OccurredAtMicroseconds: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC).UnixMicro(),
	}
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(5, [32]byte{0x5D})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		change func(*identity.LifecycleAcknowledgementSpecV1)
	}{
		{"actual multi-page revision under hold", nil},
		{"distinct session owner", func(a *identity.LifecycleAcknowledgementSpecV1) { a.ConsumerID = "identity/session" }},
		{"mismatched revision", func(a *identity.LifecycleAcknowledgementSpecV1) { a.MutationVersion = 2 }},
		{"stale generation", func(a *identity.LifecycleAcknowledgementSpecV1) { a.Generation++ }},
		{"wrong event", func(a *identity.LifecycleAcknowledgementSpecV1) { a.EventID = strings.Repeat("b", 64) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			next := spec
			if tc.change != nil {
				tc.change(&next)
			}
			ack, err := identity.SealLifecycleAcknowledgementV1(next, key)
			if err != nil {
				t.Fatal(err)
			}
			if validSessionCacheApplicationAcknowledgement(ack, scope, admission, 3) != (tc.change == nil) {
				t.Fatal("owner must accept only the selected native cache acknowledgement")
			}
		})
	}
}

func TestUserAnonymizeSessionApplicationRequiresOriginalAppliedEvidence(t *testing.T) {
	cascade := identity.CascadeID("AgICAgICAgICAgICAgICAg")
	scope := UserAnonymizeCascadeScope{TenantID: "tenant", UserID: "user", CascadeID: cascade, Generation: 1}
	admission := UserAnonymizeConsumerAdmission{EventID: strings.Repeat("a", 64), EventSchemaVersion: 1}
	base := identity.LifecycleAcknowledgementSpecV1{
		CascadeID: cascade, Generation: 1, ConsumerID: "identity/session", ContractVersion: 3,
		EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: admission.EventID, EventSchemaMajor: 1,
		CheckpointVersion: 1, MutationVersion: 1, Status: identity.LifecycleAcknowledgementApplied,
		OccurredAtMicroseconds: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC).UnixMicro(),
	}
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(5, [32]byte{0x5D})
	if err != nil {
		t.Fatal(err)
	}
	if validSessionApplicationAcknowledgement(identity.LifecycleAcknowledgementV1{}, scope, admission, 3) {
		t.Fatal("an absent checkpoint must never settle the frozen owner row")
	}
	for _, tc := range []struct {
		name   string
		change func(*identity.LifecycleAcknowledgementSpecV1)
	}{
		{"exact", nil},
		{"generation", func(s *identity.LifecycleAcknowledgementSpecV1) { s.Generation++ }},
		{"contract", func(s *identity.LifecycleAcknowledgementSpecV1) { s.ContractVersion++ }},
		{"event", func(s *identity.LifecycleAcknowledgementSpecV1) { s.EventID = strings.Repeat("b", 64) }},
		{"schema", func(s *identity.LifecycleAcknowledgementSpecV1) { s.EventSchemaMinor++ }},
		{"checkpoint", func(s *identity.LifecycleAcknowledgementSpecV1) { s.CheckpointVersion++ }},
		{"mutation", func(s *identity.LifecycleAcknowledgementSpecV1) { s.MutationVersion++ }},
		{"consumer", func(s *identity.LifecycleAcknowledgementSpecV1) { s.ConsumerID = "identity/session/valkey" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec := base
			if tc.change != nil {
				tc.change(&spec)
			}
			ack, err := identity.SealLifecycleAcknowledgementV1(spec, key)
			if err != nil {
				t.Fatal(err)
			}
			if validSessionApplicationAcknowledgement(ack, scope, admission, 3) != (tc.change == nil) {
				t.Fatal("valid seals cannot replace the original session checkpoint or scope")
			}
		})
	}
}
