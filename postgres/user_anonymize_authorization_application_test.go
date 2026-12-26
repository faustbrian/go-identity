package postgres

import (
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestUserAnonymizeAuthorizationApplicationsAcceptOnlyTheirCheckpoint(t *testing.T) {
	scope := UserAnonymizeCascadeScope{TenantID: "tenant", UserID: "user", CascadeID: "AgICAgICAgICAgICAgICAg", Generation: 1}
	admission := UserAnonymizeConsumerAdmission{EventID: strings.Repeat("a", 64), EventSchemaVersion: 1}
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(5, [32]byte{0x5E})
	if err != nil {
		t.Fatal(err)
	}
	base := func(consumer string, status identity.LifecycleAcknowledgementStatus) identity.LifecycleAcknowledgementSpecV1 {
		return identity.LifecycleAcknowledgementSpecV1{
			CascadeID: scope.CascadeID, Generation: scope.Generation, ConsumerID: consumer, ContractVersion: 3,
			EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: admission.EventID, EventSchemaMajor: 1,
			CheckpointVersion: 1, MutationVersion: 1, Status: status,
			OccurredAtMicroseconds: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC).UnixMicro(),
		}
	}
	for _, tc := range []struct {
		name      string
		spec      identity.LifecycleAcknowledgementSpecV1
		key, keys bool // accepted by the authorization and the Valkey validator
	}{
		{name: "erased", spec: base("authorization", identity.LifecycleAcknowledgementApplied), key: true},
		{name: "authorization cannot claim not-applicable", spec: base("authorization", identity.LifecycleAcknowledgementNotApplicable)},
		{name: "cited Valkey not-applicable", spec: base("authorization/valkey", identity.LifecycleAcknowledgementNotApplicable), keys: true},
		{name: "Valkey cannot claim erasure", spec: base("authorization/valkey", identity.LifecycleAcknowledgementApplied)},
		{name: "second checkpoint", spec: func() identity.LifecycleAcknowledgementSpecV1 {
			s := base("authorization", identity.LifecycleAcknowledgementApplied)
			s.CheckpointVersion, s.MutationVersion = 2, 2
			return s
		}()},
		{name: "another owner", spec: base("identity/session", identity.LifecycleAcknowledgementApplied)},
		{name: "another event", spec: func() identity.LifecycleAcknowledgementSpecV1 {
			s := base("authorization", identity.LifecycleAcknowledgementApplied)
			s.EventID = strings.Repeat("b", 64)
			return s
		}()},
		{name: "other contract", spec: func() identity.LifecycleAcknowledgementSpecV1 {
			s := base("authorization", identity.LifecycleAcknowledgementApplied)
			s.ContractVersion++
			return s
		}()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ack, err := identity.SealLifecycleAcknowledgementV1(tc.spec, key)
			if err != nil {
				t.Fatal("seal the native test observation", err)
			}
			if got := validUserAnonymizeAuthorizationApplicationAcknowledgement(ack, scope, admission, 3); got != tc.key {
				t.Fatalf("authorization accepts = %v, want %v", got, tc.key)
			}
			if got := validUserAnonymizeAuthorizationCacheApplicationAcknowledgement(ack, scope, admission, 3); got != tc.keys {
				t.Fatalf("authorization/valkey accepts = %v, want %v", got, tc.keys)
			}
		})
	}
}
