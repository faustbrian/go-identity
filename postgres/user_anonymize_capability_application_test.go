package postgres

import (
	"context"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestUserAnonymizeCapabilityApplicationRequiresACountedCheckpoint(t *testing.T) {
	scope := UserAnonymizeCascadeScope{TenantID: "tenant", UserID: "user", CascadeID: "AgICAgICAgICAgICAgICAg", Generation: 1}
	admission := UserAnonymizeConsumerAdmission{EventID: strings.Repeat("a", 64), EventSchemaVersion: 1, Held: true}
	spec := identity.LifecycleAcknowledgementSpecV1{
		CascadeID: scope.CascadeID, Generation: 1, ConsumerID: "capability/postgres", ContractVersion: 3,
		EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: admission.EventID, EventSchemaMajor: 1,
		CheckpointVersion: 3, MutationVersion: 3, Status: identity.LifecycleAcknowledgementApplied,
		OccurredAtMicroseconds: time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC).UnixMicro(),
	}
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(7, [32]byte{0x72})
	if err != nil {
		t.Fatal(err)
	}
	for _, variant := range []struct {
		name   string
		change func(*identity.LifecycleAcknowledgementSpecV1)
	}{
		{"exact receipt under a later hold", nil},
		{"applied without a revoked grant", func(s *identity.LifecycleAcknowledgementSpecV1) { s.CheckpointVersion, s.MutationVersion = 1, 1 }},
		{"not applicable after a revocation", func(s *identity.LifecycleAcknowledgementSpecV1) {
			s.Status = identity.LifecycleAcknowledgementNotApplicable
		}},
		{"mismatched revision", func(s *identity.LifecycleAcknowledgementSpecV1) { s.MutationVersion = 2 }},
		{"webauthn is a separate consumer", func(s *identity.LifecycleAcknowledgementSpecV1) { s.ConsumerID = "webauthn" }},
		{"different event schema", func(s *identity.LifecycleAcknowledgementSpecV1) { s.EventSchemaMinor++ }},
	} {
		t.Run(variant.name, func(t *testing.T) {
			next := spec
			if variant.change != nil {
				variant.change(&next)
			}
			ack, err := identity.SealLifecycleAcknowledgementV1(next, key)
			if err != nil {
				t.Fatal(err)
			}
			if validUserAnonymizeCapabilityApplicationAcknowledgement(ack, scope, admission, 3) != (variant.change == nil) {
				t.Fatal("capability application accepted an inexact acknowledgement")
			}
		})
	}
	notApplicable := spec
	notApplicable.Status, notApplicable.CheckpointVersion, notApplicable.MutationVersion = identity.LifecycleAcknowledgementNotApplicable, 1, 1
	ack, err := identity.SealLifecycleAcknowledgementV1(notApplicable, key)
	if err != nil || !validUserAnonymizeCapabilityApplicationAcknowledgement(ack, scope, admission, 3) {
		t.Fatal("the first not-applicable checkpoint of a user without grants was refused", err)
	}
	if validUserAnonymizeCapabilityApplicationAcknowledgement(identity.LifecycleAcknowledgementV1{}, scope, admission, 3) {
		t.Fatal("absent evidence must not imply completion")
	}
}

func TestUserAnonymizeCapabilityApplicationRejectsUnconfiguredUse(t *testing.T) {
	if got, err := NewUserAnonymizeCapabilityApplication(nil, UserAnonymizeCapabilityApplicationConfig{}); err == nil || got != nil {
		t.Fatal("missing completion source must fail before IO")
	}
	var worker *UserAnonymizeCapabilityApplication
	if _, err := worker.Apply(context.Background(), UserAnonymizeCascadeScope{}); err == nil {
		t.Fatal("nil worker Apply")
	}
	if _, err := worker.Status(context.Background(), UserAnonymizeCascadeScope{}); err == nil {
		t.Fatal("nil worker Status")
	}
}
