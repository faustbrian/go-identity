package postgres

import (
	"context"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestUserAnonymizeOneTapApplicationRequiresTheExactAppliedCheckpoint(t *testing.T) {
	scope := UserAnonymizeCascadeScope{TenantID: "tenant", UserID: "user", CascadeID: "AgICAgICAgICAgICAgICAg", Generation: 1}
	admission := UserAnonymizeConsumerAdmission{EventID: strings.Repeat("a", 64), EventSchemaVersion: 1, Held: true}
	spec := identity.LifecycleAcknowledgementSpecV1{
		CascadeID: scope.CascadeID, Generation: 1, ConsumerID: "identity/oauth/onetap", ContractVersion: 3,
		EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: admission.EventID, EventSchemaMajor: 1,
		CheckpointVersion: 1, MutationVersion: 1, Status: identity.LifecycleAcknowledgementApplied,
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
		{"not applicable", func(s *identity.LifecycleAcknowledgementSpecV1) {
			s.Status = identity.LifecycleAcknowledgementNotApplicable
		}},
		{"later checkpoint", func(s *identity.LifecycleAcknowledgementSpecV1) { s.CheckpointVersion, s.MutationVersion = 2, 2 }},
		{"mismatched revision", func(s *identity.LifecycleAcknowledgementSpecV1) { s.MutationVersion = 2 }},
		{"OAuth is a separate consumer", func(s *identity.LifecycleAcknowledgementSpecV1) { s.ConsumerID = "identity/oauth" }},
		{"proxy is a separate consumer", func(s *identity.LifecycleAcknowledgementSpecV1) { s.ConsumerID = "identity/oauth/proxy" }},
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
			if validUserAnonymizeOneTapApplicationAcknowledgement(ack, scope, admission, 3) != (variant.change == nil) {
				t.Fatal("One Tap application accepted an inexact acknowledgement")
			}
		})
	}
	if validUserAnonymizeOneTapApplicationAcknowledgement(identity.LifecycleAcknowledgementV1{}, scope, admission, 3) {
		t.Fatal("absent evidence must not imply completion")
	}
}

func TestUserAnonymizeOneTapApplicationRejectsUnconfiguredUse(t *testing.T) {
	if got, err := NewUserAnonymizeOneTapApplication(nil, UserAnonymizeOneTapApplicationConfig{}); err == nil || got != nil {
		t.Fatal("missing completion source must fail before IO")
	}
	var worker *UserAnonymizeOneTapApplication
	if _, err := worker.Apply(context.Background(), UserAnonymizeCascadeScope{}); err == nil {
		t.Fatal("nil worker Apply")
	}
	if _, err := worker.Status(context.Background(), UserAnonymizeCascadeScope{}); err == nil {
		t.Fatal("nil worker Status")
	}
}
