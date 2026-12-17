package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestUserAnonymizeMFAApplicationRequiresExactAppliedNativeEvidence(t *testing.T) {
	scope := UserAnonymizeCascadeScope{TenantID: "tenant", UserID: "user", CascadeID: "AgICAgICAgICAgICAgICAg", Generation: 1}
	admission := UserAnonymizeConsumerAdmission{EventID: strings.Repeat("a", 64), EventSchemaVersion: 1, Held: true}
	spec := identity.LifecycleAcknowledgementSpecV1{
		CascadeID: scope.CascadeID, Generation: 1, ConsumerID: "identity/mfa", ContractVersion: 3,
		EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: admission.EventID, EventSchemaMajor: 1,
		CheckpointVersion: 4, MutationVersion: 4, Status: identity.LifecycleAcknowledgementApplied,
		OccurredAtMicroseconds: time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC).UnixMicro(),
	}
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(7, [32]byte{0x72})
	if err != nil {
		t.Fatal(err)
	}
	for _, variant := range []struct {
		name   string
		change func(*identity.LifecycleAcknowledgementSpecV1)
	}{
		{"exact preexisting receipt under later hold", nil},
		{"not applicable is not applied MFA proof", func(s *identity.LifecycleAcknowledgementSpecV1) {
			s.Status = identity.LifecycleAcknowledgementNotApplicable
		}},
		{"WebAuthn is a separate consumer", func(s *identity.LifecycleAcknowledgementSpecV1) { s.ConsumerID = "webauthn" }},
		{"Passkey is a separate consumer", func(s *identity.LifecycleAcknowledgementSpecV1) { s.ConsumerID = "passkey" }},
		{"different event schema", func(s *identity.LifecycleAcknowledgementSpecV1) { s.EventSchemaMinor++ }},
		{"mismatched revision", func(s *identity.LifecycleAcknowledgementSpecV1) { s.MutationVersion-- }},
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
			if validUserAnonymizeMFAApplicationAcknowledgement(ack, scope, admission, 3) != (variant.change == nil) {
				t.Fatal("MFA application accepted an inexact or incomplete native acknowledgement")
			}
		})
	}
	if validUserAnonymizeMFAApplicationAcknowledgement(identity.LifecycleAcknowledgementV1{}, scope, admission, 3) {
		t.Fatal("absent evidence must not imply completion")
	}
}

func TestUserAnonymizeMFAApplicationRejectsUnconfiguredUse(t *testing.T) {
	if got, err := NewUserAnonymizeMFAApplication(nil, UserAnonymizeMFAApplicationConfig{}); err == nil || got != nil {
		t.Fatal("missing native completion source must fail before IO")
	}
	var worker *UserAnonymizeMFAApplication
	if _, err := worker.Apply(context.Background(), UserAnonymizeCascadeScope{}); err == nil {
		t.Fatal("nil worker Apply")
	}
	if _, err := worker.Status(context.Background(), UserAnonymizeCascadeScope{}); err == nil {
		t.Fatal("nil worker Status")
	}
}

func TestUserAnonymizeMFAApplicationMigrationRejectsInvalidHistorySelection(t *testing.T) {
	for _, source := range []UserAnonymizeMFAApplicationMigrationSource{{}, {Version: 23, ValidationVersion: 22}, {Version: 22, ValidationVersion: 22}} {
		if steps, err := source.Load(context.Background()); err == nil || steps != nil {
			t.Fatal("invalid history selection returned migrations")
		}
	}
	source := UserAnonymizeMFAApplicationMigrationSource{Version: 22, ValidationVersion: 23}
	//glippy:ignore nil-context -- this test proves a nil context is rejected.
	if steps, err := source.Load(nil); err == nil || steps != nil {
		t.Fatal("nil context returned migrations")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if steps, err := source.Load(ctx); !errors.Is(err, context.Canceled) || steps != nil {
		t.Fatal("cancelled load returned migrations", err)
	}
}
