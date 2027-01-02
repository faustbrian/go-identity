package postgres

import (
	"context"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

type deliveryCompletionStub struct{}

func (deliveryCompletionStub) ReadUserAnonymizeDeliveryCompletion(context.Context, pgx.Tx, UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	return identity.LifecycleAcknowledgementV1{}, ErrUserAnonymizeCompletionPending
}

// The native delivery completion records only applied, at its single
// checkpoint, bound to identity/delivery.
func TestUserAnonymizeDeliveryApplicationAcceptsOnlyExactEvidence(t *testing.T) {
	scope := UserAnonymizeCascadeScope{TenantID: "tenant", UserID: "user", CascadeID: "AgICAgICAgICAgICAgICAg", Generation: 1}
	admission := UserAnonymizeConsumerAdmission{EventID: strings.Repeat("a", 64), EventSchemaVersion: 1}
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(7, [32]byte{0x73})
	if err != nil {
		t.Fatal(err)
	}
	spec := identity.LifecycleAcknowledgementSpecV1{
		CascadeID: scope.CascadeID, Generation: 1, ConsumerID: "identity/delivery", ContractVersion: 3,
		EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: admission.EventID, EventSchemaMajor: 1,
		CheckpointVersion: 1, MutationVersion: 1, Status: identity.LifecycleAcknowledgementApplied,
		OccurredAtMicroseconds: time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC).UnixMicro(),
	}
	for _, variant := range []struct {
		name   string
		want   bool
		change func(*identity.LifecycleAcknowledgementSpecV1)
	}{
		{"applied", true, nil},
		{"later checkpoint", false, func(s *identity.LifecycleAcknowledgementSpecV1) { s.CheckpointVersion, s.MutationVersion = 2, 2 }},
		{"not applicable", false, func(s *identity.LifecycleAcknowledgementSpecV1) {
			s.Status = identity.LifecycleAcknowledgementNotApplicable
		}},
		{"pending", false, func(s *identity.LifecycleAcknowledgementSpecV1) {
			s.Status, s.LimitationCode, s.CheckpointVersion, s.MutationVersion = identity.LifecycleAcknowledgementPending, identity.LifecycleLimitationDependencyUnavailable, 0, 0
		}},
		{"another consumer", false, func(s *identity.LifecycleAcknowledgementSpecV1) { s.ConsumerID = "identity/risk" }},
		{"another event", false, func(s *identity.LifecycleAcknowledgementSpecV1) { s.EventID = strings.Repeat("b", 64) }},
		{"another contract", false, func(s *identity.LifecycleAcknowledgementSpecV1) { s.ContractVersion++ }},
	} {
		next := spec
		if variant.change != nil {
			variant.change(&next)
		}
		ack, err := identity.SealLifecycleAcknowledgementV1(next, key)
		if err != nil {
			t.Fatal(variant.name, err)
		}
		if validUserAnonymizeDeliveryApplicationAcknowledgement(ack, scope, admission, 3) != variant.want {
			t.Fatal("application eligibility", variant.name)
		}
	}
	if validUserAnonymizeDeliveryApplicationAcknowledgement(identity.LifecycleAcknowledgementV1{}, scope, admission, 3) {
		t.Fatal("absent evidence implied completion")
	}
	if _, err := userAnonymizeApplicationReadSQL("identity/delivery"); err != nil {
		t.Fatal("application read is not dispatched", err)
	}
	if got, err := NewUserAnonymizeDeliveryApplication(nil, UserAnonymizeDeliveryApplicationConfig{}); err == nil || got != nil {
		t.Fatal("unconfigured delivery application")
	}
	if got, err := NewUserAnonymizeDeliveryApplication(nil, UserAnonymizeDeliveryApplicationConfig{Completion: deliveryCompletionStub{}}); err == nil || got != nil {
		t.Fatal("delivery application accepted a missing pool")
	}
}
