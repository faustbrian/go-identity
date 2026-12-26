package postgres

import (
	"context"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

type oauthServerCompletionStub struct{}

func (oauthServerCompletionStub) ReadUserAnonymizeCompletion(context.Context, pgx.Tx, UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	return identity.LifecycleAcknowledgementV1{}, ErrUserAnonymizeCompletionPending
}

// The OAuth server checkpoints are one plus the erased row count: applied at
// any checkpoint, proved absence only at the first, each bound to its own
// consumer.
func TestUserAnonymizeOAuthServerApplicationsAcceptOnlyExactEvidence(t *testing.T) {
	scope := UserAnonymizeCascadeScope{TenantID: "tenant", UserID: "user", CascadeID: "AgICAgICAgICAgICAgICAg", Generation: 1}
	admission := UserAnonymizeConsumerAdmission{EventID: strings.Repeat("a", 64), EventSchemaVersion: 1}
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(7, [32]byte{0x73})
	if err != nil {
		t.Fatal(err)
	}
	for _, consumer := range []string{"oauth-server", "oauth-server/oidc"} {
		spec := identity.LifecycleAcknowledgementSpecV1{
			CascadeID: scope.CascadeID, Generation: 1, ConsumerID: consumer, ContractVersion: 3,
			EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: admission.EventID, EventSchemaMajor: 1,
			CheckpointVersion: 4, MutationVersion: 4, Status: identity.LifecycleAcknowledgementApplied,
			OccurredAtMicroseconds: time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC).UnixMicro(),
		}
		for _, variant := range []struct {
			name   string
			want   bool
			change func(*identity.LifecycleAcknowledgementSpecV1)
		}{
			{"applied erasure", true, nil},
			{"applied without changes", true, func(s *identity.LifecycleAcknowledgementSpecV1) { s.CheckpointVersion, s.MutationVersion = 1, 1 }},
			{"proved absence", true, func(s *identity.LifecycleAcknowledgementSpecV1) {
				s.Status, s.CheckpointVersion, s.MutationVersion = identity.LifecycleAcknowledgementNotApplicable, 1, 1
			}},
			{"absence after erasure", false, func(s *identity.LifecycleAcknowledgementSpecV1) {
				s.Status = identity.LifecycleAcknowledgementNotApplicable
			}},
			{"pending", false, func(s *identity.LifecycleAcknowledgementSpecV1) {
				s.Status, s.LimitationCode, s.CheckpointVersion, s.MutationVersion = identity.LifecycleAcknowledgementPending, identity.LifecycleLimitationDependencyUnavailable, 0, 0
			}},
			{"sibling consumer", false, func(s *identity.LifecycleAcknowledgementSpecV1) {
				s.ConsumerID = map[string]string{"oauth-server": "oauth-server/oidc", "oauth-server/oidc": "oauth-server"}[consumer]
			}},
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
			if validUserAnonymizeOAuthServerApplicationAcknowledgement(ack, scope, admission, 3, consumer) != variant.want {
				t.Fatal("application eligibility", consumer, variant.name)
			}
		}
		if validUserAnonymizeOAuthServerApplicationAcknowledgement(identity.LifecycleAcknowledgementV1{}, scope, admission, 3, consumer) {
			t.Fatal("absent evidence implied completion", consumer)
		}
		if _, err := userAnonymizeApplicationReadSQL(consumer); err != nil {
			t.Fatal("application read is not dispatched", consumer, err)
		}
	}
	if got, err := NewUserAnonymizeOAuthServerApplication(nil, UserAnonymizeOAuthServerApplicationConfig{}); err == nil || got != nil {
		t.Fatal("unconfigured OAuth server application")
	}
	if got, err := NewUserAnonymizeOAuthServerApplication(nil, UserAnonymizeOAuthServerApplicationConfig{Consumer: "oauth-server/device", Completion: oauthServerCompletionStub{}}); err == nil || got != nil {
		t.Fatal("OAuth server application accepted a consumer outside the anonymization manifest")
	}
}
