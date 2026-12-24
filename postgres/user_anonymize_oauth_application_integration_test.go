//go:build integration

package postgres

import (
	"context"
	"errors"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// This trusted store boundary authenticates a persisted acknowledgement; it
// deliberately does not implement or claim OAuth custody erasure.
type testUserAnonymizeOAuthSource struct {
	testUserAnonymizeNativeSessionSource
}

func (s testUserAnonymizeOAuthSource) ReadUserAnonymizeOAuthCompletion(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	return s.read(ctx, tx, scope, "identity/oauth")
}

func TestUserAnonymizeOAuthApplicationNativeAdmission(t *testing.T) {
	proveUserAnonymizeServiceAdmission(t, func(t *testing.T, ctx context.Context, pool *database.Pool, result identity.CommandResult, contracts map[string]StatusConsumerContract) {
		installUserAnonymizeConsumerOwners(t, ctx, pool)
		proveUserAnonymizeOAuthApplication(t, ctx, pool, result, contracts["identity/oauth"])
	})
}

// installUserAnonymizeConsumerOwners installs the all-consumer owner allowance
// on its required validated MFA predecessor and checks startup readiness.
func installUserAnonymizeConsumerOwners(t *testing.T, ctx context.Context, pool *database.Pool) {
	t.Helper()
	for _, source := range []migrations.Source{
		UserAnonymizeMFAApplicationMigrationSource{Version: 22, ValidationVersion: 23},
		UserAnonymizeConsumerOwnerMigrationSource{Version: 24, ValidationVersion: 25},
	} {
		steps, err := source.Load(ctx)
		if err != nil || len(steps) != 2 {
			t.Fatal("load the owner allowance history", err)
		}
		for _, step := range steps {
			if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("install the owner allowance history", step.Version(), err)
			}
		}
	}
	if err := RequireUserAnonymizeConsumerOwners(ctx, pool); err != nil {
		t.Fatal("the all-consumer owner allowance is not ready", err)
	}
}

// proveUserAnonymizeOAuthApplication applies only the consumer's exact
// applied 1/1 checkpoint, once, beside the incumbent applications.
func proveUserAnonymizeOAuthApplication(t *testing.T, ctx context.Context, pool *database.Pool, result identity.CommandResult, contract StatusConsumerContract) {
	t.Helper()
	scope := UserAnonymizeCascadeScope{TenantID: result.Binding.TenantID, UserID: result.Binding.UserID,
		CascadeID: result.UserAnonymize.CascadeID, Generation: result.UserAnonymize.Generation}
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(7, [32]byte{0x72})
	if err != nil {
		t.Fatal(err)
	}
	worker, err := NewUserAnonymizeOAuthApplication(pool, UserAnonymizeOAuthApplicationConfig{
		ConsumerContract: contract, RetentionPolicyVersion: result.UserAnonymize.RetentionPolicyVersion,
		MaximumDuration: 4 * time.Second, Completion: testUserAnonymizeOAuthSource{testUserAnonymizeNativeSessionSource{key: key}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := worker.Apply(ctx, scope); err == nil || got != (AppliedUserAnonymizeOAuth{}) {
		t.Fatal("OAuth applied without a durable consumer acknowledgement", err)
	}
	if _, err := worker.Status(ctx, scope); !errors.Is(err, ErrUserAnonymizeOAuthApplicationAbsent) {
		t.Fatal("missing OAuth evidence reported an application", err)
	}
	spec := identity.LifecycleAcknowledgementSpecV1{
		CascadeID: scope.CascadeID, Generation: scope.Generation, ConsumerID: "identity/oauth", ContractVersion: contract.Version,
		EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: lifecycleEventID(result.Binding.CommandID, 0), EventSchemaMajor: 1,
		CheckpointVersion: 1, MutationVersion: 1, Status: identity.LifecycleAcknowledgementApplied,
		OccurredAtMicroseconds: time.Now().UTC().UnixMicro(),
	}
	seed := func(spec identity.LifecycleAcknowledgementSpecV1) identity.LifecycleAcknowledgementV1 {
		t.Helper()
		ack, err := identity.SealLifecycleAcknowledgementV1(spec, key)
		if err != nil {
			t.Fatal(err)
		}
		wire, err := ack.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO public.identity_test_applied_session_source VALUES($1,$2,$3,$4::text::numeric,'identity/oauth',$5)
 ON CONFLICT(tenant_id,user_id,cascade_id,generation,consumer_id) DO UPDATE SET wire=EXCLUDED.wire`,
			string(scope.TenantID), string(scope.UserID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10), wire); err != nil {
			t.Fatal("persist the OAuth acknowledgement at the source boundary", err)
		}
		return ack
	}
	applications := func() int {
		t.Helper()
		var n int
		if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.user_anonymize_consumer_applications WHERE tenant_id=$1 AND cascade_id=$2`,
			string(scope.TenantID), string(scope.CascadeID)).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := applications()
	for _, variant := range []struct {
		name   string
		change func(*identity.LifecycleAcknowledgementSpecV1)
	}{
		{"not applicable", func(s *identity.LifecycleAcknowledgementSpecV1) {
			s.Status = identity.LifecycleAcknowledgementNotApplicable
		}},
		{"later checkpoint", func(s *identity.LifecycleAcknowledgementSpecV1) { s.CheckpointVersion, s.MutationVersion = 2, 2 }},
		{"One Tap consumer", func(s *identity.LifecycleAcknowledgementSpecV1) { s.ConsumerID = "identity/oauth/onetap" }},
		{"proxy consumer", func(s *identity.LifecycleAcknowledgementSpecV1) { s.ConsumerID = "identity/oauth/proxy" }},
		{"other contract", func(s *identity.LifecycleAcknowledgementSpecV1) { s.ContractVersion++ }},
	} {
		t.Run("oauth "+variant.name, func(t *testing.T) {
			other := spec
			variant.change(&other)
			seed(other)
			if got, err := worker.Apply(ctx, scope); err == nil || got != (AppliedUserAnonymizeOAuth{}) {
				t.Fatal("inexact OAuth evidence applied", err)
			}
			if applications() != before {
				t.Fatal("rejected OAuth evidence changed the application history")
			}
		})
	}
	proof := seed(spec).Record()
	got, err := worker.Apply(ctx, scope)
	if err != nil || got.AcknowledgementDigest != proof.Digest || got.EvidenceKeyVersion != proof.EvidenceKeyVersion || got.AppliedAt.IsZero() {
		t.Fatal("apply the exact OAuth acknowledgement", err)
	}
	if again, err := worker.Apply(ctx, scope); err != nil || again != got {
		t.Fatal("redelivery of the exact OAuth acknowledgement was not idempotent", err)
	}
	if status, err := worker.Status(ctx, scope); err != nil || status != got {
		t.Fatal("status did not return the original OAuth application", err)
	}
	if applications() != before+1 {
		t.Fatal("OAuth settlement must add exactly its own application")
	}
}
