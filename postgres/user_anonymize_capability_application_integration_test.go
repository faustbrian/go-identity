//go:build integration

package postgres

import (
	"context"
	"errors"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// This trusted store boundary authenticates a persisted acknowledgement; it
// deliberately does not implement or claim capability custody settlement.
type testUserAnonymizeCapabilitySource struct {
	testUserAnonymizeNativeSessionSource
}

func (s testUserAnonymizeCapabilitySource) ReadUserAnonymizeCapabilityCompletion(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	return s.read(ctx, tx, scope, "capability/postgres")
}

func TestUserAnonymizeCapabilityApplicationNativeAdmission(t *testing.T) {
	proveUserAnonymizeServiceAdmission(t, func(t *testing.T, ctx context.Context, pool *database.Pool, result identity.CommandResult, contracts map[string]StatusConsumerContract) {
		installUserAnonymizeConsumerOwners(t, ctx, pool)
		proveUserAnonymizeCapabilityApplication(t, ctx, pool, result, contracts["capability/postgres"])
	})
}

// proveUserAnonymizeCapabilityApplication applies only a counted checkpoint
// (here applied after two revoked grants; the first not-applicable one is
// accepted by the same check), once, beside the incumbent applications.
func proveUserAnonymizeCapabilityApplication(t *testing.T, ctx context.Context, pool *database.Pool, result identity.CommandResult, contract StatusConsumerContract) {
	t.Helper()
	scope := UserAnonymizeCascadeScope{TenantID: result.Binding.TenantID, UserID: result.Binding.UserID,
		CascadeID: result.UserAnonymize.CascadeID, Generation: result.UserAnonymize.Generation}
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(7, [32]byte{0x72})
	if err != nil {
		t.Fatal(err)
	}
	worker, err := NewUserAnonymizeCapabilityApplication(pool, UserAnonymizeCapabilityApplicationConfig{
		ConsumerContract: contract, RetentionPolicyVersion: result.UserAnonymize.RetentionPolicyVersion,
		MaximumDuration: 4 * time.Second, Completion: testUserAnonymizeCapabilitySource{testUserAnonymizeNativeSessionSource{key: key}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := worker.Apply(ctx, scope); err == nil || got != (AppliedUserAnonymizeCapability{}) {
		t.Fatal("capability applied without a durable consumer acknowledgement", err)
	}
	if _, err := worker.Status(ctx, scope); !errors.Is(err, ErrUserAnonymizeCapabilityApplicationAbsent) {
		t.Fatal("missing capability evidence reported an application", err)
	}
	spec := identity.LifecycleAcknowledgementSpecV1{
		CascadeID: scope.CascadeID, Generation: scope.Generation, ConsumerID: "capability/postgres", ContractVersion: contract.Version,
		EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: lifecycleEventID(result.Binding.CommandID, 0), EventSchemaMajor: 1,
		CheckpointVersion: 3, MutationVersion: 3, Status: identity.LifecycleAcknowledgementApplied,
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
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO public.identity_test_applied_session_source VALUES($1,$2,$3,$4::text::numeric,'capability/postgres',$5)
 ON CONFLICT(tenant_id,user_id,cascade_id,generation,consumer_id) DO UPDATE SET wire=EXCLUDED.wire`,
			string(scope.TenantID), string(scope.UserID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10), wire); err != nil {
			t.Fatal("persist the capability acknowledgement at the source boundary", err)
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
		{"applied without a revoked grant", func(s *identity.LifecycleAcknowledgementSpecV1) { s.CheckpointVersion, s.MutationVersion = 1, 1 }},
		{"webauthn consumer", func(s *identity.LifecycleAcknowledgementSpecV1) { s.ConsumerID = "webauthn" }},
		{"other contract", func(s *identity.LifecycleAcknowledgementSpecV1) { s.ContractVersion++ }},
	} {
		t.Run("capability "+variant.name, func(t *testing.T) {
			other := spec
			variant.change(&other)
			seed(other)
			if got, err := worker.Apply(ctx, scope); err == nil || got != (AppliedUserAnonymizeCapability{}) {
				t.Fatal("inexact capability evidence applied", err)
			}
			if applications() != before {
				t.Fatal("rejected capability evidence changed the application history")
			}
		})
	}
	proof := seed(spec).Record()
	got, err := worker.Apply(ctx, scope)
	if err != nil || got.AcknowledgementDigest != proof.Digest || got.EvidenceKeyVersion != proof.EvidenceKeyVersion || got.AppliedAt.IsZero() {
		t.Fatal("apply the exact capability acknowledgement", err)
	}
	if again, err := worker.Apply(ctx, scope); err != nil || again != got {
		t.Fatal("redelivery of the exact capability acknowledgement was not idempotent", err)
	}
	if status, err := worker.Status(ctx, scope); err != nil || status != got {
		t.Fatal("status did not return the original capability application", err)
	}
	if applications() != before+1 {
		t.Fatal("capability settlement must add exactly its own application")
	}
}
