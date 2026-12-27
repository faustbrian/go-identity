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
// deliberately does not implement or claim OTP challenge erasure.
type testUserAnonymizeOTPSource struct {
	testUserAnonymizeNativeSessionSource
}

func (s testUserAnonymizeOTPSource) ReadUserAnonymizeOTPCompletion(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	return s.read(ctx, tx, scope, "identity/otp")
}

func TestUserAnonymizeOTPApplicationNativeAdmission(t *testing.T) {
	proveUserAnonymizeServiceAdmission(t, func(t *testing.T, ctx context.Context, pool *database.Pool, result identity.CommandResult, contracts map[string]StatusConsumerContract) {
		installUserAnonymizeConsumerOwners(t, ctx, pool)
		proveUserAnonymizeOTPApplication(t, ctx, pool, result, contracts["identity/otp"])
	})
}

// proveUserAnonymizeOTPApplication applies only the exact version-1 OTP
// checkpoint, once, beside the incumbent applications, and refuses every
// other scope or revision without writing.
func proveUserAnonymizeOTPApplication(t *testing.T, ctx context.Context, pool *database.Pool, result identity.CommandResult, contract StatusConsumerContract) {
	t.Helper()
	scope := UserAnonymizeCascadeScope{TenantID: result.Binding.TenantID, UserID: result.Binding.UserID,
		CascadeID: result.UserAnonymize.CascadeID, Generation: result.UserAnonymize.Generation}
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(7, [32]byte{0x72})
	if err != nil {
		t.Fatal(err)
	}
	worker, err := NewUserAnonymizeOTPApplication(pool, UserAnonymizeOTPApplicationConfig{
		ConsumerContract: contract, RetentionPolicyVersion: result.UserAnonymize.RetentionPolicyVersion,
		MaximumDuration: 4 * time.Second, Completion: testUserAnonymizeOTPSource{testUserAnonymizeNativeSessionSource{key: key}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := worker.Apply(ctx, scope); err == nil || got != (AppliedUserAnonymizeOTP{}) {
		t.Fatal("OTP applied without a durable consumer acknowledgement", err)
	}
	if _, err := worker.Status(ctx, scope); !errors.Is(err, ErrUserAnonymizeOTPApplicationAbsent) {
		t.Fatal("missing OTP evidence reported an application", err)
	}
	spec := identity.LifecycleAcknowledgementSpecV1{
		CascadeID: scope.CascadeID, Generation: scope.Generation, ConsumerID: "identity/otp", ContractVersion: contract.Version,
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
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO public.identity_test_applied_session_source VALUES($1,$2,$3,$4::text::numeric,'identity/otp',$5)
 ON CONFLICT(tenant_id,user_id,cascade_id,generation,consumer_id) DO UPDATE SET wire=EXCLUDED.wire`,
			string(scope.TenantID), string(scope.UserID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10), wire); err != nil {
			t.Fatal("persist the OTP acknowledgement at the source boundary", err)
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
		{"later checkpoint revision", func(s *identity.LifecycleAcknowledgementSpecV1) { s.CheckpointVersion, s.MutationVersion = 2, 2 }},
		{"phone consumer", func(s *identity.LifecycleAcknowledgementSpecV1) { s.ConsumerID = "identity/phone" }},
		{"other contract", func(s *identity.LifecycleAcknowledgementSpecV1) { s.ContractVersion++ }},
		{"other event", func(s *identity.LifecycleAcknowledgementSpecV1) {
			s.EventID = lifecycleEventID(result.Binding.CommandID, 1)
		}},
		{"incomplete", func(s *identity.LifecycleAcknowledgementSpecV1) {
			s.Status, s.LimitationCode = identity.LifecycleAcknowledgementPending, identity.LifecycleLimitationDependencyUnavailable
		}},
	} {
		t.Run("OTP "+variant.name, func(t *testing.T) {
			other := spec
			variant.change(&other)
			seed(other)
			if got, err := worker.Apply(ctx, scope); err == nil || got != (AppliedUserAnonymizeOTP{}) {
				t.Fatal("inexact OTP evidence applied", err)
			}
			if applications() != before {
				t.Fatal("rejected OTP evidence changed the application history")
			}
		})
	}
	proof := seed(spec).Record()
	for _, variant := range []struct {
		name   string
		change func(*UserAnonymizeCascadeScope)
	}{
		{"tenant", func(s *UserAnonymizeCascadeScope) { s.TenantID = "other-tenant" }},
		{"subject", func(s *UserAnonymizeCascadeScope) { s.UserID = "test-admin" }},
		{"generation", func(s *UserAnonymizeCascadeScope) { s.Generation++ }},
		{"cascade", func(s *UserAnonymizeCascadeScope) { s.CascadeID = "AgICAgICAgICAgICAgICAg" }},
	} {
		t.Run("wrong "+variant.name, func(t *testing.T) {
			other := scope
			variant.change(&other)
			if got, err := worker.Apply(ctx, other); err == nil || got != (AppliedUserAnonymizeOTP{}) {
				t.Fatal("another admission borrowed the original OTP completion", err)
			}
			if applications() != before {
				t.Fatal("a refused OTP scope changed the application history")
			}
		})
	}
	got, err := worker.Apply(ctx, scope)
	if err != nil || got.AcknowledgementDigest != proof.Digest || got.EvidenceKeyVersion != proof.EvidenceKeyVersion || got.AppliedAt.IsZero() {
		t.Fatal("apply the exact OTP acknowledgement", err)
	}
	if again, err := worker.Apply(ctx, scope); err != nil || again != got {
		t.Fatal("redelivery of the exact OTP acknowledgement was not idempotent", err)
	}
	if status, err := worker.Status(ctx, scope); err != nil || status != got {
		t.Fatal("status did not return the original OTP application", err)
	}
	if applications() != before+1 {
		t.Fatal("OTP settlement must add exactly its own application")
	}
}
