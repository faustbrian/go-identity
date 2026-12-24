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

// The trusted source boundary stands in for go-sso's stored acknowledgement;
// this row proves only the kernel application of it.
type testUserAnonymizeNativeSSOSource struct {
	testUserAnonymizeNativeSessionSource
}

func (s testUserAnonymizeNativeSSOSource) ReadUserAnonymizeSSOCompletion(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	return s.read(ctx, tx, scope, userAnonymizeAppliedSSOConsumer)
}

func TestUserAnonymizeSSOApplicationNativeAdmission(t *testing.T) {
	proveUserAnonymizeServiceAdmission(t, func(t *testing.T, ctx context.Context, pool *database.Pool, result identity.CommandResult, contracts map[string]StatusConsumerContract) {
		// The widening's guard requires the validated MFA allowance first.
		mfa, err := (UserAnonymizeMFAApplicationMigrationSource{Version: 22, ValidationVersion: 23}).Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		owners, err := (UserAnonymizeConsumerOwnerMigrationSource{Version: 24, ValidationVersion: 25}).Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range append(mfa, owners...) {
			if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("install the owner widening chain", err)
			}
		}
		if err := RequireUserAnonymizeConsumerOwners(ctx, pool); err != nil {
			t.Fatal("the widened allowance did not pass readiness", err)
		}
		proveUserAnonymizeSSOApplication(t, ctx, pool, result, contracts["sso"])
	})
}

// proveUserAnonymizeSSOApplication runs after the all-consumer owner widening
// admits sso: a missing or inexact acknowledgement stays pending, a first
// checkpoint applied one is recorded once and read back by Status, and a
// changed source cannot replace it.
func proveUserAnonymizeSSOApplication(t *testing.T, ctx context.Context, pool *database.Pool, result identity.CommandResult, contract StatusConsumerContract) {
	t.Helper()
	scope := UserAnonymizeCascadeScope{TenantID: result.Binding.TenantID, UserID: result.Binding.UserID,
		CascadeID: result.UserAnonymize.CascadeID, Generation: result.UserAnonymize.Generation}
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(7, [32]byte{0x73})
	if err != nil {
		t.Fatal(err)
	}
	worker, err := NewUserAnonymizeSSOApplication(pool, UserAnonymizeSSOApplicationConfig{
		ConsumerContract: contract, RetentionPolicyVersion: result.UserAnonymize.RetentionPolicyVersion,
		MaximumDuration: 4 * time.Second, Completion: testUserAnonymizeNativeSSOSource{testUserAnonymizeNativeSessionSource{key: key}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := worker.Apply(ctx, scope); err == nil || got != (AppliedUserAnonymizeSSO{}) {
		t.Fatal("sso without a stored acknowledgement must stay pending", err)
	}
	if _, err := worker.Status(ctx, scope); !errors.Is(err, ErrUserAnonymizeSSOApplicationAbsent) {
		t.Fatal("missing sso evidence reported an application", err)
	}
	spec := identity.LifecycleAcknowledgementSpecV1{
		CascadeID: scope.CascadeID, Generation: scope.Generation, ConsumerID: userAnonymizeAppliedSSOConsumer, ContractVersion: contract.Version,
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
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO public.identity_test_applied_session_source VALUES($1,$2,$3,$4::text::numeric,$5,$6)
 ON CONFLICT(tenant_id,user_id,cascade_id,generation,consumer_id) DO UPDATE SET wire=EXCLUDED.wire`,
			string(scope.TenantID), string(scope.UserID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10), userAnonymizeAppliedSSOConsumer, wire); err != nil {
			t.Fatal("persist the sso acknowledgement at the source boundary", err)
		}
		return ack
	}
	// The sso consumer closes only on its first checkpoint.
	later := spec
	later.CheckpointVersion, later.MutationVersion = 2, 2
	seed(later)
	if got, err := worker.Apply(ctx, scope); err == nil || got != (AppliedUserAnonymizeSSO{}) {
		t.Fatal("a later sso checkpoint applied", err)
	}
	proof := seed(spec).Record()
	got, err := worker.Apply(ctx, scope)
	if err != nil || got.AcknowledgementDigest != proof.Digest || got.EvidenceKeyVersion != proof.EvidenceKeyVersion || got.AppliedAt.IsZero() {
		t.Fatal("apply the exact stored sso acknowledgement", err)
	}
	if observed, err := worker.Status(ctx, scope); err != nil || observed != got {
		t.Fatal("Status did not read back the sso application", err)
	}
	if observed, err := worker.Apply(ctx, scope); err != nil || observed != got {
		t.Fatal("exact sso redelivery was not idempotent", err)
	}
	changed := spec
	changed.Status = identity.LifecycleAcknowledgementNotApplicable
	seed(changed)
	if observed, err := worker.Apply(ctx, scope); err == nil || observed != (AppliedUserAnonymizeSSO{}) {
		t.Fatal("a changed sso acknowledgement replaced the original application", err)
	}
	if observed, err := worker.Status(ctx, scope); err != nil || observed != got {
		t.Fatal("the original sso application did not survive a changed source", err)
	}
}
