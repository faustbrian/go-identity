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

// These trusted native-store boundaries authenticate a persisted
// acknowledgement; they do not implement WebAuthn or passkey erasure.
type testUserAnonymizeNativeWebAuthnSource struct {
	testUserAnonymizeNativeSessionSource
}

func (s testUserAnonymizeNativeWebAuthnSource) ReadUserAnonymizeWebAuthnCompletion(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	return s.read(ctx, tx, scope, "webauthn")
}

type testUserAnonymizeNativePasskeySource struct {
	testUserAnonymizeNativeSessionSource
}

func (s testUserAnonymizeNativePasskeySource) ReadUserAnonymizePasskeyCompletion(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	return s.read(ctx, tx, scope, "passkey")
}

// The webauthn and passkey owner applications run on the real held-target
// admission after the all-consumer owner widening, which requires the
// validated MFA allowance as its predecessor.
func TestUserAnonymizeWebAuthnAndPasskeyApplicationsNativeAdmission(t *testing.T) {
	proveUserAnonymizeServiceAdmission(t, func(t *testing.T, ctx context.Context, pool *database.Pool, result identity.CommandResult, _ map[string]StatusConsumerContract) {
		for _, source := range []interface {
			Load(context.Context) ([]migrations.Migration, error)
		}{UserAnonymizeMFAApplicationMigrationSource{Version: 22, ValidationVersion: 23}, UserAnonymizeConsumerOwnerMigrationSource{Version: 24, ValidationVersion: 25}} {
			steps, err := source.Load(ctx)
			if err != nil {
				t.Fatal(err)
			}
			for _, step := range steps {
				if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
					t.Fatal("install the owner allowance", step.Name(), err)
				}
			}
		}
		if err := RequireUserAnonymizeConsumerOwners(ctx, pool); err != nil {
			t.Fatal("widened allowance did not pass readiness", err)
		}
		proveUserAnonymizeWebAuthnPasskeyApplications(t, ctx, pool, result)
	})
}

// webauthnPasskeyApplication is one consumer's owner application under test.
type webauthnPasskeyApplication struct {
	apply  func(context.Context, UserAnonymizeCascadeScope) ([32]byte, uint32, time.Time, error)
	status func(context.Context, UserAnonymizeCascadeScope) ([32]byte, uint32, time.Time, error)
}

// proveUserAnonymizeWebAuthnPasskeyApplications runs after the all-consumer
// owner widening: each application inserts the exact authenticated native
// acknowledgement, reads it back, replays it with the identical digest,
// refuses an impossible not-applicable checkpoint and reports it in Status.
func proveUserAnonymizeWebAuthnPasskeyApplications(t *testing.T, ctx context.Context, pool *database.Pool, result identity.CommandResult) {
	t.Helper()
	scope := UserAnonymizeCascadeScope{TenantID: result.Binding.TenantID, UserID: result.Binding.UserID,
		CascadeID: result.UserAnonymize.CascadeID, Generation: result.UserAnonymize.Generation}
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(7, [32]byte{0x72})
	if err != nil {
		t.Fatal(err)
	}
	native := testUserAnonymizeNativeSessionSource{key: key}
	for _, consumer := range []string{"webauthn", "passkey"} {
		t.Run(consumer+" owner application", func(t *testing.T) {
			var contract StatusConsumerContract
			var fingerprint []byte
			if err := pool.Raw().QueryRow(ctx, `SELECT contract_version,contract_fingerprint FROM identity.user_anonymize_consumers
 WHERE tenant_id=$1 AND cascade_id=$2 AND consumer_id=$3`, string(scope.TenantID), string(scope.CascadeID), consumer).Scan(&contract.Version, &fingerprint); err != nil || len(fingerprint) != 32 {
				t.Fatal("read the frozen consumer contract", err)
			}
			copy(contract.Fingerprint[:], fingerprint)
			var application webauthnPasskeyApplication
			if consumer == "webauthn" {
				worker, err := NewUserAnonymizeWebAuthnApplication(pool, UserAnonymizeWebAuthnApplicationConfig{ConsumerContract: contract,
					RetentionPolicyVersion: result.UserAnonymize.RetentionPolicyVersion, MaximumDuration: 4 * time.Second,
					Completion: testUserAnonymizeNativeWebAuthnSource{native}})
				if err != nil {
					t.Fatal(err)
				}
				application.apply = func(ctx context.Context, s UserAnonymizeCascadeScope) ([32]byte, uint32, time.Time, error) {
					got, err := worker.Apply(ctx, s)
					return got.AcknowledgementDigest, got.EvidenceKeyVersion, got.AppliedAt, err
				}
				application.status = func(ctx context.Context, s UserAnonymizeCascadeScope) ([32]byte, uint32, time.Time, error) {
					got, err := worker.Status(ctx, s)
					if errors.Is(err, ErrUserAnonymizeWebAuthnApplicationAbsent) {
						err = ErrUserAnonymizeSessionApplicationAbsent
					}
					return got.AcknowledgementDigest, got.EvidenceKeyVersion, got.AppliedAt, err
				}
			} else {
				worker, err := NewUserAnonymizePasskeyApplication(pool, UserAnonymizePasskeyApplicationConfig{ConsumerContract: contract,
					RetentionPolicyVersion: result.UserAnonymize.RetentionPolicyVersion, MaximumDuration: 4 * time.Second,
					Completion: testUserAnonymizeNativePasskeySource{native}})
				if err != nil {
					t.Fatal(err)
				}
				application.apply = func(ctx context.Context, s UserAnonymizeCascadeScope) ([32]byte, uint32, time.Time, error) {
					got, err := worker.Apply(ctx, s)
					return got.AcknowledgementDigest, got.EvidenceKeyVersion, got.AppliedAt, err
				}
				application.status = func(ctx context.Context, s UserAnonymizeCascadeScope) ([32]byte, uint32, time.Time, error) {
					got, err := worker.Status(ctx, s)
					if errors.Is(err, ErrUserAnonymizePasskeyApplicationAbsent) {
						err = ErrUserAnonymizeSessionApplicationAbsent
					}
					return got.AcknowledgementDigest, got.EvidenceKeyVersion, got.AppliedAt, err
				}
			}
			if _, _, _, err := application.status(ctx, scope); !errors.Is(err, ErrUserAnonymizeSessionApplicationAbsent) {
				t.Fatal("absent application reported", err)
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
					string(scope.TenantID), string(scope.UserID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10), consumer, wire); err != nil {
					t.Fatal("persist native evidence at the source boundary", err)
				}
				return ack
			}
			spec := identity.LifecycleAcknowledgementSpecV1{
				CascadeID: scope.CascadeID, Generation: scope.Generation, ConsumerID: consumer, ContractVersion: contract.Version,
				EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: lifecycleEventID(result.Binding.CommandID, 0), EventSchemaMajor: 1,
				CheckpointVersion: 3, MutationVersion: 3, Status: identity.LifecycleAcknowledgementNotApplicable,
				OccurredAtMicroseconds: time.Now().UTC().UnixMicro(),
			}
			// Proved absence is only ever the first native checkpoint.
			seed(spec)
			if _, _, _, err := application.apply(ctx, scope); err == nil {
				t.Fatal("not-applicable after erasure was applied")
			}
			spec.Status = identity.LifecycleAcknowledgementApplied
			proof := seed(spec).Record()
			digest, version, at, err := application.apply(ctx, scope)
			if err != nil || digest != proof.Digest || version != proof.EvidenceKeyVersion || at.IsZero() {
				t.Fatal("insert the exact native acknowledgement", err)
			}
			if d, v, a, err := application.status(ctx, scope); err != nil || d != digest || v != version || !a.Equal(at) {
				t.Fatal("read back the original application", err)
			}
			if d, v, a, err := application.apply(ctx, scope); err != nil || d != digest || v != version || !a.Equal(at) {
				t.Fatal("replay with the identical digest", err)
			}
			var rows int
			if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.user_anonymize_consumer_applications WHERE tenant_id=$1 AND cascade_id=$2 AND consumer_id=$3`,
				string(scope.TenantID), string(scope.CascadeID), consumer).Scan(&rows); err != nil || rows != 1 {
				t.Fatal("application row count", rows, err)
			}
		})
	}
}
