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
// acknowledgement; they do not implement API-key erasure.
type testUserAnonymizeNativeAPIKeySource struct {
	testUserAnonymizeNativeSessionSource
}

func (s testUserAnonymizeNativeAPIKeySource) ReadUserAnonymizeAPIKeyCompletion(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	return s.read(ctx, tx, scope, "identity/apikey")
}

func (s testUserAnonymizeNativeAPIKeySource) ReadUserAnonymizeAPIKeyCacheCompletion(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	return s.read(ctx, tx, scope, "identity/apikey/valkey")
}

// The identity/apikey and identity/apikey/valkey owner applications run on the
// real held-target admission after the all-consumer owner widening.
func TestUserAnonymizeAPIKeyApplicationsNativeAdmission(t *testing.T) {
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
		proveUserAnonymizeAPIKeyApplications(t, ctx, pool, result)
	})
}

// proveUserAnonymizeAPIKeyApplications applies each API-key consumer's
// authenticated acknowledgement, replays it with the identical digest, and
// refuses what that consumer may not claim: a second checkpoint for
// identity/apikey, and any erasure claim for the Valkey projection.
func proveUserAnonymizeAPIKeyApplications(t *testing.T, ctx context.Context, pool *database.Pool, result identity.CommandResult) {
	t.Helper()
	scope := UserAnonymizeCascadeScope{TenantID: result.Binding.TenantID, UserID: result.Binding.UserID,
		CascadeID: result.UserAnonymize.CascadeID, Generation: result.UserAnonymize.Generation}
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(7, [32]byte{0x7A})
	if err != nil {
		t.Fatal(err)
	}
	native := testUserAnonymizeNativeAPIKeySource{testUserAnonymizeNativeSessionSource{key: key}}
	for _, tc := range []struct {
		consumer       string
		refused, final identity.LifecycleAcknowledgementStatus
		refusedVersion uint64
	}{
		{consumer: "identity/apikey", refused: identity.LifecycleAcknowledgementApplied, refusedVersion: 2, final: identity.LifecycleAcknowledgementApplied},
		{consumer: "identity/apikey/valkey", refused: identity.LifecycleAcknowledgementApplied, refusedVersion: 1, final: identity.LifecycleAcknowledgementNotApplicable},
	} {
		t.Run(tc.consumer+" owner application", func(t *testing.T) {
			var contract StatusConsumerContract
			var fingerprint []byte
			if err := pool.Raw().QueryRow(ctx, `SELECT contract_version,contract_fingerprint FROM identity.user_anonymize_consumers
 WHERE tenant_id=$1 AND cascade_id=$2 AND consumer_id=$3`, string(scope.TenantID), string(scope.CascadeID), tc.consumer).Scan(&contract.Version, &fingerprint); err != nil || len(fingerprint) != 32 {
				t.Fatal("read the frozen consumer contract", err)
			}
			copy(contract.Fingerprint[:], fingerprint)
			var worker *UserAnonymizeAPIKeyApplication
			if tc.consumer == "identity/apikey" {
				worker, err = NewUserAnonymizeAPIKeyApplication(pool, UserAnonymizeAPIKeyApplicationConfig{ConsumerContract: contract,
					RetentionPolicyVersion: result.UserAnonymize.RetentionPolicyVersion, MaximumDuration: 4 * time.Second, Completion: native})
			} else {
				worker, err = NewUserAnonymizeAPIKeyCacheApplication(pool, UserAnonymizeAPIKeyCacheApplicationConfig{ConsumerContract: contract,
					RetentionPolicyVersion: result.UserAnonymize.RetentionPolicyVersion, MaximumDuration: 4 * time.Second, Completion: native})
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err := worker.Status(ctx, scope); !errors.Is(err, ErrUserAnonymizeAPIKeyApplicationAbsent) {
				t.Fatal("absent application reported", err)
			}
			seed := func(status identity.LifecycleAcknowledgementStatus, version uint64) identity.LifecycleAcknowledgementV1 {
				t.Helper()
				ack, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{
					CascadeID: scope.CascadeID, Generation: scope.Generation, ConsumerID: tc.consumer, ContractVersion: contract.Version,
					EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: lifecycleEventID(result.Binding.CommandID, 0), EventSchemaMajor: 1,
					CheckpointVersion: version, MutationVersion: version, Status: status, OccurredAtMicroseconds: time.Now().UTC().UnixMicro(),
				}, key)
				if err != nil {
					t.Fatal(err)
				}
				wire, err := ack.MarshalBinary()
				if err != nil {
					t.Fatal(err)
				}
				if _, err := pool.Raw().Exec(ctx, `INSERT INTO public.identity_test_applied_session_source VALUES($1,$2,$3,$4::text::numeric,$5,$6)
 ON CONFLICT(tenant_id,user_id,cascade_id,generation,consumer_id) DO UPDATE SET wire=EXCLUDED.wire`,
					string(scope.TenantID), string(scope.UserID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10), tc.consumer, wire); err != nil {
					t.Fatal("persist native evidence at the source boundary", err)
				}
				return ack
			}
			seed(tc.refused, tc.refusedVersion)
			if _, err := worker.Apply(ctx, scope); err == nil {
				t.Fatal("an acknowledgement this consumer may not claim was applied")
			}
			proof := seed(tc.final, 1).Record()
			applied, err := worker.Apply(ctx, scope)
			if err != nil || applied.AcknowledgementDigest != proof.Digest || applied.EvidenceKeyVersion != proof.EvidenceKeyVersion || applied.AppliedAt.IsZero() {
				t.Fatal("insert the exact native acknowledgement", err)
			}
			if got, err := worker.Status(ctx, scope); err != nil || got != applied {
				t.Fatal("read back the original application", err)
			}
			if got, err := worker.Apply(ctx, scope); err != nil || got != applied {
				t.Fatal("replay with the identical digest", err)
			}
		})
	}
}
