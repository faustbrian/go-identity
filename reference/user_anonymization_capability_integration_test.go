//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"testing"

	identitycapability "github.com/faustbrian/go-capability/postgres/identity"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5/stdlib"
)

// TestReferencePostgresUserAnonymizationCapability admits a real cascade
// through the Reference owner and runs the capability/postgres consumer: the
// target's usable one-use grants are revoked in bounded batches, the consumer
// acknowledges once, and the owner records it.
func TestReferencePostgresUserAnonymizationCapability(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizePendingStatus: true, anonymizeCapability: true,
	}, true)
}

func configureReferenceCapabilityAnonymization(c *reference.StoreConfiguration) {
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(14, [32]byte{0x63})
	if err != nil {
		panic(err) // a constant valid key
	}
	c.UserAnonymization.Capability = &reference.UserAnonymizationCapabilityConfig{CurrentKeyVersion: 14,
		RetainedKeys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{14: key}, BatchSize: 1}
}

func installReferenceCapabilityAnonymizationIndex(t *testing.T, ctx context.Context, stores reference.StoreSet, pool *database.Pool) {
	t.Helper()
	source, err := stores.UserAnonymizationCapabilityIndexMigrationSource()
	if err != nil {
		t.Fatal(err)
	}
	db := stdlib.OpenDBFromPool(pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	backend, err = backend.ForNamespace(reference.UserAnonymizationCapabilityIndexMigrationNamespace)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(source, backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("apply the real concurrent capability subject index", err)
	}
}

func proveReferenceCapabilityAnonymization(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, admitted identity.CommandResult) {
	t.Helper()
	r := admitted.UserAnonymize
	scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID, CascadeID: r.CascadeID, Generation: r.Generation}
	// Two still-usable grants of the target and one consumed one, stored
	// with their signed origin group as the issuer retains them.
	for i, state := range []string{"issued", "issued", "finalized"} {
		digest := bytes.Repeat([]byte{byte(0xc0 + i)}, 32)
		uses, command := 0, any(nil)
		if state == "finalized" {
			uses, command = 1, "AQEBAQEBAQEBAQEBAQEBAQ"
		}
		var fingerprint, generation any
		if command != nil {
			fingerprint, generation = digest, "1"
		}
		if _, err := f.pool.Raw().Exec(ctx, `INSERT INTO public.capability_identity_one_use(tenant_id,purpose,replay_key_version,replay_digest,capability_id,proof_fingerprint,expires_at,max_uses,uses,state,command_id,command_fingerprint,generation,
 origin_command_id,origin_fingerprint,origin_generation,subject_id,signed_issued_at,signed_not_before,signing_key_id,payload_digest,created_at)
 VALUES($1,'identity.test.consume',1,$2,encode($2,'hex'),$2,date_trunc('second',clock_timestamp())+interval '1 hour',1,$3,$4,$5,$6,$7::numeric,
 'AgICAgICAgICAgICAgICAg',$2,1,$8,date_trunc('second',clock_timestamp()),date_trunc('second',clock_timestamp()),'key-1',$2,clock_timestamp())`,
			string(scope.TenantID), digest, uses, state, command, fingerprint, generation, string(scope.UserID)); err != nil {
			t.Fatal("seed a retained grant of the target", err)
		}
	}
	worker, err := features.UserAnonymizationCapability()
	if err != nil {
		t.Fatal(err)
	}
	var done identitycapability.UserAnonymizeResult
	for calls := 1; done.State != identitycapability.UserAnonymizeApplied; calls++ {
		if calls > 4 {
			t.Fatal("revocation did not converge", done.State)
		}
		if done, err = worker.Contribute(ctx, scope); err != nil {
			t.Fatal("bounded revocation batch", err)
		}
	}
	record := done.Acknowledgement.Record()
	if record.ConsumerID != "capability/postgres" || record.CheckpointVersion < 3 || record.Status != identity.LifecycleAcknowledgementApplied {
		t.Fatal("the worker did not acknowledge every revocation", record.CheckpointVersion, record.Status)
	}
	var usable, consumed int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FILTER (WHERE uses=0 AND state IN ('issued','reserved')),count(*) FILTER (WHERE state='finalized')
 FROM public.capability_identity_one_use WHERE tenant_id=$1 AND subject_id=$2`, string(scope.TenantID), string(scope.UserID)).Scan(&usable, &consumed); err != nil || usable != 0 || consumed < 1 {
		t.Fatal("the target kept a usable grant or lost consumed history", usable, consumed, err)
	}
	if status, err := worker.AcknowledgementStatus(ctx, scope); err != nil || status.Record() != record {
		t.Fatal("acknowledgement status did not return the original", err)
	}
	applied, err := worker.ApplyToOwner(ctx, scope)
	if err != nil || applied.AcknowledgementDigest != record.Digest || applied.AppliedAt.IsZero() {
		t.Fatal("the owner did not apply the exact acknowledgement", err)
	}
	if again, err := worker.ApplyToOwner(ctx, scope); err != nil || again != applied {
		t.Fatal("a repeated owner application was not idempotent", err)
	}
	if status, err := worker.ApplicationStatus(ctx, scope); err != nil || status != applied {
		t.Fatal("application status did not return the original owner application", err)
	}
}
