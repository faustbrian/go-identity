//go:build integration

package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

func TestReadUserAnonymizeSessionCacheCompletionBorrowsNativeOwnerTransaction(t *testing.T) {
	ctx, pool, _ := anonymousSessionDatabase(t)
	installDisposedSessionRecoveryHistory(t, ctx, pool)
	const tenant, subject = "borrowed-cache-ack", "target"
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version)
 VALUES('borrowed-cache-ack','target','active',1)`); err != nil {
		t.Fatal(err)
	}
	cascade, err := identity.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	seedDisposedUpdateRecoveryAdmission(t, ctx, pool, tenant, subject, cascade)
	contract := kernel.StatusConsumerContract{Version: 1, Fingerprint: [32]byte{0x71}}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.user_anonymize_consumers
 (tenant_id,cascade_id,generation,ordinal,consumer_id,contract_version,contract_fingerprint)
 VALUES($1,$2,1,1,'identity/session/valkey',1,$3)`, tenant, string(cascade), contract.Fingerprint[:]); err != nil {
		t.Fatal(err)
	}
	applySessionCompletionFixtureMigrations(t, ctx, pool, []migrations.Source{
		UserAnonymizeCacheTargetMigrationSource{Schema: "session_store", Version: 184},
		UserAnonymizeCacheInvalidationMigrationSource{Schema: "session_store", Version: 185},
		UserAnonymizeCacheAcknowledgementMigrationSource{Schema: "session_store", Version: 186},
	})
	cache := &invalidationTestCache{digest: [32]byte{0x62}, failAt: -1}
	invalidator, err := NewAnonymizedSessionCacheInvalidator(pool, Config{Schema: "session_store", MaximumDuration: 4 * time.Second}, contract, 7, cache)
	if err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(5, [32]byte{0x51})
	if err != nil {
		t.Fatal(err)
	}
	completion, err := NewAnonymizedSessionCacheCompletion(invalidator, SessionCacheAnonymizationCompletionConfiguration{
		CurrentKeyVersion: 5, RetainedKeys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{5: key},
	})
	if err != nil {
		t.Fatal(err)
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: tenant, UserID: subject, CascadeID: cascade, Generation: 1}
	if progress, err := invalidator.Invalidate(ctx, scope, 1); err != nil || !progress.Exhausted || progress.Confirmed != 0 {
		t.Fatal("prove the empty native cache target generation", err)
	}
	first, err := completion.Complete(ctx, scope)
	if err != nil || first.State != SessionCacheAnonymizationApplied {
		t.Fatal("retain native exhausted-prefix acknowledgement before borrowing", err)
	}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if _, err := kernel.LockUserAnonymizeConsumerAdmission(ctx, tx, scope, invalidator.targets.selection); err != nil {
		t.Fatal("the native owner must authorize and lock the exact pending scope", err)
	}
	ack, err := completion.ReadUserAnonymizeSessionCacheCompletion(ctx, tx, scope)
	if err != nil || !ack.Valid() || ack.Record() != first.Acknowledgement.Record() {
		t.Fatal("borrowed native read changed the original exhausted-prefix evidence", err)
	}
	for _, kind := range []string{"foreign-tenant", "foreign-user", "stale-generation"} {
		wrong := scope
		switch kind {
		case "foreign-tenant":
			wrong.TenantID = "other-tenant"
		case "foreign-user":
			wrong.UserID = "other-user"
		case "stale-generation":
			wrong.Generation++
		}
		if ack, err := completion.ReadUserAnonymizeSessionCacheCompletion(ctx, tx, wrong); !errors.Is(err, ErrRecordAbsent) || ack.Valid() {
			t.Fatal("borrowed reader disclosed another original scope", kind, err)
		}
	}
	for _, borrowed := range []pgx.Tx{nil, (*borrowedSessionCacheCompletionTestTx)(nil)} {
		if ack, err := completion.ReadUserAnonymizeSessionCacheCompletion(ctx, borrowed, scope); ack.Valid() {
			t.Fatal("nil borrowed transaction produced evidence", err)
		} else if _, ok := errors.AsType[identity.InvalidInputError](err); !ok {
			t.Fatal("nil borrowed transaction lost its redacted input error", err)
		}
	}
	for _, kind := range []string{"nil-context", "missing-tenant", "missing-user", "malformed-cascade", "missing-generation"} {
		call, malformed := ctx, scope
		switch kind {
		case "nil-context":
			call = nil
		case "missing-tenant":
			malformed.TenantID = ""
		case "missing-user":
			malformed.UserID = ""
		case "malformed-cascade":
			malformed.CascadeID = "malformed"
		case "missing-generation":
			malformed.Generation = 0
		}
		ack, err := completion.ReadUserAnonymizeSessionCacheCompletion(call, tx, malformed)
		invalid, ok := errors.AsType[identity.InvalidInputError](err)
		if !ok || invalid.Field != "session_anonymization_cache_completion_scope" || ack.Valid() {
			t.Fatal("malformed borrowed invocation lost its redacted scope error", kind, err)
		}
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if ack, err := completion.ReadUserAnonymizeSessionCacheCompletion(cancelled, tx, scope); ack.Valid() {
		t.Fatal("cancelled borrowed read produced evidence", err)
	} else if _, ok := errors.AsType[identity.CancelledError](err); !ok {
		t.Fatal("borrowed cancellation lost its redacted distinction", err)
	}
	cache.digest = [32]byte{0x63}
	if ack, err := completion.ReadUserAnonymizeSessionCacheCompletion(ctx, tx, scope); ack.Valid() {
		t.Fatal("projection drift produced evidence", err)
	} else if _, ok := errors.AsType[identity.ConflictError](err); !ok {
		t.Fatal("projection drift lost its redacted distinction", err)
	}
	cache.digest = invalidator.projection
	drifting := &borrowedSessionCacheProjectionDriftTx{Tx: tx, afterRead: func() { cache.digest = [32]byte{0x63} }}
	if ack, err := completion.ReadUserAnonymizeSessionCacheCompletion(ctx, drifting, scope); ack.Valid() {
		t.Fatal("projection drift during the primary read produced evidence", err)
	} else if _, ok := errors.AsType[identity.ConflictError](err); !ok {
		t.Fatal("borrowed reader omitted its post-read projection check", err)
	}
	var stillOpen int
	if err := tx.QueryRow(ctx, `SELECT 1`).Scan(&stillOpen); err != nil || stillOpen != 1 || len(cache.ids) != 0 {
		t.Fatal("borrowed read closed the owner's transaction or performed cache I/O", err)
	}
}

type borrowedSessionCacheProjectionDriftTx struct {
	pgx.Tx
	afterRead func()
}

func (tx *borrowedSessionCacheProjectionDriftTx) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	return borrowedSessionCacheProjectionDriftRow{Row: tx.Tx.QueryRow(ctx, sql, args...), afterRead: tx.afterRead}
}

type borrowedSessionCacheProjectionDriftRow struct {
	pgx.Row
	afterRead func()
}

func (row borrowedSessionCacheProjectionDriftRow) Scan(dest ...any) error {
	err := row.Row.Scan(dest...)
	row.afterRead()
	return err
}
