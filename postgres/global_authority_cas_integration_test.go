//go:build integration

package postgres

import (
	"context"
	"errors"
	"math"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestGlobalAuthorityCASIsExactAndTransactional(t *testing.T) {
	ctx, pool, repo := newAccountAuthorityStore(t)
	if _, err := pool.Raw().Exec(ctx, directoryAuthoritySchemaSQL+`
INSERT INTO identity.global_authorities(authority_id,version) VALUES('deployment-a',9223372036854775807),('deployment-b',1);
INSERT INTO identity.tenant_authorities(tenant_id,version,enabled) VALUES('tenant-a',1,true),('tenant-b',2,true);`); err != nil {
		t.Fatal("install directory authority fixture", err)
	}
	observe := func(deployment string, tenant identity.TenantID, globalVersion, tenantVersion uint64) {
		t.Helper()
		r, err := repo.GetDirectoryAuthority(ctx, DirectoryAuthorityQuery{GlobalAuthorityID: deployment, TenantID: tenant})
		if err != nil || r.GlobalVersion != globalVersion || r.TenantVersion != tenantVersion || !r.Enabled {
			t.Fatalf("primary did not observe the expected deployment and tenant epochs: %v", err)
		}
	}
	primaryExec := func(ctx context.Context, sql string, args ...any) (int64, error) {
		result, err := pool.Raw().Exec(ctx, sql, args...)
		return result.RowsAffected(), err
	}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal("begin bounded CAS", err)
	}
	defer tx.Rollback(ctx)
	provisionalExec := func(ctx context.Context, sql string, args ...any) (int64, error) {
		result, err := tx.Exec(ctx, sql, args...)
		return result.RowsAffected(), err
	}
	if err := advanceDeploymentAuthorityVersion(ctx, provisionalExec, "deployment-a", math.MaxInt64); err != nil {
		t.Fatal("CAS crossing the signed-width boundary", err)
	}
	observe("deployment-a", "tenant-a", math.MaxInt64, 1)
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal("rollback provisional CAS", err)
	}
	observe("deployment-a", "tenant-a", math.MaxInt64, 1)

	start := make(chan struct{})
	results := make(chan error, 2)
	for range 2 {
		go func() {
			<-start
			results <- advanceDeploymentAuthorityVersion(ctx, primaryExec, "deployment-a", math.MaxInt64)
		}()
	}
	close(start)
	var success, conflict int
	for range 2 {
		err := <-results
		var stale identity.ConflictError
		switch {
		case err == nil:
			success++
		case errors.As(err, &stale):
			conflict++
		default:
			t.Fatal("unexpected concurrent CAS result", err)
		}
	}
	if success != 1 || conflict != 1 {
		t.Fatal("same starting epoch did not produce exactly one transition")
	}
	observe("deployment-a", "tenant-a", math.MaxInt64+1, 1)
	observe("deployment-a", "tenant-b", math.MaxInt64+1, 2)
	observe("deployment-b", "tenant-b", 1, 2)
	var stale identity.ConflictError
	if err := advanceDeploymentAuthorityVersion(ctx, primaryExec, "missing-deployment", 1); !errors.As(err, &stale) {
		t.Fatal("missing authority did not return the same conflict class as stale authority", err)
	}
	var missing bool
	if err := pool.Raw().QueryRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM identity.global_authorities WHERE authority_id='missing-deployment')`).Scan(&missing); err != nil || !missing {
		t.Fatal("CAS unexpectedly bootstrapped a new deployment authority", err)
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.global_authorities SET version=18446744073709551614 WHERE authority_id='deployment-b'`); err != nil {
		t.Fatal("install exhaustion fixture", err)
	}
	if err := advanceDeploymentAuthorityVersion(ctx, primaryExec, "deployment-b", math.MaxUint64-1); err != nil {
		t.Fatal("CAS rejected the last representable successor", err)
	}
	if err := advanceDeploymentAuthorityVersion(ctx, primaryExec, "deployment-b", math.MaxUint64); err == nil {
		t.Fatal("exhaustion did not fail closed")
	}
	observe("deployment-b", "tenant-a", math.MaxUint64, 1)
}
