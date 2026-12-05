//go:build integration

package postgres

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

type testAnonymizationCacheProjection struct {
	digest [32]byte
	effect func(context.Context, identity.TenantID, string) error
}

func (c testAnonymizationCacheProjection) LifecycleProjectionDigest() ([32]byte, error) {
	return c.digest, nil
}

func (c testAnonymizationCacheProjection) Invalidate(ctx context.Context, tenant identity.TenantID, id string) error {
	return c.effect(ctx, tenant, id)
}

func TestAnonymizedSessionCacheInvalidationCommitsOnlyConfirmedPrefix(t *testing.T) {
	ctx, pool, _ := anonymousSessionDatabase(t)
	installDisposedSessionRecoveryHistory(t, ctx, pool)
	const tenant, subject = "cache-progress-tenant", "target"
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version)
 VALUES('cache-progress-tenant','target','active',1),('cache-progress-tenant','neighbor','active',1);
 INSERT INTO session_store.session_issuances(tenant_id,command_id,purpose,user_id,session_id,family_id,binding_digest,record_digest)
 SELECT 'cache-progress-tenant',substring(sha256(convert_to(id,'UTF8')) for 16),'identity.session.issue',owner,id,id||'-family',
 sha256(convert_to(id,'UTF8')),sha256(convert_to(id,'UTF8'))
 FROM (VALUES ('target','session-aa'),('target','session-ab'),('target','session-ac'),('neighbor','session-bb')) candidates(owner,id)`); err != nil {
		t.Fatal("seed retained native issuance evidence; no live session payload is required", err)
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
		t.Fatal("seed the exact separate cache consumer", err)
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=legal_hold_version+1,privacy_epoch=privacy_epoch+1
 WHERE tenant_id=$1 AND user_id='target'`, tenant); err != nil {
		t.Fatal("place the disposable account's current hold", err)
	}
	applySessionCompletionFixtureMigrations(t, ctx, pool, []migrations.Source{
		UserAnonymizeCacheTargetMigrationSource{Schema: "session_store", Version: 184},
		UserAnonymizeCacheInvalidationMigrationSource{Schema: "session_store", Version: 185},
	})
	scope := kernel.UserAnonymizeCascadeScope{TenantID: tenant, UserID: subject, CascadeID: cascade, Generation: 1}
	config := Config{Schema: "session_store", MaximumDuration: 4 * time.Second}
	var calls []string
	var failure string
	cacheEffect := func(call context.Context, tnt identity.TenantID, id string) error {
		if tnt != tenant {
			t.Error("external projection received a foreign tenant")
			return errors.New("test cache target scope mismatch")
		}
		// A separate primary operation can obtain the same owner lock immediately.
		// It would fail if the worker had retained its transaction across cache I/O.
		var user string
		if err := pool.Raw().QueryRow(call, `SELECT user_id FROM identity.users WHERE tenant_id=$1 AND user_id=$2 FOR UPDATE NOWAIT`, tenant, subject).Scan(&user); err != nil || user != subject {
			t.Error("the owner lock must be released before external invalidation", err)
			return errors.New("test cache effect cannot run under the primary lock")
		}
		calls = append(calls, id)
		if id == failure {
			return errors.New("test unconfirmed cache outcome")
		}
		return nil
	}
	newWorker := func(projection [32]byte) *AnonymizedSessionCacheInvalidator {
		t.Helper()
		worker, err := NewAnonymizedSessionCacheInvalidator(pool, config, contract, 7, testAnonymizationCacheProjection{digest: projection, effect: cacheEffect})
		if err != nil {
			t.Fatal(err)
		}
		return worker
	}
	projection := [32]byte{0x62}
	worker := newWorker(projection)
	failure = "session-aa"
	if got, err := worker.Invalidate(ctx, scope, 3); err == nil || got != (SessionCacheInvalidationProgress{}) || !slices.Equal(calls, []string{"session-aa"}) {
		t.Fatal("unknown first outcome must neither persist a cursor nor skip the target", err)
	}
	if got, err := worker.Status(ctx, scope); err != nil || got != (SessionCacheInvalidationProgress{}) {
		t.Fatal("first unknown outcome left durable progress", err)
	}
	calls = nil
	failure = "session-ab"
	first := SessionCacheInvalidationProgress{Revision: 1, Confirmed: 1}
	if got, err := worker.Invalidate(ctx, scope, 3); err == nil || got != first || !slices.Equal(calls, []string{"session-aa", "session-ab"}) {
		t.Fatal("persist only the confirmed prefix and stop before the next target", err)
	}
	calls = nil
	failure = ""
	if got, err := newWorker([32]byte{0x63}).Invalidate(ctx, scope, 3); err == nil || got != (SessionCacheInvalidationProgress{}) || len(calls) != 0 {
		t.Fatal("a replacement projection cannot resume the original cursor", err)
	}
	restarted := newWorker(projection)
	if got, err := restarted.Status(ctx, scope); err != nil || got != first {
		t.Fatal("restart must read only the retained confirmed prefix", err)
	}
	done := SessionCacheInvalidationProgress{Revision: 2, Confirmed: 3, Exhausted: true}
	if got, err := restarted.Invalidate(ctx, scope, 3); err != nil || got != done || !slices.Equal(calls, []string{"session-ab", "session-ac"}) {
		t.Fatal("retry must start at the unconfirmed target and reach exactly the final page", err)
	}
	calls = nil
	if got, err := restarted.Invalidate(ctx, scope, 3); err != nil || got != done || len(calls) != 0 {
		t.Fatal("the exhausted generation must not repeat confirmed effects", err)
	}
	wrong := scope
	wrong.Generation++
	if got, err := restarted.Invalidate(ctx, wrong, 1); err == nil || got != (SessionCacheInvalidationProgress{}) || len(calls) != 0 {
		t.Fatal("foreign generation reached the external projection", err)
	}
	var held, pending bool
	if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT legal_hold FROM identity.users WHERE tenant_id=$1 AND user_id=$2),
 (SELECT state='pending' FROM identity.user_anonymize_cascades WHERE tenant_id=$1 AND cascade_id=$3)`, tenant, subject, string(cascade)).Scan(&held, &pending); err != nil || !held || !pending {
		t.Fatal("cache invalidation must preserve the current hold and pending owner cascade", err)
	}
	t.Run("concurrent deliveries commit one cursor", func(t *testing.T) {
		other, err := identity.NewCascadeID()
		if err != nil {
			t.Fatal(err)
		}
		const neighbor = "neighbor"
		seedDisposedUpdateRecoveryAdmission(t, ctx, pool, tenant, neighbor, other)
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.user_anonymize_consumers
 (tenant_id,cascade_id,generation,ordinal,consumer_id,contract_version,contract_fingerprint)
 VALUES($1,$2,1,1,'identity/session/valkey',1,$3)`, tenant, string(other), contract.Fingerprint[:]); err != nil {
			t.Fatal("seed a separate pending cache generation", err)
		}
		arrived, confirm := make(chan struct{}, 2), make(chan struct{})
		concurrent, err := NewAnonymizedSessionCacheInvalidator(pool, config, contract, 7, testAnonymizationCacheProjection{
			digest: projection, effect: func(call context.Context, selected identity.TenantID, id string) error {
				if selected != tenant || id != "session-bb" {
					return errors.New("test unexpected concurrent target")
				}
				arrived <- struct{}{}
				select {
				case <-confirm:
					return nil
				case <-call.Done():
					return call.Err()
				}
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		target := kernel.UserAnonymizeCascadeScope{TenantID: tenant, UserID: neighbor, CascadeID: other, Generation: 1}
		type outcome struct {
			progress SessionCacheInvalidationProgress
			err      error
		}
		results := make(chan outcome, 2)
		for range 2 {
			go func() {
				progress, err := concurrent.Invalidate(ctx, target, 1)
				results <- outcome{progress, err}
			}()
		}
		gate, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		for range 2 {
			select {
			case <-arrived:
			case <-gate.Done():
				close(confirm)
				<-results
				<-results
				t.Fatal("both callers must reach the effect before either can save progress")
			}
		}
		close(confirm)
		want := SessionCacheInvalidationProgress{Revision: 1, Confirmed: 1, Exhausted: true}
		var wins, conflicts int
		for range 2 {
			got := <-results
			if got.err == nil && got.progress == want {
				wins++
			} else if _, ok := errors.AsType[identity.ConflictError](got.err); ok && got.progress == (SessionCacheInvalidationProgress{}) {
				conflicts++
			}
		}
		if got, err := concurrent.Status(ctx, target); err != nil || got != want || wins != 1 || conflicts != 1 {
			t.Fatal("only the exact compare-and-set winner may report or persist progress", err, wins, conflicts)
		}
	})
}
