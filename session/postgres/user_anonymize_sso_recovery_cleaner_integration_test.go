//go:build integration

package postgres

import (
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestAnonymizedSSORecoveryCleanerReadinessAndHeldAdmission(t *testing.T) {
	ctx, pool, _ := anonymizedSessionPayloadDatabase(t)
	installDisposedSessionRecoveryHistory(t, ctx, pool)
	const tenant, subject = "sso-recovery-cleanup-tenant", "target"
	storeAnonymizedSessionPayload(t, ctx, pool, tenant, subject, "sso-recovery-cleanup-ordinary-session", "active")
	cascade, err := identity.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	seedDisposedUpdateRecoveryAdmission(t, ctx, pool, tenant, subject, cascade)
	var fingerprint [32]byte
	for i := range fingerprint {
		fingerprint[i] = 0x41
	}
	worker, err := NewAnonymizedSSORecoverySessionCleaner(pool, Config{Schema: "session_store", MaximumDuration: 2 * time.Second}, kernel.StatusConsumerContract{Version: 1, Fingerprint: fingerprint}, 7)
	if err != nil {
		t.Fatal(err)
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: tenant, UserID: subject, CascadeID: cascade, Generation: 1}
	if err := worker.CheckReady(ctx); err == nil {
		t.Fatal("worker was ready without selected recovery-session storage")
	}
	if got, err := worker.Sweep(ctx, scope, 1); err == nil || got != (SSORecoverySessionSweepResult{}) {
		t.Fatal("unheld subject silently drained without selected storage", err)
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=legal_hold_version+1,privacy_epoch=privacy_epoch+1 WHERE tenant_id=$1 AND user_id=$2`, tenant, subject); err != nil {
		t.Fatal(err)
	}
	if held, err := worker.Sweep(ctx, scope, 1); err != nil || held != (SSORecoverySessionSweepResult{State: SSORecoverySessionsRetainedUnderHold}) {
		t.Fatal("held recipient reached native recovery-session history", held, err)
	}
	for _, source := range []migrations.Source{
		SSORecoverySessionMigrationSource{Schema: "session_store", Version: 1},
		UserAnonymizeSSORecoveryDispositionMigrationSource{Schema: "session_store", Version: 2, ValidationVersion: 3},
		UserAnonymizeSSORecoveryRecipientMigrationSource{Schema: "session_store", Version: 4},
	} {
		steps, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range steps {
			if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("install exact recovery-session disposition history", err)
			}
		}
	}
	if err := worker.CheckReady(ctx); err != nil {
		t.Fatal("worker rejected the exact native recipient index and pair constraint", err)
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id=$1 AND user_id=$2`, tenant, subject); err != nil {
		t.Fatal(err)
	}
	foreign := scope
	foreign.UserID = "other"
	if got, err := worker.Sweep(ctx, foreign, 1); err == nil || got != (SSORecoverySessionSweepResult{}) {
		t.Fatal("unadmitted recipient reached the worker", err)
	}
	if got, err := worker.Sweep(ctx, scope, 1); err != nil || got != (SSORecoverySessionSweepResult{State: SSORecoverySessionsDrained}) {
		t.Fatal("released empty recipient did not drain without acknowledgement", got, err)
	}
}
