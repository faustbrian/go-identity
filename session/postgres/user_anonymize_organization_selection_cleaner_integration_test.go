//go:build integration

package postgres

import (
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestAnonymizedOrganizationSelectionCleanerReadinessAndHeldAdmission(t *testing.T) {
	ctx, pool, _ := anonymizedSessionPayloadDatabase(t)
	installDisposedSessionRecoveryHistory(t, ctx, pool)
	const tenant, subject = "selection-cleanup-tenant", "target"
	storeAnonymizedSessionPayload(t, ctx, pool, tenant, subject, "selection-cleanup-live-session", "active")
	cascade, err := identity.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	seedDisposedUpdateRecoveryAdmission(t, ctx, pool, tenant, subject, cascade)
	var fingerprint [32]byte
	for i := range fingerprint {
		fingerprint[i] = 0x41
	}
	worker, err := NewAnonymizedSessionOrganizationSelectionCleaner(pool, Config{Schema: "session_store", MaximumDuration: 2 * time.Second}, kernel.StatusConsumerContract{Version: 1, Fingerprint: fingerprint}, 7)
	if err != nil {
		t.Fatal(err)
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: tenant, UserID: subject, CascadeID: cascade, Generation: 1}
	if err := worker.CheckReady(ctx); err == nil {
		t.Fatal("worker was ready without organization-selection storage")
	}
	if got, err := worker.Sweep(ctx, scope, 1); err == nil || got != (OrganizationSelectionSnapshotSweepResult{}) {
		t.Fatal("unheld subject silently drained without selected storage", err)
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=legal_hold_version+1,privacy_epoch=privacy_epoch+1 WHERE tenant_id=$1 AND user_id=$2`, tenant, subject); err != nil {
		t.Fatal(err)
	}
	if held, err := worker.Sweep(ctx, scope, 1); err != nil || held != (OrganizationSelectionSnapshotSweepResult{State: OrganizationSelectionSnapshotsRetainedUnderHold}) {
		t.Fatal("held subject reached organization-selection storage", held, err)
	}
	for _, source := range []migrations.Source{
		OrganizationSelectionMigrationSource{Schema: "session_store", Version: 1},
		UserAnonymizeOrganizationSelectionDispositionMigrationSource{Schema: "session_store", Version: 2, ValidationVersion: 3},
		UserAnonymizeOrganizationSelectionSubjectMigrationSource{Schema: "session_store", Version: 4},
	} {
		steps, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range steps {
			if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("install selected organization-selection history", err)
			}
		}
	}
	if err := worker.CheckReady(ctx); err != nil {
		t.Fatal("worker rejected the exact installed index and pair constraint", err)
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id=$1 AND user_id=$2`, tenant, subject); err != nil {
		t.Fatal(err)
	}
	foreign := scope
	foreign.UserID = "other"
	if got, err := worker.Sweep(ctx, foreign, 1); err == nil || got != (OrganizationSelectionSnapshotSweepResult{}) {
		t.Fatal("unadmitted subject reached the worker", err)
	}
	if got, err := worker.Sweep(ctx, scope, 1); err != nil || got != (OrganizationSelectionSnapshotSweepResult{State: OrganizationSelectionSnapshotsDrained}) {
		t.Fatal("released empty subject did not drain without acknowledgement", got, err)
	}
}
