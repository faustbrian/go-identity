//go:build integration

package postgres_test

import (
	"testing"

	"github.com/faustbrian/go-identity/apikey"
)

// The best-effort observer drains an archived organization's keys to
// completion in one call, and repeating it revokes nothing more.
func TestOrganizationArchiveObserverDrainsToCompletion(t *testing.T) {
	x := setupOrganizationArchive(t)
	keys := []apikey.Record{x.issue(t, "one"), x.issue(t, "two"), x.issue(t, "three")}
	x.setState(t, "archived")
	if err := x.revoker.OrganizationRetired(x.native.ctx, baselineTenant, x.id); err != nil {
		t.Fatal("observer drain", err)
	}
	for _, key := range keys {
		assertStoredKeyState(t, x.native.ctx, x.native.pool, baselineTenant, key.ID, apikey.KeyRevoked, key.Version+1, key.AuthorityVersion+1)
	}
	before := archiveLifecycleCount(t, x)
	if err := x.revoker.OrganizationRetired(x.native.ctx, baselineTenant, x.id); err != nil {
		t.Fatal("repeated observer drain", err)
	}
	if after := archiveLifecycleCount(t, x); after != before {
		t.Fatalf("repeated drain committed %d more batches", after-before)
	}
	if err := x.revoker.OrganizationRetired(x.native.ctx, "other-tenant", x.id); err != nil {
		t.Fatal("foreign-tenant notification was not ignored", err)
	}
}

// A run interrupted after its first batch (a crash after the archive
// committed) is finished by the recovery sweep, which resumes from the stored
// checkpoint; a second sweep finds nothing left.
func TestOrganizationArchiveReconcileFinishesInterruptedRun(t *testing.T) {
	x := setupOrganizationArchive(t)
	keys := []apikey.Record{x.issue(t, "a"), x.issue(t, "b"), x.issue(t, "c")}
	userKey := metadataIssue(t, x.native, x.primary, x.native.caller, "org-archive-sweep-creator")
	x.setState(t, "archived")
	if out, err := x.revoke(t, commandID(t), 0); err != nil || out.Revoked != 2 {
		t.Fatal("interrupted first batch", err)
	}
	cursor, revoked, err := x.revoker.ReconcileOrganizationArchives(x.native.ctx, "", 16)
	if err != nil || cursor != "" || revoked != 1 {
		t.Fatalf("recovery sweep: cursor=%q revoked=%d err=%v", cursor, revoked, err)
	}
	for _, key := range keys {
		assertStoredKeyState(t, x.native.ctx, x.native.pool, baselineTenant, key.ID, apikey.KeyRevoked, key.Version+1, key.AuthorityVersion+1)
	}
	assertStoredKeyState(t, x.native.ctx, x.native.pool, baselineTenant, userKey.ID, apikey.KeyActive, userKey.Version, userKey.AuthorityVersion)
	before := archiveLifecycleCount(t, x)
	if cursor, revoked, err := x.revoker.ReconcileOrganizationArchives(x.native.ctx, "", 16); err != nil || cursor != "" || revoked != 0 {
		t.Fatalf("second sweep: cursor=%q revoked=%d err=%v", cursor, revoked, err)
	}
	if after := archiveLifecycleCount(t, x); after != before {
		t.Fatalf("second sweep committed %d batches", after-before)
	}
}
