//go:build integration

package postgres_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/faustbrian/go-identity/apikey"
	organization "github.com/faustbrian/go-organization"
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
	sweep, err := x.revoker.ReconcileOrganizationArchives(x.native.ctx, "", 16)
	if err != nil || sweep.Next != "" || sweep.Revoked != 1 || len(sweep.Failed) != 0 {
		t.Fatalf("recovery sweep: %+v err=%v", sweep, err)
	}
	for _, key := range keys {
		assertStoredKeyState(t, x.native.ctx, x.native.pool, baselineTenant, key.ID, apikey.KeyRevoked, key.Version+1, key.AuthorityVersion+1)
	}
	assertStoredKeyState(t, x.native.ctx, x.native.pool, baselineTenant, userKey.ID, apikey.KeyActive, userKey.Version, userKey.AuthorityVersion)
	before := archiveLifecycleCount(t, x)
	if sweep, err := x.revoker.ReconcileOrganizationArchives(x.native.ctx, "", 16); err != nil || sweep.Next != "" || sweep.Revoked != 0 {
		t.Fatalf("second sweep: %+v err=%v", sweep, err)
	}
	if after := archiveLifecycleCount(t, x); after != before {
		t.Fatalf("second sweep committed %d batches", after-before)
	}
}

// A forbidden organization ordered before a healthy archived one never wedges
// the sweep: the page continues, the healthy one completes, the failure is
// listed and joined into the error, and the cursor moves past the page. Once
// authority returns, the listed organization finishes on its own. A
// never-archived organization costs no batch, event or checkpoint.
func TestOrganizationArchiveSweepContinuesPastFailure(t *testing.T) {
	x := setupOrganizationArchive(t)
	ids := []organization.ID{x.createOrganization(t, "sweep-one"), x.createOrganization(t, "sweep-two"), x.createOrganization(t, "sweep-active")}
	active := ids[2]
	pair := []organization.ID{ids[0], ids[1]}
	slices.Sort(pair)
	forbidden, healthy := pair[0], pair[1]
	x.allowed.Store(string(healthy), true)
	x.allowed.Store(string(active), true)
	blocked := []apikey.Record{x.issueFor(t, forbidden, "forbidden-a"), x.issueFor(t, forbidden, "forbidden-b")}
	finished := []apikey.Record{x.issueFor(t, healthy, "healthy-a"), x.issueFor(t, healthy, "healthy-b")}
	untouched := x.issueFor(t, active, "active-a")
	x.setStateFor(t, forbidden, "archived")
	x.setStateFor(t, healthy, "archived")
	sweep, err := x.revoker.ReconcileOrganizationArchives(x.native.ctx, "", 16)
	if err == nil || len(sweep.Failed) != 1 || sweep.Failed[0].OrganizationID != apikey.OrganizationID(forbidden) || !errors.Is(err, sweep.Failed[0].Err) {
		t.Fatalf("sweep did not report exactly the forbidden organization: %+v err=%v", sweep, err)
	}
	if sweep.Next != "" || sweep.Revoked != uint64(len(finished)) {
		t.Fatalf("sweep did not finish its page: %+v", sweep)
	}
	for _, key := range finished {
		assertStoredKeyState(t, x.native.ctx, x.native.pool, baselineTenant, key.ID, apikey.KeyRevoked, key.Version+1, key.AuthorityVersion+1)
	}
	for _, key := range blocked {
		assertStoredKeyState(t, x.native.ctx, x.native.pool, baselineTenant, key.ID, apikey.KeyActive, key.Version, key.AuthorityVersion)
	}
	assertStoredKeyState(t, x.native.ctx, x.native.pool, baselineTenant, untouched.ID, apikey.KeyActive, untouched.Version, untouched.AuthorityVersion)
	var checkpoints int
	if err := x.native.pool.Raw().QueryRow(x.native.ctx, `SELECT count(*) FROM identity_api_keys.organization_archive_checkpoints WHERE tenant_id=$1 AND organization_id=$2`, baselineTenant, string(active)).Scan(&checkpoints); err != nil || checkpoints != 0 {
		t.Fatal("never-archived organization wrote a checkpoint", checkpoints, err)
	}
	before := archiveLifecycleCount(t, x)
	x.allowed.Store(string(forbidden), true)
	if n, err := x.revoker.RevokeOrganization(x.native.ctx, baselineTenant, apikey.OrganizationID(forbidden)); err != nil || n != uint64(len(blocked)) {
		t.Fatal("listed organization did not finish once authority returned", n, err)
	}
	for _, key := range blocked {
		assertStoredKeyState(t, x.native.ctx, x.native.pool, baselineTenant, key.ID, apikey.KeyRevoked, key.Version+1, key.AuthorityVersion+1)
	}
	if after := archiveLifecycleCount(t, x); after != before+1 {
		t.Fatalf("retry committed %d batches, want 1", after-before)
	}
}

// With limit 1 the sweep returns one organization per page and a cursor until
// a short page, and the pages together finish every archived organization.
func TestOrganizationArchiveSweepPagesPastLimit(t *testing.T) {
	x := setupOrganizationArchive(t)
	var keys []apikey.Record
	for _, slug := range []string{"page-one", "page-two", "page-three"} {
		id := x.createOrganization(t, slug)
		x.allowed.Store(string(id), true)
		keys = append(keys, x.issueFor(t, id, slug+"-key"))
		x.setStateFor(t, id, "archived")
	}
	var cursor apikey.OrganizationID
	var pages int
	var revoked uint64
	for {
		sweep, err := x.revoker.ReconcileOrganizationArchives(x.native.ctx, cursor, 1)
		if err != nil || len(sweep.Failed) != 0 {
			t.Fatalf("page %d: %+v err=%v", pages, sweep, err)
		}
		pages++
		revoked += sweep.Revoked
		if sweep.Next == "" {
			break
		}
		if sweep.Next <= cursor {
			t.Fatalf("cursor did not advance: %q after %q", sweep.Next, cursor)
		}
		cursor = sweep.Next
	}
	if pages != 4 || revoked != uint64(len(keys)) {
		t.Fatalf("paged sweep: pages=%d revoked=%d", pages, revoked)
	}
	for _, key := range keys {
		assertStoredKeyState(t, x.native.ctx, x.native.pool, baselineTenant, key.ID, apikey.KeyRevoked, key.Version+1, key.AuthorityVersion+1)
	}
	if _, err := x.revoker.ReconcileOrganizationArchives(x.native.ctx, "", 257); !errors.Is(err, apikey.ErrInvalid) {
		t.Fatal("oversized page accepted", err)
	}
}
