//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	identity "github.com/faustbrian/go-identity"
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

// A ctx cancelled inside one organization's drive stops the page with Next
// strictly before that organization, never past it; the next page resumes at
// it and finishes it.
func TestOrganizationArchiveSweepStopsBeforeInterruptedOrganization(t *testing.T) {
	x := setupOrganizationArchive(t)
	pair := []organization.ID{x.createOrganization(t, "cancel-one"), x.createOrganization(t, "cancel-two")}
	slices.Sort(pair)
	first, interrupted := pair[0], pair[1]
	var keys []apikey.Record
	for i, id := range pair {
		x.allowed.Store(string(id), true)
		keys = append(keys, x.issueFor(t, id, "cancel-key-"+string(rune('a'+i))))
		x.setStateFor(t, id, "archived")
	}
	ctx, cancel := context.WithCancel(x.native.ctx)
	defer cancel()
	hook := func(id string) {
		if id == string(interrupted) {
			cancel()
		}
	}
	x.observe.Store(&hook)
	sweep, err := x.revoker.ReconcileOrganizationArchives(ctx, "", 16)
	x.observe.Store(nil)
	if !errors.Is(err, context.Canceled) || sweep.Next != apikey.OrganizationID(first) || len(sweep.Failed) != 0 {
		t.Fatalf("interrupted page: %+v err=%v, want Next %q", sweep, err, first)
	}
	assertStoredKeyState(t, x.native.ctx, x.native.pool, baselineTenant, keys[0].ID, apikey.KeyRevoked, keys[0].Version+1, keys[0].AuthorityVersion+1)
	assertStoredKeyState(t, x.native.ctx, x.native.pool, baselineTenant, keys[1].ID, apikey.KeyActive, keys[1].Version, keys[1].AuthorityVersion)
	resumed, err := x.revoker.ReconcileOrganizationArchives(x.native.ctx, sweep.Next, 16)
	if err != nil || resumed.Next != "" || resumed.Revoked != 1 {
		t.Fatalf("resumed page: %+v err=%v", resumed, err)
	}
	assertStoredKeyState(t, x.native.ctx, x.native.pool, baselineTenant, keys[1].ID, apikey.KeyRevoked, keys[1].Version+1, keys[1].AuthorityVersion+1)
}

// An organization whose row is gone has nothing to retire: the drive returns
// at once and writes no checkpoint or event.
func TestOrganizationArchiveSkipsMissingOrganization(t *testing.T) {
	x := setupOrganizationArchive(t)
	subject, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	gone := apikey.OrganizationID(subject)
	before := archiveLifecycleCount(t, x)
	if n, err := x.revoker.RevokeOrganization(x.native.ctx, baselineTenant, gone); err != nil || n != 0 {
		t.Fatal("missing organization was not skipped", n, err)
	}
	var checkpoints int
	if err := x.native.pool.Raw().QueryRow(x.native.ctx, `SELECT count(*) FROM identity_api_keys.organization_archive_checkpoints WHERE tenant_id=$1 AND organization_id=$2`, baselineTenant, string(gone)).Scan(&checkpoints); err != nil || checkpoints != 0 {
		t.Fatal("missing organization wrote a checkpoint", checkpoints, err)
	}
	if after := archiveLifecycleCount(t, x); after != before {
		t.Fatalf("missing organization committed %d batches", after-before)
	}
}

// A key under a configuration the revoker does not decode (a leftover
// profile) is never read: the drive completes around it and leaves its row
// byte-identical.
func TestOrganizationArchiveIgnoresUndecodableConfiguration(t *testing.T) {
	x := setupOrganizationArchive(t)
	key := x.issue(t, "decodable")
	const leftover, leftoverKey = "leftover-profile", "01ARZ3NDEKTSV4RRFFQ69G5FAX"
	if _, err := x.native.pool.Raw().Exec(x.native.ctx, `INSERT INTO identity_api_keys.configurations(tenant_id,configuration_id,configuration_digest,authority_version,enabled) SELECT tenant_id,$3,configuration_digest,1,true FROM identity_api_keys.configurations WHERE tenant_id=$1 AND configuration_id=$2`, baselineTenant, string(key.ConfigurationID), leftover); err != nil {
		t.Fatal(err)
	}
	if _, err := x.native.pool.Raw().Exec(x.native.ctx, `INSERT INTO identity_api_keys.keys SELECT (jsonb_populate_record(k, jsonb_build_object('configuration_id',$3::text,'key_id',$4::text,'record','\x00ff'))).* FROM identity_api_keys.keys k WHERE tenant_id=$1 AND key_id=$2`, baselineTenant, string(key.ID), leftover, leftoverKey); err != nil {
		t.Fatal("leftover key", err)
	}
	x.setState(t, "archived")
	if n, err := x.revoker.RevokeOrganization(x.native.ctx, baselineTenant, apikey.OrganizationID(x.id)); err != nil || n != 1 {
		t.Fatal("drive did not complete around the leftover key", n, err)
	}
	assertStoredKeyState(t, x.native.ctx, x.native.pool, baselineTenant, key.ID, apikey.KeyRevoked, key.Version+1, key.AuthorityVersion+1)
	var record []byte
	if err := x.native.pool.Raw().QueryRow(x.native.ctx, `SELECT record FROM identity_api_keys.keys WHERE tenant_id=$1 AND configuration_id=$2 AND key_id=$3`, baselineTenant, leftover, leftoverKey).Scan(&record); err != nil || string(record) != "\x00\xff" {
		t.Fatal("leftover key was touched", record, err)
	}
}

// Persistent conflicts stop the drive after the cap with ConflictError instead
// of spinning; once the contention ends, a retry finishes.
func TestOrganizationArchiveConflictCapThenRetry(t *testing.T) {
	x := setupOrganizationArchive(t)
	key := x.issue(t, "contended")
	x.setState(t, "archived")
	// Every tombstone write matches no row, as if another writer changed it.
	if _, err := x.native.pool.Raw().Exec(x.native.ctx, `CREATE FUNCTION identity_api_keys.archive_contend() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NULL; END $$; CREATE TRIGGER archive_contend BEFORE UPDATE ON identity_api_keys.keys FOR EACH ROW EXECUTE FUNCTION identity_api_keys.archive_contend()`); err != nil {
		t.Fatal(err)
	}
	if _, err := x.revoker.RevokeOrganization(x.native.ctx, baselineTenant, apikey.OrganizationID(x.id)); !errors.As(err, &identity.ConflictError{}) {
		t.Fatal("persistent conflicts did not return ConflictError", err)
	}
	assertStoredKeyState(t, x.native.ctx, x.native.pool, baselineTenant, key.ID, apikey.KeyActive, key.Version, key.AuthorityVersion)
	if _, err := x.native.pool.Raw().Exec(x.native.ctx, `DROP TRIGGER archive_contend ON identity_api_keys.keys; DROP FUNCTION identity_api_keys.archive_contend()`); err != nil {
		t.Fatal(err)
	}
	if n, err := x.revoker.RevokeOrganization(x.native.ctx, baselineTenant, apikey.OrganizationID(x.id)); err != nil || n != 1 {
		t.Fatal("retry after contention", n, err)
	}
	assertStoredKeyState(t, x.native.ctx, x.native.pool, baselineTenant, key.ID, apikey.KeyRevoked, key.Version+1, key.AuthorityVersion+1)
}
