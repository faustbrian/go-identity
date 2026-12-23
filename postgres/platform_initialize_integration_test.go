//go:build integration

package postgres

import (
	"errors"
	"sync"
	"testing"

	authorization "github.com/faustbrian/go-authorization/v5"
	identity "github.com/faustbrian/go-identity"
)

func platformInitRequest(t *testing.T, operator, key string) PlatformCatalogInitializeRequest {
	t.Helper()
	return PlatformCatalogInitializeRequest{IdempotencyKey: platformKey(t, key), Operator: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: authorization.SubjectID(operator)}, Administrator: "root"}
}

// administratorState is the first administrator's user row and assignment,
// which initialize must leave untouched.
func (f *platformStatementFixture) administratorState(t *testing.T) string {
	t.Helper()
	var state string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT u.version::text||'/'||u.authority_version::text||'/'||u.status||'/'||(SELECT count(*) FROM identity.user_role_assignments a WHERE a.tenant_id=u.tenant_id AND a.user_id=u.user_id)::text FROM identity.users u WHERE u.tenant_id='control-plane' AND u.user_id='root'`).Scan(&state); err != nil {
		t.Fatal(err)
	}
	return state
}

func TestPlatformCatalogInitializeSeedsOnceAndReplays(t *testing.T) {
	f := newPlatformFixture(t, false)
	before := f.administratorState(t)
	statements, role, _ := platformBuiltinCatalog()
	want, _ := platformCatalogDigest("deployment-a", 1, statements, []platformCatalogRole{role})
	snapshot, err := f.setup.InitializeCatalog(f.ctx, platformInitRequest(t, "deployer", "deploy-1"))
	if err != nil || snapshot.PolicyVersion != 1 || snapshot.Digest != want || snapshot.RoleCount != 1 || snapshot.StatementCount != len(platformBuiltinActions) {
		t.Fatal("initialize", snapshot, err)
	}
	if after := f.administratorState(t); after != before {
		t.Fatal("initialize changed the administrator", before, after)
	}
	if rev, err := f.catalog.CurrentRevision(f.ctx); err != nil || rev != 1 {
		t.Fatal("catalog not usable after initialize", rev, err)
	}
	// A later catalog change does not alter the replayed snapshot.
	if _, err := f.create(t, "root", "after-init", "invoice.read"); err != nil {
		t.Fatal(err)
	}
	if again, err := f.setup.InitializeCatalog(f.ctx, platformInitRequest(t, "deployer", "deploy-1")); err != nil || again != snapshot {
		t.Fatal("repeat did not replay the original snapshot", again, err)
	}
	if _, err := f.setup.InitializeCatalog(f.ctx, platformInitRequest(t, "deployer", "deploy-2")); !errors.As(err, new(identity.ConflictError)) {
		t.Fatal("second seeding with a new key admitted", err)
	}
	var audits int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM public.identity_test_audits a JOIN identity.platform_policy_versions v ON v.command_id=a.command_id WHERE v.policy_version=1`).Scan(&audits); err != nil || audits != 1 {
		t.Fatal("initialize not audited once", audits, err)
	}
	user := platformInitRequest(t, "deployer", "deploy-3")
	user.Operator = platformActor("root")
	if _, err := f.setup.InitializeCatalog(f.ctx, user); !errors.As(err, new(identity.InvalidInputError)) {
		t.Fatal("user operator admitted", err)
	}
	fresh := newPlatformFixture(t, false)
	for _, admin := range []identity.UserID{"nobody", "suspended"} {
		request := platformInitRequest(t, "deployer", "deploy-"+string(admin))
		request.Administrator = admin
		if _, err := fresh.setup.InitializeCatalog(fresh.ctx, request); !errors.As(err, new(identity.InvalidInputError)) {
			t.Fatal("initialize for a missing or inactive administrator", admin, err)
		}
	}
	if _, err := fresh.catalog.CurrentRevision(fresh.ctx); !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("refused initialize seeded the catalog", err)
	}
}

// TestPlatformCatalogInitializeRecoversWithANewKey fails one attempt inside
// its Work; that key replays the failure, and a new key seeds the catalog.
func TestPlatformCatalogInitializeRecoversWithANewKey(t *testing.T) {
	f := newPlatformFixture(t, false)
	if _, err := f.pool.Raw().Exec(f.ctx, `CREATE FUNCTION public.platform_test_outage() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'injected outage'; END $$;
CREATE TRIGGER platform_test_outage BEFORE INSERT ON identity.platform_authorities FOR EACH ROW EXECUTE FUNCTION public.platform_test_outage();`); err != nil {
		t.Fatal(err)
	}
	for attempt := range 2 {
		if _, err := f.setup.InitializeCatalog(f.ctx, platformInitRequest(t, "deployer", "failed")); !errors.As(err, new(identity.UnavailableError)) {
			t.Fatalf("attempt %d: in-Work outage reported as %T %v", attempt, err, err)
		}
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `DROP TRIGGER platform_test_outage ON identity.platform_authorities`); err != nil {
		t.Fatal(err)
	}
	if snapshot, err := f.setup.InitializeCatalog(f.ctx, platformInitRequest(t, "deployer", "retry")); err != nil || snapshot.PolicyVersion != 1 {
		t.Fatal("new key after a failed attempt", snapshot, err)
	}
}

func TestPlatformCatalogInitializeRefusesAnExistingCatalog(t *testing.T) {
	f := newPlatformFixture(t, true)
	for attempt := range 2 {
		if _, err := f.setup.InitializeCatalog(f.ctx, platformInitRequest(t, "deployer", "existing")); !errors.As(err, new(identity.ConflictError)) {
			t.Fatal("initialize over an existing catalog", attempt, err)
		}
	}
	if f.versions(t) != 1 {
		t.Fatal("refused initialize wrote", f.versions(t))
	}
}

func TestPlatformCatalogInitializeConcurrentCallsSeedOnce(t *testing.T) {
	f := newPlatformFixture(t, false)
	var wg sync.WaitGroup
	snapshots := make([]PlatformCatalogSnapshot, 2)
	errs := make([]error, 2)
	for i := range errs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			snapshots[i], errs[i] = f.setup.InitializeCatalog(f.ctx, platformInitRequest(t, "deployer", "concurrent-"+string(rune('a'+i))))
		}()
	}
	wg.Wait()
	seeded := 0
	for i, err := range errs {
		switch {
		case err == nil && snapshots[i].PolicyVersion == 1:
			seeded++
		case errors.As(err, new(identity.ConflictError)):
		default:
			t.Fatal("concurrent initialize", i, snapshots[i], err)
		}
	}
	if seeded != 1 || f.versions(t) != 1 {
		t.Fatal("concurrent initialize did not seed exactly once", seeded, errs, f.versions(t))
	}
}
