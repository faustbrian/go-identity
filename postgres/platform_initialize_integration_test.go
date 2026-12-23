//go:build integration

package postgres

import (
	"errors"
	"sync"
	"testing"

	authorization "github.com/faustbrian/go-authorization/v5"
	identity "github.com/faustbrian/go-identity"
)

func platformOperator(id string) PlatformCatalogInitializeRequest {
	return PlatformCatalogInitializeRequest{Operator: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: authorization.SubjectID(id)}, Administrator: "root"}
}

func TestPlatformCatalogInitializeSeedsOnceAndReplays(t *testing.T) {
	f := newPlatformFixture(t, false)
	statements, role, _ := platformBuiltinCatalog()
	want, _ := platformCatalogDigest("deployment-a", 1, statements, []platformCatalogRole{role})
	snapshot, err := f.service.InitializeCatalog(f.ctx, platformOperator("deployer"))
	if err != nil || snapshot.PolicyVersion != 1 || snapshot.Digest != want || snapshot.RoleCount != 1 || snapshot.StatementCount != len(platformBuiltinActions) {
		t.Fatal("initialize", snapshot, err)
	}
	if rev, err := f.catalog.CurrentRevision(f.ctx); err != nil || rev != 1 {
		t.Fatal("catalog not usable after initialize", rev, err)
	}
	// A later catalog change does not alter the replayed snapshot.
	if _, err := f.create(t, "root", "after-init", "invoice.read"); err != nil {
		t.Fatal(err)
	}
	if again, err := f.service.InitializeCatalog(f.ctx, platformOperator("deployer")); err != nil || again != snapshot {
		t.Fatal("repeat did not replay the original snapshot", again, err)
	}
	// The original command belongs to its operator and administrator: anyone
	// else cannot observe or replay it.
	if _, err := f.service.InitializeCatalog(f.ctx, platformOperator("someone-else")); !errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("another operator's initialize admitted", err)
	}
	other := platformOperator("deployer")
	other.Administrator = "reader"
	if _, err := f.service.InitializeCatalog(f.ctx, other); !errors.As(err, new(identity.ForbiddenError)) && !errors.As(err, new(identity.ConflictError)) {
		t.Fatal("initialize for another administrator admitted", err)
	}
	var audits int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM public.identity_test_audits a JOIN identity.platform_policy_versions v ON v.command_id=a.command_id WHERE v.policy_version=1`).Scan(&audits); err != nil || audits != 1 {
		t.Fatal("initialize not audited once", audits, err)
	}
	if _, err := f.service.InitializeCatalog(f.ctx, PlatformCatalogInitializeRequest{Operator: platformActor("root"), Administrator: "root"}); !errors.As(err, new(identity.InvalidInputError)) {
		t.Fatal("user operator admitted", err)
	}
	fresh := newPlatformFixture(t, false)
	for _, admin := range []identity.UserID{"nobody", "suspended"} {
		request := platformOperator("deployer")
		request.Administrator = admin
		if _, err := fresh.service.InitializeCatalog(fresh.ctx, request); !errors.As(err, new(identity.InvalidInputError)) {
			t.Fatal("initialize for a missing or inactive administrator", admin, err)
		}
	}
	if _, err := fresh.catalog.CurrentRevision(fresh.ctx); !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("refused initialize seeded the catalog", err)
	}
}

func TestPlatformCatalogInitializeRefusesAnExistingCatalog(t *testing.T) {
	f := newPlatformFixture(t, true)
	for attempt := range 2 {
		if _, err := f.service.InitializeCatalog(f.ctx, platformOperator("deployer")); !errors.As(err, new(identity.ConflictError)) {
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
	errs := make([]error, 2)
	for i := range errs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = f.service.InitializeCatalog(f.ctx, platformOperator("deployer"))
		}()
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil && !errors.As(err, new(identity.ConflictError)) && !errors.As(err, new(identity.UnknownCommitError)) {
			t.Fatal("concurrent initialize", i, err)
		}
	}
	if errs[0] != nil && errs[1] != nil && !errors.As(errs[0], new(identity.UnknownCommitError)) && !errors.As(errs[1], new(identity.UnknownCommitError)) {
		t.Fatal("neither concurrent initialize committed", errs)
	}
	snapshot, err := f.service.InitializeCatalog(f.ctx, platformOperator("deployer"))
	if err != nil || snapshot.PolicyVersion != 1 || f.versions(t) != 1 {
		t.Fatal("catalog not seeded exactly once", snapshot, err, f.versions(t))
	}
}
