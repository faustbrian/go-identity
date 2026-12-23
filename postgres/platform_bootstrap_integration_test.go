//go:build integration

package postgres

import (
	"errors"
	"reflect"
	"slices"
	"sync"
	"testing"

	authorization "github.com/faustbrian/go-authorization/v5"
	identity "github.com/faustbrian/go-identity"
)

func platformBootstrap(operator string, administrator identity.UserID, roles ...authorization.RoleID) PlatformBootstrapRequest {
	return PlatformBootstrapRequest{Operator: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: authorization.SubjectID(operator)}, Capability: []byte(platformBootstrapSecret), Administrator: administrator, Roles: roles}
}

func (f *platformStatementFixture) bootstraps(t *testing.T) int {
	t.Helper()
	var n int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity.platform_bootstraps`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestPlatformBootstrapSeedsAssignsAndDisables(t *testing.T) {
	f := newPlatformFixture(t, false)
	if _, found, err := f.setup.BootstrapStatus(f.ctx); err != nil || found {
		t.Fatal("status before bootstrap", found, err)
	}
	out, err := f.setup.BootstrapAdministrator(f.ctx, platformBootstrap("deployer", "root"))
	if status, found, err := f.setup.BootstrapStatus(f.ctx); err != nil || !found || !reflect.DeepEqual(status, out) {
		t.Fatal("status does not confirm the bootstrap", status, found, err)
	}
	if err != nil || !out.Disabled || out.Administrator != "root" || !slices.Equal(out.Roles, []authorization.RoleID{PlatformAdministratorRoleID}) || out.CatalogPolicyVersion != 1 || out.UserAuthorityVersion != 2 || out.AuditEventID == "" {
		t.Fatal("bootstrap", out, err)
	}
	if rev, err := f.catalog.CurrentRevision(f.ctx); err != nil || rev != 1 {
		t.Fatal("bootstrap did not seed the catalog", rev, err)
	}
	var roles, actor, authority string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT a.role_ids::text,x.actor_id,u.authority_version::text FROM identity.user_role_assignments a JOIN identity.user_role_assignment_updates x USING(tenant_id,user_id) JOIN identity.users u USING(tenant_id,user_id) WHERE a.tenant_id='control-plane' AND a.user_id='root'`).Scan(&roles, &actor, &authority); err != nil || roles != `["platform.administrator"]` || actor != "deployer" || authority != "2" {
		t.Fatal("assignment, history or authority advance", roles, actor, authority, err)
	}
	var audits int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM public.identity_test_audits a JOIN identity.platform_bootstraps b ON b.command_id=a.command_id`).Scan(&audits); err != nil || audits != 1 {
		t.Fatal("bootstrap not audited once", audits, err)
	}
	// Bootstrap is disabled after use, for any inputs.
	for _, again := range []PlatformBootstrapRequest{platformBootstrap("deployer", "root"), platformBootstrap("other", "reader")} {
		if _, err := f.setup.BootstrapAdministrator(f.ctx, again); !errors.As(err, new(identity.ConflictError)) {
			t.Fatal("second bootstrap admitted", err)
		}
	}
	if f.bootstraps(t) != 1 {
		t.Fatal("bootstrap recorded twice")
	}
}

func TestPlatformBootstrapOnAnExistingCatalog(t *testing.T) {
	f := newPlatformStatementFixture(t)
	if _, err := f.createRole(t, "auditor", "platform-auditor", "Platform auditor"); err != nil {
		t.Fatal(err)
	}
	f.holdRole(t, "control-plane", "reader", `["platform-auditor"]`)
	out, err := f.setup.BootstrapAdministrator(f.ctx, platformBootstrap("deployer", "reader", "platform-auditor", PlatformAdministratorRoleID))
	if err != nil || out.CatalogPolicyVersion != 2 || !slices.Equal(out.Roles, []authorization.RoleID{"platform-auditor", PlatformAdministratorRoleID}) {
		t.Fatal("bootstrap on an existing catalog", out, err)
	}
	var roles string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT role_ids::text FROM identity.user_role_assignments WHERE tenant_id='control-plane' AND user_id='reader'`).Scan(&roles); err != nil || roles != `["platform-auditor", "platform.administrator"]` {
		t.Fatal("bootstrap did not keep held roles", roles, err)
	}
}

func TestPlatformBootstrapRefusals(t *testing.T) {
	f := newPlatformFixture(t, false)
	wrong := platformBootstrap("deployer", "root")
	wrong.Capability = []byte("guess")
	missing := platformBootstrap("deployer", "root")
	missing.Capability = nil
	user := platformBootstrap("deployer", "root")
	user.Operator = platformActor("root")
	for name, c := range map[string]struct {
		request PlatformBootstrapRequest
		want    func(error) bool
	}{
		"wrong capability":   {wrong, func(err error) bool { return errors.As(err, new(identity.ForbiddenError)) }},
		"missing capability": {missing, func(err error) bool { return errors.As(err, new(identity.ForbiddenError)) }},
		"user operator":      {user, func(err error) bool { return errors.As(err, new(identity.InvalidInputError)) }},
		"unknown user":       {platformBootstrap("deployer", "nobody"), func(err error) bool { return errors.As(err, new(identity.InvalidInputError)) }},
		"inactive user":      {platformBootstrap("deployer", "suspended"), func(err error) bool { return errors.As(err, new(identity.InvalidInputError)) }},
		"non-builtin role":   {platformBootstrap("deployer", "root", "billing.reader"), func(err error) bool { return errors.As(err, new(identity.InvalidInputError)) }},
		"unsorted roles":     {platformBootstrap("deployer", "root", PlatformAdministratorRoleID, "a"), func(err error) bool { return errors.As(err, new(identity.InvalidInputError)) }},
	} {
		if _, err := f.setup.BootstrapAdministrator(f.ctx, c.request); !c.want(err) {
			t.Fatal(name, err)
		}
	}
	if _, err := f.catalog.CurrentRevision(f.ctx); !errors.As(err, new(identity.UnavailableError)) || f.bootstraps(t) != 0 {
		t.Fatal("refused bootstrap wrote", err)
	}
	// An unconfigured capability disables bootstrap entirely.
	disabled := *f.setup
	disabled.config.BootstrapCapability = [32]byte{}
	if _, err := disabled.BootstrapAdministrator(f.ctx, platformBootstrap("deployer", "root")); !errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("unconfigured bootstrap admitted", err)
	}
	// A retiring role is a conflict.
	g := newPlatformStatementFixture(t)
	if _, err := g.createRole(t, "old", "platform-old", "Old"); err != nil {
		t.Fatal(err)
	}
	if _, err := g.deleteRole(t, "root", "platform-old", 1, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := g.setup.BootstrapAdministrator(g.ctx, platformBootstrap("deployer", "root", "platform-old")); !errors.As(err, new(identity.ConflictError)) {
		t.Fatal("retiring role bootstrapped", err)
	}
}

func TestPlatformBootstrapConcurrentCallsRecordOnce(t *testing.T) {
	f := newPlatformFixture(t, false)
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i := range errs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = f.setup.BootstrapAdministrator(f.ctx, platformBootstrap("deployer", "root"))
		}()
	}
	wg.Wait()
	succeeded := 0
	for i, err := range errs {
		switch {
		case err == nil:
			succeeded++
		case errors.As(err, new(identity.ConflictError)) || errors.As(err, new(identity.UnavailableError)):
		default:
			t.Fatal("concurrent bootstrap", i, err)
		}
	}
	if succeeded != 1 || f.bootstraps(t) != 1 {
		t.Fatal("concurrent bootstrap did not record exactly once", succeeded, errs, f.bootstraps(t))
	}
}

// TestPlatformBootstrapRecoversFromAFailedAttempt fails one attempt inside its
// Work, which records nothing; the next attempt bootstraps and a third is a
// conflict.
func TestPlatformBootstrapRecoversFromAFailedAttempt(t *testing.T) {
	f := newPlatformFixture(t, false)
	if _, err := f.pool.Raw().Exec(f.ctx, `CREATE FUNCTION public.platform_test_outage() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'injected outage'; END $$;
CREATE TRIGGER platform_test_outage BEFORE INSERT ON identity.platform_bootstraps FOR EACH ROW EXECUTE FUNCTION public.platform_test_outage();`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.setup.BootstrapAdministrator(f.ctx, platformBootstrap("deployer", "root")); !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("in-Work outage", err)
	}
	if f.bootstraps(t) != 0 {
		t.Fatal("failed attempt recorded a bootstrap")
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `DROP TRIGGER platform_test_outage ON identity.platform_bootstraps`); err != nil {
		t.Fatal(err)
	}
	if out, err := f.setup.BootstrapAdministrator(f.ctx, platformBootstrap("deployer", "root")); err != nil || !out.Disabled || out.UserAuthorityVersion != 2 {
		t.Fatal("attempt after a failure", out, err)
	}
	if _, err := f.setup.BootstrapAdministrator(f.ctx, platformBootstrap("deployer", "root")); !errors.As(err, new(identity.ConflictError)) {
		t.Fatal("third attempt admitted", err)
	}
}
