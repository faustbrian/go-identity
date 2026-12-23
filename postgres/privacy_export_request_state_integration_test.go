//go:build integration

package postgres

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

// An absent subject is refused, not reported as an outage.
func TestPrivacyExportRequestStateRefusesAnAbsentSubject(t *testing.T) {
	ctx, pool, repository := anonymousKernelDatabase(t)
	history, err := (PrivacyExportMigrationSource{Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 150}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range history {
		if step.Version() >= 150 {
			if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("install", step.Name(), err)
			}
		}
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('tenant-a','user-a','active',1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := repository.PrivacyExportRequestState(ctx, "tenant-a", "user-a"); err != nil {
		t.Fatal("present subject not observed", err)
	}
	if _, err := repository.PrivacyExportRequestState(ctx, "tenant-a", "absent"); !errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("absent subject not refused", err)
	}
}
