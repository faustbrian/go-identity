//go:build integration

package postgres

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

// The reader returns the four versions DeletionService later locks on.
func TestDeletionRequestStateReadsTheLockedVersions(t *testing.T) {
	ctx, pool, repository := anonymousKernelDatabase(t)
	privacy := PrivacyExportMigrationSource{Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 150}
	fence := UserAnonymizeFenceMigrationSource{Base: privacy, Version: 151, ValidationVersion: 152}
	history, err := (DeletionMigrationSource{Base: fence, Version: 153}).Load(ctx)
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
	for user, status := range map[string]string{"user-a": "active", "user-s": "suspended"} {
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('tenant-a',$1,$2,1)`, user, status); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET version=4,authority_version=5,privacy_epoch=6,legal_hold_version=7 WHERE tenant_id='tenant-a' AND user_id='user-a'`); err != nil {
		t.Fatal(err)
	}
	got, err := repository.DeletionRequestState(ctx, "tenant-a", "user-a")
	if err != nil || got != (DeletionRequestState{UserVersion: 4, AuthorityVersion: 5, PrivacyEpoch: 6, LegalHoldVersion: 7}) {
		t.Fatal("native versions not observed", got, err)
	}
	if _, err := repository.DeletionRequestState(ctx, "tenant-a", "user-s"); !errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("suspended owner observed for deletion", err)
	}
	if _, err := repository.DeletionRequestState(ctx, "tenant-a", "absent"); !errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("absent owner not refused for deletion", err)
	}
}
