//go:build integration

package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
)

// Capability issuance refuses a user subject unless that user exists, is
// active and, once the coordinator resolved privacy at startup, has no
// privacy operation pending. Before resolution it refuses every user subject.
func TestIssuableUserSubjectPostgres(t *testing.T) {
	ctx, pool, repo := anonymousKernelDatabase(t)
	registry, err := NewContributorRegistry([]Contributor{repo})
	if err != nil {
		t.Fatal(err)
	}
	coordinator := func() *Coordinator {
		t.Helper()
		c, err := NewCoordinator(pool, registry, CoordinatorConfig{MaximumDuration: time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1,
			RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	decide := func(c *Coordinator, subject string) error {
		t.Helper()
		bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		tx, err := pool.Raw().Begin(bounded)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		w := Work{state: &workState{ctx: bounded, tx: tx, execution: &domainExecution{coordinator: c}}}
		return requireIssuableUserSubject(bounded, w, "tenant", subject)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('tenant','active-user','active',1),('tenant','suspended-user','suspended',1)`); err != nil {
		t.Fatal(err)
	}
	// Resolution is per primary for the process's lifetime; forget stands in
	// for a restart of this disposable database's process.
	forget := func() { issuancePrivacy.Delete(pool.Raw()) }
	t.Cleanup(forget)
	unresolved := coordinator()
	if err := decide(unresolved, "active-user"); !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("an unresolved primary issued to a user", err)
	}
	// Registered before migration, a pool stays pending: issuance refuses
	// while identity.users is absent and resolves from the live catalog once
	// it exists, so resolving early never fixes a mode that skips privacy.
	if _, err := pool.Raw().Exec(ctx, `ALTER TABLE identity.users RENAME TO users_unmigrated`); err != nil {
		t.Fatal(err)
	}
	if err := ResolveIssuancePrivacy(ctx, pool); err != nil {
		t.Fatal("registering an unmigrated pool", err)
	}
	if mode, _ := issuancePrivacyMode(pool.Raw()); mode != issuancePrivacyPending {
		t.Fatal("an unmigrated pool was resolved", mode)
	}
	if err := decide(unresolved, "active-user"); !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("an unmigrated pool issued", err)
	}
	if _, err := pool.Raw().Exec(ctx, `ALTER TABLE identity.users_unmigrated RENAME TO users`); err != nil {
		t.Fatal(err)
	}
	// Without the privacy schema the deployment composes no privacy
	// operation: only an absent or inactive user is refused. The pending pool
	// resolves at its first issuance after migration.
	early := coordinator()
	if err := early.ResolveIssuancePrivacy(ctx); err != nil {
		t.Fatal(err)
	}
	if err := decide(early, "active-user"); err != nil {
		t.Fatal("an active user was refused without privacy", err)
	}
	for _, subject := range []string{"suspended-user", "absent-user"} {
		if err := decide(early, subject); !errors.As(err, new(identity.ForbiddenError)) {
			t.Fatal("a non-issuable user was issued without privacy", subject, err)
		}
	}
	history, err := (PrivacyExportMigrationSource{Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 150}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range history {
		if step.Version() >= 150 {
			if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("privacy history", err)
			}
		}
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version,privacy_disposition) VALUES
 ('tenant','anonymizing-user','suspended',1,'anonymization-pending'),
 ('tenant','deleting-user','active',1,'deletion-pending')`); err != nil {
		t.Fatal(err)
	}
	// A privacy schema installed after resolution is never ignored: resolve,
	// migrate, issue upgrades the pool in place, one way, to the strict mode,
	// for every coordinator on it and without a restart.
	later := coordinator()
	if err := later.ResolveIssuancePrivacy(ctx); err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		c       *Coordinator
		subject string
		issued  bool
	}{
		{early, "deleting-user", false}, {later, "anonymizing-user", false}, {early, "active-user", true}, {later, "suspended-user", false},
	} {
		err := decide(row.c, row.subject)
		if row.issued != (err == nil) || !row.issued && !errors.As(err, new(identity.ForbiddenError)) {
			t.Fatal("issuance after a live privacy migration", row.subject, err)
		}
	}
	if mode, _ := issuancePrivacy.Load(pool.Raw()); mode != issuancePrivacyStrict {
		t.Fatal("a live privacy migration did not upgrade the pool", mode)
	}
	// Strict never reverts: with the column hidden, issuance is a refused
	// query, not a decision without privacy, and resolving again keeps strict.
	if _, err := pool.Raw().Exec(ctx, `ALTER TABLE identity.users RENAME COLUMN privacy_disposition TO privacy_disposition_hidden`); err != nil {
		t.Fatal(err)
	}
	if err := later.ResolveIssuancePrivacy(ctx); err != nil {
		t.Fatal(err)
	}
	if err := decide(later, "active-user"); !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("strict mode reverted after the privacy column disappeared", err)
	}
	if mode, _ := issuancePrivacy.Load(pool.Raw()); mode != issuancePrivacyStrict {
		t.Fatal("strict mode reverted", mode)
	}
	if _, err := pool.Raw().Exec(ctx, `ALTER TABLE identity.users RENAME COLUMN privacy_disposition_hidden TO privacy_disposition`); err != nil {
		t.Fatal(err)
	}
	forget()
	strict := coordinator()
	if err := ResolveIssuancePrivacy(ctx, pool); err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		subject string
		issued  bool
	}{
		{"active-user", true}, {"suspended-user", false}, {"anonymizing-user", false}, {"deleting-user", false}, {"absent-user", false},
	} {
		err := decide(strict, row.subject)
		if row.issued != (err == nil) || !row.issued && !errors.As(err, new(identity.ForbiddenError)) {
			t.Fatal("issuable-user decision with privacy", row.subject, err)
		}
	}
}

// Two primaries in one process resolve independently: one with the privacy
// schema refuses a privacy-pending user, one without it issues to an active
// user, and neither resolution leaks into the other.
func TestIssuableUserSubjectPerPrimaryPostgres(t *testing.T) {
	ctx, privacyPool, privacyRepo := anonymousKernelDatabase(t)
	_, plainPool, plainRepo := anonymousKernelDatabase(t)
	t.Cleanup(func() { issuancePrivacy.Delete(privacyPool.Raw()); issuancePrivacy.Delete(plainPool.Raw()) })
	// Empty database, then migrate, then issue: registered while identity.users
	// is absent, the pool resolves strictly from the schema its first issuance
	// reads.
	if _, err := privacyPool.Raw().Exec(ctx, `ALTER TABLE identity.users RENAME TO users_unmigrated`); err != nil {
		t.Fatal(err)
	}
	if err := ResolveIssuancePrivacy(ctx, privacyPool); err != nil {
		t.Fatal(err)
	}
	if _, err := privacyPool.Raw().Exec(ctx, `ALTER TABLE identity.users_unmigrated RENAME TO users`); err != nil {
		t.Fatal(err)
	}
	history, err := (PrivacyExportMigrationSource{Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 150}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range history {
		if step.Version() >= 150 {
			if _, err := privacyPool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("privacy history", err)
			}
		}
	}
	if _, err := privacyPool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version,privacy_disposition) VALUES
 ('tenant','active-user','active',1,'idle'),('tenant','deleting-user','active',1,'deletion-pending')`); err != nil {
		t.Fatal(err)
	}
	if _, err := plainPool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES
 ('tenant','active-user','active',1),('tenant','suspended-user','suspended',1)`); err != nil {
		t.Fatal(err)
	}
	coordinator := func(pool *database.Pool, repo *Repository) *Coordinator {
		t.Helper()
		registry, err := NewContributorRegistry([]Contributor{repo})
		if err != nil {
			t.Fatal(err)
		}
		c, err := NewCoordinator(pool, registry, CoordinatorConfig{MaximumDuration: time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1,
			RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	privacy, plain := coordinator(privacyPool, privacyRepo), coordinator(plainPool, plainRepo)
	decide := func(c *Coordinator, subject string) error {
		t.Helper()
		bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		tx, err := c.pool.Raw().Begin(bounded)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		w := Work{state: &workState{ctx: bounded, tx: tx, execution: &domainExecution{coordinator: c}}}
		return requireIssuableUserSubject(bounded, w, "tenant", subject)
	}
	if err := decide(plain, "active-user"); !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("resolving one primary resolved another", err)
	}
	if err := plain.ResolveIssuancePrivacy(ctx); err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		c       *Coordinator
		subject string
		issued  bool
	}{
		{privacy, "active-user", true}, {privacy, "deleting-user", false},
		{plain, "active-user", true}, {plain, "suspended-user", false},
	} {
		err := decide(row.c, row.subject)
		if row.issued != (err == nil) || !row.issued && !errors.As(err, new(identity.ForbiddenError)) {
			t.Fatal("per-primary issuable-user decision", row.subject, err)
		}
	}
	if mode, _ := issuancePrivacyMode(privacyPool.Raw()); mode != issuancePrivacyStrict {
		t.Fatal("the pending pool did not resolve strictly after migration", mode)
	}
	// A schema dropped after a strict resolution is refused, never decided
	// without privacy.
	if _, err := privacyPool.Raw().Exec(ctx, `DROP SCHEMA identity CASCADE`); err != nil {
		t.Fatal(err)
	}
	if err := decide(privacy, "active-user"); !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("a dropped schema was not refused under strict mode", err)
	}
	if mode, _ := issuancePrivacyMode(privacyPool.Raw()); mode != issuancePrivacyStrict {
		t.Fatal("strict mode reverted after the schema was dropped", mode)
	}
}
