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
	// Without the privacy schema the deployment composes no privacy
	// operation: only an absent or inactive user is refused.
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
	// The first resolution holds for the process's lifetime, for every
	// coordinator on the primary.
	later := coordinator()
	if err := later.ResolveIssuancePrivacy(ctx); err != nil {
		t.Fatal(err)
	}
	if err := decide(later, "deleting-user"); err != nil {
		t.Fatal("a later resolution changed the primary's resolved mode", err)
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
	if err := privacy.ResolveIssuancePrivacy(ctx); err != nil {
		t.Fatal(err)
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
}
