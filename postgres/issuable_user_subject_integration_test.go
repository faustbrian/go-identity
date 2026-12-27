//go:build integration

package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// Capability issuance refuses a user subject unless that user exists, is
// active and has no privacy operation pending, read in the issuing Work.
func TestIssuableUserSubjectPostgres(t *testing.T) {
	ctx, pool, repo := anonymousKernelDatabase(t)
	registry, err := NewContributorRegistry([]Contributor{repo})
	if err != nil {
		t.Fatal(err)
	}
	coordinator := func(withoutPrivacy bool) *Coordinator {
		t.Helper()
		c, err := NewCoordinator(pool, registry, CoordinatorConfig{MaximumDuration: time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1,
			RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}, IssuanceWithoutPrivacy: withoutPrivacy})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	// Readiness decides the mode once: the default needs the privacy column,
	// and only an explicit no-privacy composition runs without it.
	if err := coordinator(false).RequireIssuableUserSubjectStorage(ctx); !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("default issuance was ready without the privacy column", err)
	}
	if err := coordinator(true).RequireIssuableUserSubjectStorage(ctx); err != nil {
		t.Fatal("an explicit no-privacy composition was refused", err)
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
	if err := coordinator(false).RequireIssuableUserSubjectStorage(ctx); err != nil {
		t.Fatal("default issuance was not ready with the privacy column", err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version,privacy_disposition) VALUES
 ('tenant','active-user','active',1,'idle'),
 ('tenant','suspended-user','suspended',1,'idle'),
 ('tenant','anonymizing-user','suspended',1,'anonymization-pending'),
 ('tenant','deleting-user','active',1,'deletion-pending')`); err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		subject string
		issued  bool
	}{
		{"active-user", true}, {"suspended-user", false}, {"anonymizing-user", false}, {"deleting-user", false}, {"absent-user", false},
	} {
		t.Run(row.subject, func(t *testing.T) {
			bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			tx, err := pool.Raw().Begin(bounded)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(ctx) }()
			w := Work{state: &workState{ctx: bounded, tx: tx}}
			err = requireIssuableUserSubject(bounded, w, "tenant", row.subject)
			if row.issued != (err == nil) || !row.issued && !errors.As(err, new(identity.ForbiddenError)) {
				t.Fatal("issuable-user decision", row.subject, err)
			}
		})
	}
}
