//go:build integration

package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func proveUserAnonymizeConsumerLock(t *testing.T, ctx context.Context, pool *database.Pool, result identity.CommandResult, contract StatusConsumerContract) {
	t.Helper()
	admitted := result.UserAnonymize
	scope := UserAnonymizeCascadeScope{TenantID: result.Binding.TenantID, UserID: result.Binding.UserID,
		CascadeID: admitted.CascadeID, Generation: admitted.Generation}
	selection := UserAnonymizeConsumerSelection{ID: "identity/session", Contract: contract, RetentionPolicyVersion: admitted.RetentionPolicyVersion}
	read := func(t *testing.T, selected UserAnonymizeCascadeScope, pin UserAnonymizeConsumerSelection) (UserAnonymizeConsumerAdmission, error) {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal("begin exact native consumer transaction", err)
		}
		defer func() { _ = rollbackPreparation(tx) }()
		return LockUserAnonymizeConsumerAdmission(ctx, tx, selected, pin)
	}
	locked, err := read(t, scope, selection)
	if err != nil || locked.CommandID != result.Binding.CommandID || locked.ManifestVersion != admitted.ManifestVersion ||
		locked.EventID != lifecycleEventID(result.Binding.CommandID, 0) || locked.EventSchemaVersion != 1 ||
		locked.PrivacyEpoch != admitted.PrivacyEpoch || locked.UserVersion != admitted.UserVersion || !locked.Held ||
		locked.HoldVersion != admitted.LegalHoldVersion || locked.Deadline.IsZero() {
		t.Fatal("the locked consumer did not observe the original committed event and current hold", err)
	}
	for _, variant := range []struct {
		name string
		edit func(*UserAnonymizeCascadeScope, *UserAnonymizeConsumerSelection)
	}{
		{"generation", func(s *UserAnonymizeCascadeScope, _ *UserAnonymizeConsumerSelection) { s.Generation++ }},
		{"tenant", func(s *UserAnonymizeCascadeScope, _ *UserAnonymizeConsumerSelection) { s.TenantID = "other-tenant" }},
		{"subject", func(s *UserAnonymizeCascadeScope, _ *UserAnonymizeConsumerSelection) { s.UserID = "test-admin" }},
		{"owner", func(_ *UserAnonymizeCascadeScope, p *UserAnonymizeConsumerSelection) { p.ID = "unselected/owner" }},
		{"contract version", func(_ *UserAnonymizeCascadeScope, p *UserAnonymizeConsumerSelection) { p.Contract.Version++ }},
		{"contract fingerprint", func(_ *UserAnonymizeCascadeScope, p *UserAnonymizeConsumerSelection) {
			p.Contract.Fingerprint[0] ^= 0x80
		}},
		{"retention revision", func(_ *UserAnonymizeCascadeScope, p *UserAnonymizeConsumerSelection) { p.RetentionPolicyVersion++ }},
	} {
		t.Run("deny consumer "+variant.name, func(t *testing.T) {
			other, pin := scope, selection
			variant.edit(&other, &pin)
			got, err := read(t, other, pin)
			if err == nil || got != (UserAnonymizeConsumerAdmission{}) {
				t.Fatal("mismatched scope returned actionable consumer metadata", err)
			}
		})
	}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rollbackPreparation(tx) }()
	if _, err := LockUserAnonymizeConsumerAdmission(ctx, tx, scope, selection); err != nil {
		t.Fatal("lock the exact current held subject", err)
	}
	// The consumer's actual transaction retains the user's lock. An ordinary
	// concurrent hold writer cannot pass it before this transaction leaves.
	writer, err := pool.Raw().BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rollbackPreparation(writer) }()
	if _, err := writer.Exec(ctx, "SET LOCAL lock_timeout='100ms'"); err != nil {
		t.Fatal(err)
	}
	bounded, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	_, err = writer.Exec(bounded, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1
 WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), string(scope.UserID))
	if pgErr, ok := errors.AsType[*pgconn.PgError](err); !ok || pgErr.Code != "55P03" {
		t.Fatal("the concurrent hold writer did not time out on the caller's identity lock", err)
	}
}
