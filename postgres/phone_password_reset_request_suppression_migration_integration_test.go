//go:build integration

package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5/pgconn"
)

// installPhoneSuppressionStep applies one step in its own transaction mode:
// transactional steps commit alone, the concurrent index runs on the pool.
func installPhoneSuppressionStep(t *testing.T, ctx context.Context, pool *database.Pool, step migrations.Migration) error {
	t.Helper()
	if step.TransactionMode() == migrations.TransactionModeNone {
		_, err := pool.Raw().Exec(ctx, step.UpSQL())
		return err
	}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, step.UpSQL()); err != nil {
		_ = tx.Rollback(ctx)
		return err
	}
	return tx.Commit(ctx)
}

func TestPhonePasswordResetRequestSuppressionMigrationSchema(t *testing.T) {
	ctx, pool := phonePreparationProvenanceDatabase(t)
	provenance := PhonePasswordResetRequestPreparationProvenanceMigrationSource{Version: 16, ValidationVersion: 17}
	history, err := provenance.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	installPhonePreparationProvenanceHistory(t, ctx, pool, history)
	// One genuine legacy mapping, allocated before the cutoff, is the template
	// for the raw inserts below.
	scope := RequestKeyScope{TenantID: "phone-tenant", ActorID: "initiating-service-not-recipient", ActorKind: authorization.SubjectServiceAccount, Method: "POST", RouteID: phoneResetRequestOutputPurpose}
	intent, _ := identity.NewRequestIntent(nil)
	key, _ := identity.NewIdempotencyKey([]byte("suppression-template"))
	legacyOwner := &legacyPhonePreparationParticipant{}
	legacy := phonePreparationCoordinator(t, pool, false, legacyOwner)
	if _, wire, err := legacy.ResolvePreparedRequestKey(ctx, scope, key, intent, requestKeyCaller(scope), phoneResetRequestInputRegistration, legacyOwner); err != nil {
		t.Fatal("legacy template allocation", err)
	} else {
		clear(wire)
	}
	cutoff := PhonePasswordResetRequestPreparationProvenanceCutoffMigrationSource{Base: provenance, Version: 18}
	history, err = cutoff.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	installPhonePreparationProvenanceHistory(t, ctx, pool, history[len(history)-1:])
	source := PhonePasswordResetRequestSuppressionMigrationSource{Base: cutoff, Version: 19, ValidationVersion: 20, IndexVersion: 21}
	history, err = source.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	steps := history[len(history)-3:]
	for _, step := range steps {
		if err := installPhoneSuppressionStep(t, ctx, pool, step); err != nil {
			t.Fatal("install suppression step", step.Name(), err)
		}
	}

	insert := func(n byte, marker, subject, route string, identity ...string) error {
		t.Helper()
		method, preparation := "method", "request_preparation_identity,request_preparation_ciphertext"
		if len(identity) == 2 {
			method, preparation = identity[0], identity[1]
		}
		_, err := pool.Raw().Exec(ctx, `INSERT INTO identity.request_key_mappings
 (namespace,tenant_id,actor_id,actor_kind,method,route_id,key_digest,command_id,fingerprint,fingerprint_key_version,
 safe_fields,request_preparation_identity,request_preparation_ciphertext,phone_reset_request_preparation_subject_id,`+phoneResetRequestSuppressedColumn+`)
 SELECT namespace,tenant_id,actor_id,actor_kind,`+method+`,`+route+`,decode(repeat(to_hex($1::int),32),'hex'),decode(repeat(to_hex($1::int),16),'hex'),
 fingerprint,fingerprint_key_version,safe_fields,`+preparation+`,`+subject+`,`+marker+`
 FROM identity.request_key_mappings ORDER BY created_at LIMIT 1`, int(n))
		return err
	}
	constraint := func(err error) string {
		var pg *pgconn.PgError
		if errors.As(err, &pg) {
			return pg.ConstraintName
		}
		return ""
	}
	// A marked NULL-subject phone preparation passes the cutoff; an unmarked
	// one is still refused.
	if err := insert(0x21, "true", "NULL", "route_id"); err != nil {
		t.Fatal("marked suppressed preparation refused", err)
	}
	if err := insert(0x22, "NULL", "NULL", "route_id"); constraint(err) != "identity_phone_reset_request_preparation_provenance_cutoff" {
		t.Fatal("unmarked NULL-subject preparation passed the cutoff", err)
	}
	// The validated shape admits only TRUE on a subjectless native phone
	// preparation.
	for name, row := range map[string][5]string{
		"marker with subject": {"true", "'recipient-a'", "route_id", "method", "request_preparation_identity,request_preparation_ciphertext"},
		"false marker":        {"false", "NULL", "route_id", "method", "request_preparation_identity,request_preparation_ciphertext"},
		"other route":         {"true", "NULL", "'identity.unrelated'", "method", "request_preparation_identity,request_preparation_ciphertext"},
		"null identity":       {"true", "NULL", "route_id", "method", "NULL,NULL"},
		"not POST":            {"true", "NULL", "route_id", "'GET'", "request_preparation_identity,request_preparation_ciphertext"},
	} {
		if err := insert(0x30+byte(len(name)), row[0], row[1], row[2], row[3], row[4]); constraint(err) != "identity_phone_reset_request_preparation_suppressed_shape" {
			t.Fatal("shape admitted", name, err)
		}
	}
	var validated bool
	if err := pool.Raw().QueryRow(ctx, `SELECT convalidated FROM pg_catalog.pg_constraint
 WHERE conrelid='identity.request_key_mappings'::regclass AND conname='identity_phone_reset_request_preparation_suppressed_shape'`).Scan(&validated); err != nil || !validated {
		t.Fatal("suppression shape not validated", err)
	}
	// The marker is immutable: with the shared row guards out of the way in a
	// rolled-back transaction, the marker trigger alone refuses the change.
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `ALTER TABLE identity.request_key_mappings DISABLE TRIGGER request_key_mapping_preparation_guard`); err != nil {
		t.Fatal(err)
	}
	_, err = tx.Exec(ctx, `UPDATE identity.request_key_mappings SET `+phoneResetRequestSuppressedColumn+`=NULL WHERE `+phoneResetRequestSuppressedColumn)
	if constraint(err) != "identity_phone_reset_request_preparation_suppressed_immutable" {
		t.Fatal("marker update escaped its immutability trigger", err)
	}
	_ = tx.Rollback(ctx)
	if _, err := pool.Raw().Exec(ctx, `TRUNCATE identity.request_key_mappings`); err == nil {
		t.Fatal("evidence-bearing mappings were truncated")
	}

	// The historical readers recognise the migrated cutoff and prefer the
	// valid suppression-aware index.
	c := phonePreparationCoordinator(t, pool, false, legacyOwner)
	readers := func(name string, want historicalPhoneInputStorage) {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if err := requireHistoricalPhoneInputCutoff(ctx, tx); err != nil {
			t.Fatal(name, "migrated cutoff not recognised", err)
		}
		storage, err := readHistoricalPhoneInputStorage(ctx, tx)
		if err != nil || storage != want {
			t.Fatal(name, "storage", storage, err)
		}
		if storage.index {
			if err := requireHistoricalPhoneInputRange(ctx, tx, c.requestKeys.Namespace, c.requestNamespaceIdentity(), storage); err != nil {
				t.Fatal(name, "migrated v2 index not ready", err)
			}
		}
	}
	readers("migrated", historicalPhoneInputStorage{marker: true, index: true})

	// An interrupted index build leaves an invalid index that readers ignore.
	// Rerunning the step without dropping it fails; drop and rerun recovers.
	index := steps[2]
	if _, err := pool.Raw().Exec(ctx, `UPDATE pg_catalog.pg_index SET indisvalid=false WHERE indexrelid='identity.`+historicalPhoneResetInputSuppressedIndexName+`'::regclass`); err != nil {
		t.Fatal(err)
	}
	readers("interrupted", historicalPhoneInputStorage{marker: true})
	if err := installPhoneSuppressionStep(t, ctx, pool, index); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatal("rerun trusted the invalid index", err)
	}
	if _, err := pool.Raw().Exec(ctx, `DROP INDEX CONCURRENTLY identity.`+historicalPhoneResetInputSuppressedIndexName); err != nil {
		t.Fatal(err)
	}
	if err := installPhoneSuppressionStep(t, ctx, pool, index); err != nil {
		t.Fatal("rerun after the documented drop", err)
	}
	readers("recovered", historicalPhoneInputStorage{marker: true, index: true})
}
