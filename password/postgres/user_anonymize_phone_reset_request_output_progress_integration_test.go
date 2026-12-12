//go:build integration

package passwordpostgres

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
)

// Reuse the actual keyed request before the existing erasure fixture disposes
// its generated output. Rollback preserves that fixture's receipt/replay and
// whole-custody assertions; no copied grant or private plan stands in for it.
func testNativePhoneResetRequestOutputProgress(t *testing.T, ctx context.Context, pool *database.Pool, config Config, scope kernel.UserAnonymizeCascadeScope, pin UserAnonymizeMaterialSelection, original identity.CommandID) {
	t.Helper()
	repository, err := NewRepository(pool, config)
	if err != nil {
		t.Fatal(err)
	}
	key, err := base64.RawURLEncoding.Strict().DecodeString(string(original))
	if err != nil {
		t.Fatal("decode the actual original request's command key", err)
	}
	observe := func() string {
		t.Helper()
		var digest string
		if err := pool.Raw().QueryRow(ctx, `SELECT md5(jsonb_build_object(
 'commands',(SELECT jsonb_agg(to_jsonb(c) ORDER BY tenant_id,purpose,command_id) FROM identity.commands c),
 'grants',(SELECT jsonb_agg(to_jsonb(g) ORDER BY tenant_id,purpose,capability_id) FROM public.capability_identity_one_use g),
 'inputs',(SELECT jsonb_agg(to_jsonb(m) ORDER BY tenant_id,command_id) FROM identity.request_key_mappings m),
 'consumers',(SELECT jsonb_agg(to_jsonb(m) ORDER BY tenant_id,cascade_id,generation,consumer_id) FROM identity.user_anonymize_consumers m)
 )::text)`).Scan(&digest); err != nil {
			t.Fatal("observe original phone request and lifecycle custody", err)
		}
		return digest
	}
	before := observe()
	t.Run("actual output and exact progress roll back together", func(t *testing.T) {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		got, err := repository.StageUserAnonymizePhoneResetRequestOutputProgress(ctx, tx, scope, pin, "", 1)
		want := UserAnonymizePhoneResetRequestOutputProgressResult{After: original, Exhausted: true, Disposed: 1}
		if err != nil || got != want {
			t.Fatal("real phone origin did not stage generated output with its exact cursor", err)
		}
		var atomic bool
		if err := tx.QueryRow(ctx, `SELECT c.preparation_ciphertext IS NULL AND c.preparation_ciphertext_generation IS NULL
 AND c.phone_reset_request_output_erased_cascade_id=m.cascade_id
 AND c.phone_reset_request_output_erased_generation=m.generation
 AND m.phone_reset_request_output_after=$3 AND m.phone_reset_request_output_exhausted
 AND m.phone_reset_request_output_updated_at IS NOT NULL AND a.state='pending'
 FROM identity.commands c JOIN identity.user_anonymize_consumers m USING(tenant_id)
 JOIN identity.user_anonymize_cascades a
 ON (a.tenant_id,a.cascade_id,a.generation)=(m.tenant_id,m.cascade_id,m.generation)
 WHERE c.tenant_id=$1 AND c.command_id=$2 AND c.purpose='identity.phone.password-reset-request'
 AND m.cascade_id=$4 AND m.generation=$5::bigint AND m.consumer_id='identity/password'`,
			string(scope.TenantID), key, string(original), string(scope.CascadeID), scope.Generation).Scan(&atomic); err != nil || !atomic {
			t.Fatal("genuine phone output erasure and progress were not atomic or advanced the account lifecycle", err)
		}
		if stale, err := repository.StageUserAnonymizePhoneResetRequestOutputProgress(ctx, tx, scope, pin, "", 1); !errors.As(err, new(identity.ConflictError)) || stale != (UserAnonymizePhoneResetRequestOutputProgressResult{}) {
			t.Fatal("stale caller predecessor consumed another phone request page", err)
		}
		if repeated, err := repository.StageUserAnonymizePhoneResetRequestOutputProgress(ctx, tx, scope, pin, original, 1); err != nil || repeated != (UserAnonymizePhoneResetRequestOutputProgressResult{After: original, Exhausted: true}) {
			t.Fatal("exhausted phone request page repeated output work", err)
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		if observe() != before {
			t.Fatal("rolled-back phone output page retained erasure, cursor or other-owner changes")
		}
	})
	t.Run("disposed origin advances without restaging output", func(t *testing.T) {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		out, err := kernel.StageUserAnonymizePhoneResetRequestOutputErasure(ctx, tx, scope, original, kernel.UserAnonymizePhoneResetRequestOutputSelection(pin))
		if err != nil || out.Status != kernel.UserAnonymizePhoneResetRequestOutputStaged {
			t.Fatal("stage the actual original phone output with the native eraser", err)
		}
		got, err := repository.StageUserAnonymizePhoneResetRequestOutputProgress(ctx, tx, scope, pin, "", 1)
		if err != nil || got != (UserAnonymizePhoneResetRequestOutputProgressResult{After: original, Exhausted: true, Absent: 1}) {
			t.Fatal("disposed phone request origin stalled or inflated disposed output count", err)
		}
	})
	t.Run("progress failure rolls back preceding output erasure", func(t *testing.T) {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if _, err := tx.Exec(ctx, `CREATE FUNCTION pg_temp.reject_phone_request_output_progress() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN RAISE EXCEPTION 'fixture progress failure'; END $$`); err != nil {
			t.Fatal("install transaction-local final progress failure", err)
		}
		if _, err := tx.Exec(ctx, `CREATE TRIGGER reject_phone_request_output_progress
 BEFORE UPDATE OF phone_reset_request_output_after ON identity.user_anonymize_consumers
 FOR EACH ROW EXECUTE FUNCTION pg_temp.reject_phone_request_output_progress()`); err != nil {
			t.Fatal("select transaction-local final progress failure", err)
		}
		got, err := repository.StageUserAnonymizePhoneResetRequestOutputProgress(ctx, tx, scope, pin, "", 1)
		if err == nil || got != (UserAnonymizePhoneResetRequestOutputProgressResult{}) {
			t.Fatal("failed final progress returned provisional phone output success")
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		if observe() != before {
			t.Fatal("failed progress retained its preceding native output erasure")
		}
	})
	t.Run("hold hides phone output progress", func(t *testing.T) {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if _, err := tx.Exec(ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=legal_hold_version+1,privacy_epoch=privacy_epoch+1
 WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), string(scope.UserID)); err != nil {
			t.Fatal("stage the exact pending phone target's temporary hold", err)
		}
		got, err := repository.StageUserAnonymizePhoneResetRequestOutputProgress(ctx, tx, scope, pin, "", 1)
		if err != nil || got != (UserAnonymizePhoneResetRequestOutputProgressResult{Held: true}) {
			t.Fatal("held native page exposed phone progress or output", err)
		}
	})
	t.Run("cancellation returns no phone output progress", func(t *testing.T) {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		stopped, cancel := context.WithCancel(ctx)
		cancel()
		got, err := repository.StageUserAnonymizePhoneResetRequestOutputProgress(stopped, tx, scope, pin, "", 1)
		if !errors.Is(err, context.Canceled) || got != (UserAnonymizePhoneResetRequestOutputProgressResult{}) {
			t.Fatal("cancelled native page returned phone progress", err)
		}
	})
	if observe() != before {
		t.Fatal("phone output progress changed pre-existing original or lifecycle assertions")
	}
}
