//go:build integration

package passwordpostgres

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// Borrow the genuine ordinary and CAPTCHA reset requests before the legacy
// output tests dispose them. Every staged page rolls back, so all existing
// output, receipt, replay and custody assertions remain independently effective.
func testNativeResetRequestOutputProgress(t *testing.T, ctx context.Context, service *ResetService, fixture nativeResetRequestOutputFixture, captcha committedCaptchaResetPreparationFixture) {
	t.Helper()
	history, err := (kernel.UserAnonymizePasswordResetRequestOutputProgressMigrationSource{Version: 516, ValidationVersion: 517}).Load(ctx)
	if err != nil {
		t.Fatal("load reset-request progress history", err)
	}
	for _, step := range history {
		if _, err := service.pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("install reset-request progress before selecting the native worker", err)
		}
	}
	reader, err := service.pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	page, err := service.repository.ListUserAnonymizePasswordResetRequestOrigins(ctx, reader, fixture.scope, fixture.pin, UserAnonymizePasswordResetRequestOriginPage{Limit: 32})
	_ = reader.Rollback(ctx)
	if err != nil || page.HasMore || page.Held {
		t.Fatal("real reset fixture must fit one bounded native inventory page", err)
	}
	commands := page.Commands
	foundOriginal, foundCaptcha := false, false
	for _, command := range commands {
		foundOriginal = foundOriginal || command == fixture.result.CommandID
		foundCaptcha = foundCaptcha || command == captcha.commandID
	}
	if !foundOriginal || !foundCaptcha {
		t.Fatal("real ordinary and CAPTCHA reset origins missing from the native inventory")
	}
	observe := func() string {
		t.Helper()
		var digest string
		if err := service.pool.Raw().QueryRow(ctx, `SELECT md5(jsonb_build_object(
 'commands',(SELECT jsonb_agg(to_jsonb(c) ORDER BY tenant_id,purpose,command_id) FROM identity.commands c),
 'grants',(SELECT jsonb_agg(to_jsonb(g) ORDER BY tenant_id,purpose,capability_id) FROM public.capability_identity_one_use g),
 'inputs',(SELECT jsonb_agg(to_jsonb(m) ORDER BY tenant_id,command_id) FROM identity.request_key_mappings m),
 'consumers',(SELECT jsonb_agg(to_jsonb(m) ORDER BY tenant_id,cascade_id,generation,consumer_id) FROM identity.user_anonymize_consumers m)
 )::text)`).Scan(&digest); err != nil {
			t.Fatal("observe original request and pending lifecycle custody", err)
		}
		return digest
	}
	before := observe()
	t.Run("native fresh output and exact progress roll back together", func(t *testing.T) {
		tx, err := service.pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		for i, command := range commands {
			var predecessor identity.CommandID
			if i != 0 {
				predecessor = commands[i-1]
			}
			key, err := base64.RawURLEncoding.Strict().DecodeString(string(command))
			if err != nil {
				t.Fatal(err)
			}
			var generated bool
			if err := tx.QueryRow(ctx, `SELECT COALESCE(preparation_ciphertext IS NOT NULL OR password_reset_request_output_erased_cascade_id IS NOT NULL,false)
 FROM identity.commands WHERE tenant_id=$1 AND command_id=$2 AND purpose='identity.password.reset-request'`, string(fixture.scope.TenantID), key).Scan(&generated); err != nil {
				t.Fatal("observe the selected native request's generated-output state", err)
			}
			want := UserAnonymizePasswordResetRequestOutputProgressResult{After: command, Exhausted: i == len(commands)-1}
			if generated {
				want.Disposed = 1
			} else {
				want.Absent = 1
			}
			got, err := service.repository.StageUserAnonymizePasswordResetRequestOutputProgress(ctx, tx, fixture.scope, fixture.pin, predecessor, 1)
			if err != nil || got != want {
				t.Fatal("native request page lost exact C-collation predecessor or generated-output disposition", err)
			}
			var atomic bool
			if err := tx.QueryRow(ctx, `SELECT c.preparation_ciphertext IS NULL AND c.preparation_ciphertext_generation IS NULL
 AND (NOT $6 OR (c.password_reset_request_output_erased_cascade_id=m.cascade_id
 AND c.password_reset_request_output_erased_generation=m.generation))
 AND m.password_reset_request_output_after=$3 AND m.password_reset_request_output_exhausted=$4
 AND m.password_reset_request_output_updated_at IS NOT NULL
 FROM identity.commands c JOIN identity.user_anonymize_consumers m USING(tenant_id)
 WHERE c.tenant_id=$1 AND c.command_id=$2 AND c.purpose='identity.password.reset-request'
 AND m.cascade_id=$5 AND m.generation=1 AND m.consumer_id='identity/password'`,
				string(fixture.scope.TenantID), key, string(command), want.Exhausted, string(fixture.scope.CascadeID), generated).Scan(&atomic); err != nil || !atomic {
				t.Fatal("request output erasure and exact text progress were not visible in the borrowed transaction", err)
			}
			if stale, err := service.repository.StageUserAnonymizePasswordResetRequestOutputProgress(ctx, tx, fixture.scope, fixture.pin, predecessor, 1); !errors.As(err, new(identity.ConflictError)) || stale != (UserAnonymizePasswordResetRequestOutputProgressResult{}) {
				t.Fatal("stale caller predecessor consumed another request page", err)
			}
		}
		last := commands[len(commands)-1]
		if got, err := service.repository.StageUserAnonymizePasswordResetRequestOutputProgress(ctx, tx, fixture.scope, fixture.pin, last, 1); err != nil || got != (UserAnonymizePasswordResetRequestOutputProgressResult{After: last, Exhausted: true}) {
			t.Fatal("exhausted native request page repeated output work", err)
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		if observe() != before {
			t.Fatal("rolled-back request output pages retained erasure, cursor or other-owner changes")
		}
	})
	t.Run("later page failure rolls back preceding fresh output and cursor", func(t *testing.T) {
		tx, err := service.pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		first, err := service.repository.StageUserAnonymizePasswordResetRequestOutputProgress(ctx, tx, fixture.scope, fixture.pin, "", 1)
		if err != nil || first.After != commands[0] || first.Exhausted {
			t.Fatal("stage the preceding native request page", err)
		}
		if _, err := tx.Exec(ctx, `DROP INDEX public.capability_password_reset_delivery_origins`); err != nil {
			t.Fatal("remove origin readiness only inside the rollback fixture", err)
		}
		if got, err := service.repository.StageUserAnonymizePasswordResetRequestOutputProgress(ctx, tx, fixture.scope, fixture.pin, first.After, 1); err == nil || got != (UserAnonymizePasswordResetRequestOutputProgressResult{}) {
			t.Fatal("failed next-page origin readiness returned partial request progress", err)
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		if observe() != before {
			t.Fatal("failed next page retained preceding output erasure or cursor")
		}
	})
	t.Run("hold hides request progress and output", func(t *testing.T) {
		tx, err := service.pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if _, err := tx.Exec(ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=legal_hold_version+1,privacy_epoch=privacy_epoch+1
 WHERE tenant_id=$1 AND user_id=$2`, string(fixture.scope.TenantID), string(fixture.scope.UserID)); err != nil {
			t.Fatal("stage the exact target's temporary fixture hold", err)
		}
		if got, err := service.repository.StageUserAnonymizePasswordResetRequestOutputProgress(ctx, tx, fixture.scope, fixture.pin, "", 1); err != nil || got != (UserAnonymizePasswordResetRequestOutputProgressResult{Held: true}) {
			t.Fatal("held native page exposed request progress or output", err)
		}
	})
	t.Run("page cancellation leaves original custody intact", func(t *testing.T) {
		tx, err := service.pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		stopped, cancel := context.WithCancel(ctx)
		cancel()
		if got, err := service.repository.StageUserAnonymizePasswordResetRequestOutputProgress(stopped, tx, fixture.scope, fixture.pin, "", 1); !errors.Is(err, context.Canceled) || got != (UserAnonymizePasswordResetRequestOutputProgressResult{}) {
			t.Fatal("cancelled request page returned progress", err)
		}
	})
	if observe() != before {
		t.Fatal("request progress changed pre-existing original or lifecycle assertions")
	}
}
