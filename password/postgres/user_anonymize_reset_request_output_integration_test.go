//go:build integration

package passwordpostgres

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Both reset origins are native, committed, and belong to the same admitted
// subject. Only the held anonymization admission is owned by the fixture.
func testNativeResetRequestOutputErasure(t *testing.T, ctx context.Context, service *ResetService, keys *keyring.Provider, fixture nativeResetRequestOutputFixture, captcha committedCaptchaResetPreparationFixture) {
	t.Helper()
	if captcha.commandID == "" || captcha.verifyReplay == nil {
		t.Fatal("missing committed native CAPTCHA reset origin")
	}
	pool := service.pool.Raw()
	for _, source := range []migrations.Source{
		kernel.UserAnonymizeSignupOutputMigrationSource{Version: 506, ValidationVersion: 507},
		kernel.UserAnonymizePasswordChangeOutputMigrationSource{Version: 508, ValidationVersion: 509},
		kernel.UserAnonymizePasswordResetCompletionOutputMigrationSource{Version: 510, ValidationVersion: 511},
	} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal("load the native password custody history", err)
		}
		for _, step := range history {
			if _, err := pool.Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("install the native password custody history", step.Name(), err)
			}
		}
	}
	requestHistory := kernel.UserAnonymizePasswordResetRequestOutputMigrationSource{Version: 514, ValidationVersion: 515}
	testResetOutputPreservesOptionalPhoneGuard(t, ctx, pool, requestHistory)
	history, err := requestHistory.Load(ctx)
	if err != nil {
		t.Fatal("load the request output history", err)
	}
	for _, step := range history {
		if _, err := pool.Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("install the request output history", step.Name(), err)
		}
	}
	scope := fixture.scope
	selection := kernel.UserAnonymizePasswordResetRequestOutputSelection(fixture.pin)
	originalKey, err := base64.RawURLEncoding.DecodeString(string(fixture.result.CommandID))
	if err != nil {
		t.Fatal("decode original reset command ID", err)
	}
	readOutsidePreparation := func() resetDeliveryErasureSnapshot {
		value := readResetDeliveryErasureSnapshot(t, ctx, service.pool, scope.TenantID, originalKey, fixture.effect)
		value.commands = "" // The selected journal's output change is checked separately.
		return value
	}
	setHold := func(held bool) {
		t.Helper()
		// Match the native hold lineage: placing a new hold advances privacy;
		// releasing it advances only the hold version.
		tag, err := pool.Exec(ctx, `UPDATE identity.users SET legal_hold=$3,legal_hold_version=legal_hold_version+1,
 privacy_epoch=privacy_epoch+CASE WHEN $3 THEN 1 ELSE 0 END
 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold IS DISTINCT FROM $3`, string(scope.TenantID), string(scope.UserID), held)
		if err != nil || tag.RowsAffected() != 1 {
			t.Fatal("change the exact fixture hold", err)
		}
	}
	readOrigins := func(after identity.CommandID, missingIndex bool) (UserAnonymizePasswordResetRequestOrigins, error) {
		t.Helper()
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal("begin bounded native reset origin observation", err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if missingIndex {
			if _, err := tx.Exec(ctx, `DROP INDEX public.capability_password_reset_delivery_origins`); err != nil {
				t.Fatal("remove origin index only in rolled-back fixture transaction", err)
			}
		}
		return service.repository.ListUserAnonymizePasswordResetRequestOrigins(ctx, tx, scope, fixture.pin,
			UserAnonymizePasswordResetRequestOriginPage{After: after, Limit: 1})
	}
	collectOrigins := func() map[identity.CommandID]bool {
		t.Helper()
		seen := map[identity.CommandID]bool{}
		var cursor identity.CommandID
		for i := 0; i < 32; i++ {
			page, err := readOrigins(cursor, false)
			if err != nil || page.Held || len(page.Commands) > 1 || (len(page.Commands) == 1 && (page.NextCursor != page.Commands[0] || page.NextCursor <= cursor)) ||
				(len(page.Commands) == 0 && (page.NextCursor != "" || page.HasMore)) {
				t.Fatal("native reset origin page did not preserve the exact exclusive text cursor", err)
			}
			if len(page.Commands) == 1 {
				seen[page.Commands[0]] = true
			}
			if !page.HasMore {
				return seen
			}
			cursor = page.NextCursor
		}
		t.Fatal("real reset origin fixture did not exhaust within its known small corpus")
		return nil
	}
	setHold(true)
	if page, err := readOrigins("", true); err != nil || !page.Held || len(page.Commands) != 0 || page.NextCursor != "" || page.HasMore {
		t.Fatal("held discovery inspected the missing index or exposed origin progress", err)
	}
	setHold(false)
	if page, err := readOrigins("", true); err == nil || page.Held || len(page.Commands) != 0 || page.NextCursor != "" || page.HasMore {
		t.Fatal("missing origin index appeared to be empty custody", err)
	}
	origins := collectOrigins()
	if !origins[fixture.result.CommandID] || !origins[captcha.commandID] || origins[fixture.neutral] {
		t.Fatal("origin discovery lost native recipient provenance or included a neutral request")
	}
	// The older point-plan probe adds opaque same-subject grants. Keep the
	// actual candidate assertions above limited to real native requests.
	testNativeResetRequestOutputProgress(t, ctx, service, fixture, captcha)
	probeNativeResetRequestOutputPlans(t, ctx, service, scope, fixture.result.CommandID, selection)
	originalEffects := readOutsidePreparation()
	type snapshot struct {
		profile                                   int16
		cipher, marker, markerGeneration, history string
		cipherHasGeneration                       bool
	}
	read := func(command identity.CommandID) snapshot {
		t.Helper()
		key, err := base64.RawURLEncoding.DecodeString(string(command))
		if err != nil {
			t.Fatal("decode native reset command ID", err)
		}
		var value snapshot
		if err := pool.QueryRow(ctx, `SELECT preparation_profile,COALESCE(md5(preparation_ciphertext),''),
 COALESCE(password_reset_request_output_erased_cascade_id,''),
 COALESCE(password_reset_request_output_erased_generation::text,''),preparation_ciphertext_generation IS NOT NULL,
 md5((to_jsonb(c)-ARRAY['preparation_ciphertext','preparation_ciphertext_generation',
 'password_reset_request_output_erased_cascade_id','password_reset_request_output_erased_generation'])::text)
 FROM identity.commands c WHERE tenant_id=$1 AND command_id=$2 AND purpose='identity.password.reset-request'`,
			string(scope.TenantID), key).Scan(&value.profile, &value.cipher, &value.marker, &value.markerGeneration, &value.cipherHasGeneration, &value.history); err != nil {
			t.Fatal("read only opaque reset preparation custody", err)
		}
		return value
	}
	stage := func(t *testing.T, command identity.CommandID, want kernel.UserAnonymizePasswordResetRequestOutputStatus, commit bool) {
		t.Helper()
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal("begin bounded native reset disposition", err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		out, err := kernel.StageUserAnonymizePasswordResetRequestOutputErasure(ctx, tx, scope, command, selection)
		if err != nil || out.Status != want {
			t.Fatal("native reset disposition returned the wrong terminal observation", out.Status, err)
		}
		if commit {
			if err := tx.Commit(ctx); err != nil {
				t.Fatal("commit the original bounded disposition", err)
			}
		}
	}
	restarted, err := NewResetService(service.pool, service.config(), keys)
	if err != nil {
		t.Fatal("reconstruct the native reset request service", err)
	}
	verifyOrdinary := func(t *testing.T) {
		t.Helper()
		request, result := fixture.request, fixture.result
		query := identity.RecoveryQuery{
			TenantID: request.TenantID, CommandID: result.CommandID, AnonymousFlowID: string(request.CommandID),
			ActorID: identity.ActorID(request.Caller.Request.Subject.ID), ActorKind: request.Caller.Request.Subject.Kind,
			OperationID: resetRequestOperation().OperationID,
		}
		if replayed, err := restarted.ResetRequest(ctx, request); err != nil || replayed != result {
			t.Fatal("erasure changed the original native keyed reset result", err)
		}
		if recovered, err := restarted.RecoverResetRequest(ctx, query, request.Caller); err != nil || recovered != result {
			t.Fatal("erasure changed original proof-free reset recovery", err)
		}
	}
	for _, origin := range []struct {
		name    string
		command identity.CommandID
		profile int16
		replay  func(*testing.T)
	}{
		{"ordinary", fixture.result.CommandID, 2, verifyOrdinary},
		{"captcha", captcha.commandID, 4, captcha.verifyReplay},
	} {
		t.Log("checking retained native reset profile:", origin.name)
		before := read(origin.command)
		if before.profile != origin.profile || before.cipher == "" || !before.cipherHasGeneration || before.marker != "" {
			t.Fatal("native committed reset did not retain the selected generated output")
		}
		setHold(true)
		stage(t, origin.command, kernel.UserAnonymizePasswordResetRequestOutputHeld, true)
		if read(origin.command) != before {
			t.Fatal("hold changed retained native reset output")
		}
		setHold(false)
		if origin.command == fixture.result.CommandID {
			t.Run("original claim lock does not block disposition", func(t *testing.T) {
				tx, err := pool.Begin(ctx)
				if err != nil {
					t.Fatal("begin bounded original claim witness", err)
				}
				defer func() { _ = tx.Rollback(ctx) }()
				var originalClaim bool
				if err := tx.QueryRow(ctx, `SELECT NOT retired FROM identity.identity_command_id_claims
 WHERE tenant_id=$1 AND command_id=$2 AND purpose='identity.password.reset-request' FOR UPDATE`,
					string(scope.TenantID), originalKey).Scan(&originalClaim); err != nil || !originalClaim {
					t.Fatal("the native original claim was unavailable", err)
				}
				stage(t, origin.command, kernel.UserAnonymizePasswordResetRequestOutputStaged, false)
			})
		} else {
			stage(t, origin.command, kernel.UserAnonymizePasswordResetRequestOutputStaged, false)
		}
		if read(origin.command) != before {
			t.Fatal("rollback changed retained native reset output")
		}
		stage(t, origin.command, kernel.UserAnonymizePasswordResetRequestOutputStaged, true)
		want := before
		want.cipher, want.cipherHasGeneration = "", false
		want.marker, want.markerGeneration = string(scope.CascadeID), "1"
		if read(origin.command) != want {
			t.Fatal("disposition changed more than the original output and exact marker")
		}
		stage(t, origin.command, kernel.UserAnonymizePasswordResetRequestOutputStaged, true)
		origin.replay(t)
		if read(origin.command) != want {
			t.Fatal("cleanup retry or ordinary recovery changed retained native reset history")
		}
	}
	neutral := read(fixture.neutral)
	stage(t, fixture.neutral, kernel.UserAnonymizePasswordResetRequestOutputAbsent, true)
	if read(fixture.neutral) != neutral {
		t.Fatal("neutral reset without recipient provenance was changed")
	}
	if readOutsidePreparation() != originalEffects {
		t.Fatal("disposition or replay changed delivery, grants, audit or unrelated custody")
	}
	probeNativeResetRequestOriginPlans(t, ctx, service, scope)
}

func testResetOutputPreservesOptionalPhoneGuard(t *testing.T, ctx context.Context, pool *pgxpool.Pool, requestHistory migrations.Source) {
	t.Helper()
	// This rollback-only DDL check does not enable phone operations or dispose
	// any rows. It proves preservation across the optional installed predicate.
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal("begin isolated optional history check", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	const definitionSQL = `SELECT pg_catalog.pg_get_triggerdef(oid) FROM pg_catalog.pg_trigger
 WHERE tgrelid='identity.commands'::pg_catalog.regclass AND tgname='identity_command_preparation_immutable'`
	var before, after string
	for _, selection := range []struct {
		source     migrations.Source
		definition *string
	}{
		{kernel.UserAnonymizePhoneResetCompletionOutputMigrationSource{Version: 512, ValidationVersion: 513}, &before},
		{requestHistory, &after},
	} {
		steps, err := selection.source.Load(ctx)
		if err != nil {
			t.Fatal("load the optional predecessor history", err)
		}
		for _, step := range steps {
			if _, err := tx.Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("install the optional predecessor history", step.Name(), err)
			}
		}
		if err := tx.QueryRow(ctx, definitionSQL).Scan(selection.definition); err != nil {
			t.Fatal("inspect the original preparation predicate", err)
		}
	}
	for _, purpose := range []string{"identity.password.signup", "identity.password.change", "identity.password.reset-complete", "identity.phone.password-reset-complete"} {
		if !strings.Contains(before, purpose) || !strings.Contains(after, purpose) {
			t.Fatal("request output history lost an installed password preparation exception")
		}
	}
	if !strings.Contains(after, "password_reset_request_output_erased_cascade_id") {
		t.Fatal("request output history did not append its exact disposition predicate")
	}
}
