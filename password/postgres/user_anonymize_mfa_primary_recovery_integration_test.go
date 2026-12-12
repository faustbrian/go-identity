//go:build integration

package passwordpostgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"slices"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	password "github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
)

func testUserAnonymizeMFAPrimaryRecovery(t *testing.T, ctx context.Context, pool *database.Pool, service *SigninService, original password.SigninResult, sibling identity.CommandID, recovery, foreign password.SigninRecoveryRequest, continuation mfa.PartialAuthContinuation, flow session.PreAuthTransaction) {
	t.Helper()
	commandID := original.Issuance.CommandID
	command, err := base64.RawURLEncoding.Strict().DecodeString(string(commandID))
	if err != nil || len(command) != 16 {
		t.Fatal("the native challenge did not retain its command identity")
	}
	scope, selection := userAnonymizeMaterialPendingFixture(t, ctx, pool, password.CredentialKey{TenantID: signinTestTenant, SubjectID: signinTestUser}, command)
	list := func(selected kernel.UserAnonymizeCascadeScope, after identity.CommandID, limit int) (UserAnonymizeMFAPrimaryOrigins, error) {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal("begin native origin discovery", err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		start := time.Now()
		result, err := service.repository.ListUserAnonymizeMFAPrimaryOrigins(ctx, tx, selected, selection, UserAnonymizeMFAPrimaryOriginPage{After: after, Limit: limit})
		if err == nil && !result.Held {
			t.Logf("native admitted MFA discovery including readiness: %s (%d results)", time.Since(start), len(result.Commands))
		}
		return result, err
	}
	empty := func(got UserAnonymizeMFAPrimaryOrigins) bool {
		return len(got.Commands) == 0 && got.NextCursor == "" && !got.HasMore
	}
	stage := func(selected kernel.UserAnonymizeCascadeScope, id identity.CommandID, commit bool) (UserAnonymizeMFAPrimaryRecordDisposition, error) {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal("begin native disposal", err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		result, err := service.StageUserAnonymizeMFAPrimaryRecordErasure(ctx, tx, selected, selection, id)
		if err == nil && commit {
			err = tx.Commit(ctx)
		}
		return result, err
	}
	status := func(expectedDisposed bool) [32]byte {
		t.Helper()
		var disposed bool
		var digest []byte
		var sessions, children, continuations int
		if err := pool.Raw().QueryRow(ctx, `SELECT record IS NULL,record_digest,
 (SELECT count(*) FROM signin_sessions.sessions),
 (SELECT count(*) FROM public.capability_identity_one_use),
 (SELECT count(*) FROM identity_mfa.continuations)
 FROM identity_password.mfa_primary_records WHERE proof_id=$1`, string(commandID)).Scan(&disposed, &digest, &sessions, &children, &continuations); err != nil || disposed != expectedDisposed || len(digest) != 32 || sessions != 0 || children != 2 || continuations != 2 {
			t.Fatal("retention changed the wrong native state", err)
		}
		return [32]byte(digest)
	}
	assertRecovery := func(custody string) {
		t.Helper()
		start := time.Now()
		got, err := service.RecoverSignin(ctx, recovery)
		if err != nil || got.Validate() != nil || got.State != auth.SignInStateChallengeRequired || got.Challenge.ID != original.Challenge.ID || !got.Challenge.ExpiresAt.Equal(original.Challenge.ExpiresAt) || got.Challenge.Proof != (capability.Proof{}) || got.SessionID != "" || got.Issuance.Token != (session.Token{}) || got.CSRFToken != (session.CSRFToken{}) || !got.Issuance.Replayed || got.Issuance.CommandID != commandID {
			t.Fatalf("%s challenge must recover original metadata without credentials: %v", custody, err)
		}
		t.Logf("%s native challenge recovery including policy and PostgreSQL: %s", custody, time.Since(start))
	}
	before := status(false)
	if got, err := stage(scope, commandID, true); err != nil || got != UserAnonymizeMFAPrimaryRecordHeld {
		t.Fatal("live hold did not prevent looking at the primary payload before optional migration", err)
	}
	if got, err := list(scope, "", 1); err != nil || !got.Held || !empty(got) {
		t.Fatal("hold must precede discovery and its index readiness", err)
	}
	if status(false) != before {
		t.Fatal("held primary changed")
	}
	source := UserAnonymizeMFAPrimaryRecordMigrationSource{Base: MigrationSource{}, AddVersion: 400, ValidateVersion: 401, CutoverVersion: 402}
	history, err := source.Load(ctx)
	if err != nil {
		t.Fatal("read optional MFA primary migration", err)
	}
	for _, migration := range history {
		if migration.Version() >= 400 {
			if _, err := pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
				t.Fatal("install optional MFA primary retention", err)
			}
		}
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), string(scope.UserID)); err != nil {
		t.Fatal("release the fixture's current hold", err)
	}
	if got, err := list(scope, "", 1); err == nil || got.Held || !empty(got) {
		t.Fatal("missing discovery index must not look like exhaustion", err)
	}
	if _, err := pool.Raw().Exec(ctx, `CREATE INDEX mfa_primary_records_user_anonymize_origins ON identity_password.mfa_primary_records(tenant_id,user_id,command_id)`); err != nil {
		t.Fatal("install wrong definition in the isolated fixture", err)
	}
	if got, err := list(scope, "", 1); err == nil || got.Held || !empty(got) {
		t.Fatal("same-named index with no retained predicate was accepted", err)
	}
	if _, err := pool.Raw().Exec(ctx, `DROP INDEX identity_password.mfa_primary_records_user_anonymize_origins`); err != nil {
		t.Fatal("remove the isolated fixture index", err)
	}
	indexSource := UserAnonymizeMFAPrimaryOriginsMigrationSource{Base: source, Version: 403}
	indexHistory, err := indexSource.Load(ctx)
	if err != nil {
		t.Fatal("load native discovery index migration", err)
	}
	if _, err := pool.Raw().Exec(ctx, indexHistory[len(indexHistory)-1].UpSQL()); err != nil {
		t.Fatal("install native discovery index outside a transaction", err)
	}
	wrong := scope
	wrong.Generation++
	if got, err := list(wrong, "", 1); err == nil || got.Held || !empty(got) {
		t.Fatal("unadmitted generation read original history", err)
	}
	pageOrder := []identity.CommandID{commandID, sibling}
	slices.SortFunc(pageOrder, func(a, b identity.CommandID) int {
		left, _ := base64.RawURLEncoding.Strict().DecodeString(string(a))
		right, _ := base64.RawURLEncoding.Strict().DecodeString(string(b))
		return bytes.Compare(left, right)
	})
	if got, err := list(scope, "", 1); err != nil || got.Held || !got.HasMore || got.NextCursor != pageOrder[0] || !slices.Equal(got.Commands, pageOrder[:1]) {
		t.Fatal("first native page lost exact binary order or lookahead", err)
	}
	if got, err := list(scope, pageOrder[0], 1); err != nil || got.Held || got.HasMore || got.NextCursor != pageOrder[1] || !slices.Equal(got.Commands, pageOrder[1:]) {
		t.Fatal("next native page did not preserve the exclusive cursor", err)
	}
	if got, err := list(scope, pageOrder[1], 1); err != nil || got.Held || !empty(got) {
		t.Fatal("exhausted native page returned another original", err)
	}
	probeUserAnonymizeMFAPrimaryOriginsPlans(t, ctx, pool, scope)
	for range 3 {
		assertRecovery("retained")
	}
	missing, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := stage(scope, missing, true); err == nil || got != 0 {
		t.Fatal("a missing original was treated as successful disposal", err)
	}
	probeUserAnonymizeMFAPrimaryQueries(t, ctx, pool, scope, selection, commandID, command, before)
	if got, err := stage(scope, commandID, false); err != nil || got != UserAnonymizeMFAPrimaryRecordStaged {
		t.Fatal("the original challenge could not stage disposal", err)
	}
	if status(false) != before {
		t.Fatal("rollback changed the original primary")
	}
	for range 2 {
		if got, err := stage(scope, commandID, true); err != nil || got != UserAnonymizeMFAPrimaryRecordStaged {
			t.Fatal("exact disposal or its retry failed", err)
		}
		if status(true) != before {
			t.Fatal("erasure changed the immutable primary digest")
		}
		assertRecovery("disposed")
	}
	if got, err := list(scope, "", 32); err != nil || got.Held || got.HasMore || got.NextCursor != sibling || !slices.Equal(got.Commands, []identity.CommandID{sibling}) {
		t.Fatal("discovery did not exclude the disposed primary and preserve its sibling", err)
	}
	if denied, err := service.RecoverSignin(ctx, foreign); err == nil || denied.Challenge != (password.MFAChallengeResult{}) {
		t.Fatal("disposal granted another browser the original challenge")
	}
	if _, err := service.ReadMFAPasswordPrimary(ctx, original.Challenge.Proof, continuation, flow, recovery.Caller); err == nil {
		t.Fatal("a retired primary remained usable for live authentication")
	}
}
