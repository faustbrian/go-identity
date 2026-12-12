//go:build integration

package passwordpostgres

import (
	"context"
	"encoding/base64"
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

func testUserAnonymizeMFAPrimaryRecovery(t *testing.T, ctx context.Context, pool *database.Pool, service *SigninService, original password.SigninResult, recovery, foreign password.SigninRecoveryRequest, continuation mfa.PartialAuthContinuation, flow session.PreAuthTransaction) {
	t.Helper()
	commandID := original.Issuance.CommandID
	command, err := base64.RawURLEncoding.Strict().DecodeString(string(commandID))
	if err != nil || len(command) != 16 {
		t.Fatal("the native challenge did not retain its command identity")
	}
	scope, selection := userAnonymizeMaterialPendingFixture(t, ctx, pool, password.CredentialKey{TenantID: signinTestTenant, SubjectID: signinTestUser}, command)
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
 FROM identity_password.mfa_primary_records WHERE proof_id=$1`, string(commandID)).Scan(&disposed, &digest, &sessions, &children, &continuations); err != nil || disposed != expectedDisposed || len(digest) != 32 || sessions != 0 || children != 1 || continuations != 1 {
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
	if denied, err := service.RecoverSignin(ctx, foreign); err == nil || denied.Challenge != (password.MFAChallengeResult{}) {
		t.Fatal("disposal granted another browser the original challenge")
	}
	if _, err := service.ReadMFAPasswordPrimary(ctx, original.Challenge.Proof, continuation, flow, recovery.Caller); err == nil {
		t.Fatal("a retired primary remained usable for live authentication")
	}
}
