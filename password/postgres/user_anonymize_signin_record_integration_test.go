//go:build integration

package passwordpostgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"slices"
	"testing"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	primitive "github.com/faustbrian/go-password/v2"
	database "github.com/faustbrian/go-postgres"
)

func TestUserAnonymizeSigninRecordErasureNative(t *testing.T) {
	testNativeSigninPhaseIntegration(t, "user anonymize signin record")
}

func testNativeUserAnonymizeSigninRecord(t *testing.T, ctx context.Context, pool *database.Pool, policy primitive.Policy, crypto *primitive.Service, hash primitive.EncodedHash, storage sessionpg.Config, profile sessionpg.IdentifierAdmissionConfig) {
	t.Helper()
	service, config := publicSigninFixture(t, pool, policy, crypto, hash, storage, profile)
	repository, err := NewRepository(pool, config.Repository)
	if err != nil {
		t.Fatal("construct the native password repository", err)
	}
	signin := func() (password.SigninRequest, password.SigninResult) {
		t.Helper()
		request := passwordLastLoginMethodRequest(t, ctx, pool, config)
		result, err := service.Signin(ctx, request)
		if err != nil || result.State != auth.SignInStateAuthenticated || result.Issuance.CommitOutcome != identity.CommitOutcomeCommitted || result.SessionID == "" {
			t.Fatal("native password signin did not commit", err)
		}
		return request, result
	}
	request, original := signin()
	_, sibling := signin()
	if original.Issuance.CommandID == sibling.Issuance.CommandID || original.SessionID == sibling.SessionID {
		t.Fatal("the two genuine signins did not retain independent custody")
	}
	assertProof := func(id identity.CommandID, retained bool) {
		t.Helper()
		proof, err := repository.SignInAuthentication(ctx, auth.ProofID(id))
		if retained {
			if err != nil || proof.Proof.ID != auth.ProofID(id) || proof.Proof.Subject != string(signinTestUser) {
				t.Fatal("the original signed signin record is missing", err)
			}
			return
		}
		if !errors.Is(err, auth.ErrInvalidProof) || proof.Proof.ID != "" || len(proof.Signature) != 0 {
			t.Fatal("disposed signin record remained eligible as an authentication proof", err)
		}
	}
	originalID := original.Issuance.CommandID
	assertProof(originalID, true)
	assertProof(sibling.Issuance.CommandID, true)
	recovery := password.SigninRecoveryRequest{Recovery: original.Recovery, Cookie: request.Cookie, Caller: request.Caller, Origin: request.Origin, Network: request.Network, Device: request.Device}
	assertRecovery := func() {
		t.Helper()
		result, err := service.RecoverSignin(ctx, recovery)
		if err != nil || result.Issuance.CommitOutcome != identity.CommitOutcomeCommitted || !result.Issuance.Replayed || result.SessionID != original.SessionID || result.Issuance.Token != (session.Token{}) || result.CSRFToken != (session.CSRFToken{}) {
			t.Fatal("historical recovery changed the committed receipt or returned new credentials", err)
		}
	}
	assertRecovery()
	command, err := base64.RawURLEncoding.Strict().DecodeString(string(originalID))
	if err != nil || len(command) != 16 {
		t.Fatal("genuine signin did not retain its command identity")
	}
	// Admission is the same local-only native-consumer fixture used by verifier
	// erasure. Both signed records and their recovery come from actual signins.
	scope, selection := userAnonymizeMaterialPendingFixture(t, ctx, pool, password.CredentialKey{TenantID: request.TenantID, SubjectID: signinTestUser}, command)
	list := func(after identity.CommandID, limit int) (UserAnonymizeSigninRecordOrigins, error) {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal("begin native discovery work", err)
		}
		defer tx.Rollback(ctx)
		return repository.ListUserAnonymizeSigninRecordOrigins(ctx, tx, scope, selection, UserAnonymizeSigninRecordOriginPage{After: after, Limit: limit})
	}
	stage := func(selected kernel.UserAnonymizeCascadeScope, id identity.CommandID, commit bool) (UserAnonymizeSigninRecordDisposition, error) {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal("begin native disposal work", err)
		}
		defer tx.Rollback(ctx)
		result, err := repository.StageUserAnonymizeSigninRecordErasure(ctx, tx, selected, selection, id)
		if err != nil || !commit {
			return result, err
		}
		return result, tx.Commit(ctx)
	}
	if outcome, err := stage(scope, originalID, true); err != nil || outcome != UserAnonymizeSigninRecordHeld {
		t.Fatal("live hold must defer erasure before the optional schema is read", err)
	}
	if page, err := list("", 1); err != nil || !page.Held || len(page.Commands) != 0 || page.NextCursor != "" || page.HasMore {
		t.Fatal("live hold must defer origin discovery before index readiness", err)
	}
	assertProof(originalID, true)
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), string(scope.UserID)); err != nil {
		t.Fatal("lawfully release the fixture's current hold", err)
	}
	if outcome, err := stage(scope, originalID, true); err == nil || outcome != 0 {
		t.Fatal("uninstalled disposal storage reported an erasure outcome", err)
	}
	if page, err := list("", 1); err == nil || len(page.Commands) != 0 || page.NextCursor != "" || page.HasMore || page.Held {
		t.Fatal("uninstalled discovery index was reported as an empty page", err)
	}
	assertProof(originalID, true)
	index := UserAnonymizeSigninRecordOriginsMigrationSource{Base: MigrationSource{}, Version: 399}
	source := UserAnonymizeSigninRecordMigrationSource{Base: index, AddVersion: 400, ValidateVersion: 401, CutoverVersion: 402}
	history, err := source.Load(ctx)
	if err != nil {
		t.Fatal("load the optional signed-record migration", err)
	}
	for _, migration := range history {
		if migration.Version() >= 399 {
			if _, err := pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
				t.Fatal("install the optional signed-record migration", err)
			}
		}
	}
	assertProof(originalID, true)
	ordered := []identity.CommandID{originalID, sibling.Issuance.CommandID}
	slices.SortFunc(ordered, func(a, b identity.CommandID) int {
		left, _ := base64.RawURLEncoding.DecodeString(string(a))
		right, _ := base64.RawURLEncoding.DecodeString(string(b))
		return bytes.Compare(left, right)
	})
	if page, err := list("", 1); err != nil || !slices.Equal(page.Commands, ordered[:1]) || page.NextCursor != ordered[0] || !page.HasMore || page.Held {
		t.Fatal("first discovery page did not preserve the exact binary cursor and lookahead", err)
	}
	if page, err := list(ordered[0], 1); err != nil || !slices.Equal(page.Commands, ordered[1:]) || page.NextCursor != ordered[1] || page.HasMore || page.Held {
		t.Fatal("discovery replayed the exclusive cursor or omitted the other original", err)
	}
	foreign := scope
	foreign.TenantID = "other-signin-record-tenant"
	if outcome, err := stage(foreign, originalID, true); err == nil || outcome != 0 {
		t.Fatal("a foreign cascade reported a disposal outcome", err)
	}
	missing, err := identity.NewCommandID()
	if err != nil {
		t.Fatal("allocate the unobserved command identity", err)
	}
	if outcome, err := stage(scope, missing, true); !errors.As(err, new(identity.ConflictError)) || outcome != 0 {
		t.Fatal("a missing original was treated as confirmed erasure", err)
	}
	probeUserAnonymizeSigninRecordPlans(t, ctx, pool, scope, selection, originalID)
	if outcome, err := stage(scope, originalID, false); err != nil || outcome != UserAnonymizeSigninRecordStaged {
		t.Fatal("the exact unheld generation did not stage erasure", err)
	}
	assertProof(originalID, true)
	for range 2 {
		if outcome, err := stage(scope, originalID, true); err != nil || outcome != UserAnonymizeSigninRecordStaged {
			t.Fatal("committed exact disposal or original retry did not settle", err)
		}
		assertProof(originalID, false)
		assertProof(sibling.Issuance.CommandID, true)
		assertRecovery()
		if page, err := list("", 2); err != nil || len(page.Commands) != 1 || page.Commands[0] != sibling.Issuance.CommandID || page.NextCursor != sibling.Issuance.CommandID || page.HasMore || page.Held {
			t.Fatal("origin discovery retained the disposed proof or lost its genuine sibling", err)
		}
	}
}
