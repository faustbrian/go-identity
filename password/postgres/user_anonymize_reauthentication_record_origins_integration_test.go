//go:build integration

package passwordpostgres

import (
	"context"
	"encoding/base64"
	"errors"
	"reflect"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	password "github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	primitive "github.com/faustbrian/go-password/v2"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

func TestUserAnonymizeReauthenticationRecordOriginsNative(t *testing.T) {
	testNativeSigninPhaseIntegration(t, "reauthentication record origins", testNativeReauthenticationRecordOrigins)
}

func testNativeReauthenticationRecordOrigins(t *testing.T, ctx context.Context, pool *database.Pool, _ *SignupService, config SignupConfig, _ *keyring.Provider, _ func(string, byte) password.SignupRequest) {
	t.Helper()
	policy := config.Repository.HashPolicy
	crypto, err := primitive.New(policy)
	if err != nil {
		t.Fatal(err)
	}
	hash, err := crypto.Hash(ctx, []byte(" synthetic-password "))
	if err != nil {
		t.Fatal("prepare the existing native producer's dummy verifier", err)
	}
	profile := sessionpg.IdentifierAdmissionConfig{GlobalAuthorityID: "signin-deployment", PolicyNamespace: "users", Audience: "backend", AuthenticationMethod: "password", CredentialKind: identity.CredentialPassword, CredentialOwner: "identity/password"}
	// This is the existing real Verify/consumption/erasure/recovery journey,
	// unchanged. It leaves one genuine retained sibling and two disposed originals.
	testNativeUserAnonymizeReauthenticationRecord(t, ctx, pool, policy, crypto, hash, config.Session, profile)
	repository, err := NewRepository(pool, config.Repository)
	if err != nil {
		t.Fatal(err)
	}
	var scope kernel.UserAnonymizeCascadeScope
	var selection UserAnonymizeMaterialSelection
	var fingerprint []byte
	if err := pool.Raw().QueryRow(ctx, `SELECT g.tenant_id,g.user_id,g.cascade_id,g.generation::bigint,
 c.contract_version,c.contract_fingerprint,g.retention_policy_version::bigint
 FROM identity.user_anonymize_cascades g JOIN identity.user_anonymize_consumers c USING(tenant_id,cascade_id,generation)
 WHERE c.consumer_id='identity/password' AND g.user_id=$1`, string(signinTestUser)).Scan(
		&scope.TenantID, &scope.UserID, &scope.CascadeID, &scope.Generation, &selection.Contract.Version, &fingerprint, &selection.RetentionPolicyVersion,
	); err != nil || len(fingerprint) != 32 {
		t.Fatal("read the existing fixture's exact frozen admission", err)
	}
	copy(selection.Contract.Fingerprint[:], fingerprint)
	var siblingRaw []byte
	if err := pool.Raw().QueryRow(ctx, `SELECT command_id FROM identity_password.reauthentication_records WHERE tenant_id=$1 AND user_id=$2 AND record IS NOT NULL`, string(scope.TenantID), string(scope.UserID)).Scan(&siblingRaw); err != nil {
		t.Fatal("existing native fixture did not leave its genuine retained sibling", err)
	}
	sibling := identity.CommandID(base64.RawURLEncoding.EncodeToString(siblingRaw))
	list := func(selected kernel.UserAnonymizeCascadeScope, pin UserAnonymizeMaterialSelection, page UserAnonymizeReauthenticationRecordOriginPage) (UserAnonymizeReauthenticationRecordOrigins, error) {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		return repository.ListUserAnonymizeReauthenticationRecordOrigins(ctx, tx, selected, pin, page)
	}
	assertZero := func(got UserAnonymizeReauthenticationRecordOrigins, err error) {
		t.Helper()
		if err == nil || !reflect.DeepEqual(got, UserAnonymizeReauthenticationRecordOrigins{}) {
			t.Fatal("rejected discovery returned progress", err)
		}
	}
	hold := func(held bool) {
		t.Helper()
		// Kernel anonymizedExportHoldMatches counts placements separately from
		// releases: only a newly placed hold advances the privacy epoch.
		tag, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=$3,legal_hold_version=legal_hold_version+1,
 privacy_epoch=privacy_epoch+CASE WHEN $3 THEN 1 ELSE 0 END
 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold<>$3 AND privacy_disposition='anonymization-pending'`, string(scope.TenantID), string(scope.UserID), held)
		if err != nil || tag.RowsAffected() != 1 {
			t.Fatal("transition the fixture's current lawful hold", err)
		}
	}
	hold(true)
	if got, err := list(scope, selection, UserAnonymizeReauthenticationRecordOriginPage{Limit: 1}); err != nil || !reflect.DeepEqual(got, UserAnonymizeReauthenticationRecordOrigins{Held: true}) {
		t.Fatal("held discovery touched an uninstalled origin index", err)
	}
	hold(false)
	assertZero(list(scope, selection, UserAnonymizeReauthenticationRecordOriginPage{Limit: 1}))
	base := UserAnonymizeReauthenticationRecordMigrationSource{Base: nativeSelfActionProofHistory(), AddVersion: 400, ValidateVersion: 401, CutoverVersion: 402}
	source := UserAnonymizeReauthenticationRecordOriginsMigrationSource{Base: base, Version: 403}
	history, err := source.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	install := func() {
		t.Helper()
		if _, err := pool.Raw().Exec(ctx, history[len(history)-1].UpSQL()); err != nil {
			t.Fatal("install the additive native retained-proof seek", err)
		}
	}
	install()
	if got, err := list(scope, selection, UserAnonymizeReauthenticationRecordOriginPage{Limit: 1}); err != nil || !reflect.DeepEqual(got, UserAnonymizeReauthenticationRecordOrigins{Commands: []identity.CommandID{sibling}, NextCursor: sibling}) {
		t.Fatal("discovery did not isolate the real retained sibling from disposed native originals", err)
	}
	if got, err := list(scope, selection, UserAnonymizeReauthenticationRecordOriginPage{After: sibling, Limit: 32}); err != nil || !reflect.DeepEqual(got, UserAnonymizeReauthenticationRecordOrigins{}) {
		t.Fatal("exclusive native tail cursor returned progress", err)
	}
	for _, variant := range []struct {
		name string
		edit func(*kernel.UserAnonymizeCascadeScope, *UserAnonymizeMaterialSelection)
	}{
		{"foreign tenant", func(s *kernel.UserAnonymizeCascadeScope, _ *UserAnonymizeMaterialSelection) {
			s.TenantID = "other-proof-tenant"
		}},
		{"foreign subject", func(s *kernel.UserAnonymizeCascadeScope, _ *UserAnonymizeMaterialSelection) {
			s.UserID = "other-proof-subject"
		}},
		{"generation", func(s *kernel.UserAnonymizeCascadeScope, _ *UserAnonymizeMaterialSelection) { s.Generation++ }},
		{"contract", func(_ *kernel.UserAnonymizeCascadeScope, p *UserAnonymizeMaterialSelection) { p.Contract.Version++ }},
		{"retention", func(_ *kernel.UserAnonymizeCascadeScope, p *UserAnonymizeMaterialSelection) {
			p.RetentionPolicyVersion++
		}},
		{"fingerprint", func(_ *kernel.UserAnonymizeCascadeScope, p *UserAnonymizeMaterialSelection) {
			p.Contract.Fingerprint[0]++
		}},
	} {
		t.Run(variant.name, func(t *testing.T) {
			selected, pin := scope, selection
			variant.edit(&selected, &pin)
			assertZero(list(selected, pin, UserAnonymizeReauthenticationRecordOriginPage{Limit: 1}))
		})
	}
	// Index existence alone is not readiness: changed order, predicate and
	// interrupted-build validity must all fail before the candidate query.
	for _, definition := range []string{
		`CREATE INDEX reauthentication_records_user_anonymize_origins ON identity_password.reauthentication_records(tenant_id,command_id,user_id) WHERE record IS NOT NULL AND purpose='identity.password.verify'`,
		`CREATE INDEX reauthentication_records_user_anonymize_origins ON identity_password.reauthentication_records(tenant_id,user_id,command_id) WHERE record IS NOT NULL`,
	} {
		if _, err := pool.Raw().Exec(ctx, `DROP INDEX identity_password.reauthentication_records_user_anonymize_origins; `+definition); err != nil {
			t.Fatal(err)
		}
		assertZero(list(scope, selection, UserAnonymizeReauthenticationRecordOriginPage{Limit: 1}))
	}
	if _, err := pool.Raw().Exec(ctx, `DROP INDEX identity_password.reauthentication_records_user_anonymize_origins`); err != nil {
		t.Fatal(err)
	}
	install()
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `UPDATE pg_catalog.pg_index SET indisvalid=false WHERE indexrelid='identity_password.reauthentication_records_user_anonymize_origins'::regclass`); err != nil {
		t.Fatal(err)
	}
	got, err := repository.ListUserAnonymizeReauthenticationRecordOrigins(ctx, tx, scope, selection, UserAnonymizeReauthenticationRecordOriginPage{Limit: 1})
	assertZero(got, err)
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	probeUserAnonymizeReauthenticationRecordOrigins(t, ctx, pool, repository, scope, selection)
	// Discovery selects the original command, never the consuming command. The
	// existing exact writer separately requires that original's committed journal.
	for range 2 {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		result, err := repository.StageUserAnonymizeReauthenticationRecordErasure(ctx, tx, scope, selection, sibling)
		if err != nil || result != UserAnonymizeReauthenticationRecordStaged {
			_ = tx.Rollback(ctx)
			t.Fatal("discovered genuine sibling failed exact native erasure or retry", err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		if record, err := repository.Reauthentication(ctx, auth.ProofID(sibling)); !errors.Is(err, auth.ErrInvalidProof) || record.Proof != (auth.ReauthenticationProof{}) || len(record.Signature) != 0 {
			t.Fatal("disposed discovered sibling remained authentication evidence", err)
		}
		if got, err := list(scope, selection, UserAnonymizeReauthenticationRecordOriginPage{Limit: 32}); err != nil || !reflect.DeepEqual(got, UserAnonymizeReauthenticationRecordOrigins{}) {
			t.Fatal("native payload disposal did not remove the sibling from discovery", err)
		}
	}
	closed, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := closed.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	assertZero(repository.ListUserAnonymizeReauthenticationRecordOrigins(ctx, closed, scope, selection, UserAnonymizeReauthenticationRecordOriginPage{Limit: 1}))
	unbounded, cancel := context.WithCancel(context.Background())
	defer cancel()
	assertZero(repository.ListUserAnonymizeReauthenticationRecordOrigins(unbounded, nil, scope, selection, UserAnonymizeReauthenticationRecordOriginPage{Limit: 1}))
	canceled, stop := context.WithTimeout(ctx, time.Second)
	stop()
	assertZero(repository.ListUserAnonymizeReauthenticationRecordOrigins(canceled, nil, scope, selection, UserAnonymizeReauthenticationRecordOriginPage{Limit: 1}))
}
