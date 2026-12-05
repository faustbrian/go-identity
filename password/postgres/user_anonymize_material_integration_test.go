//go:build integration

package passwordpostgres

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	password "github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

func TestUserAnonymizeMaterialErasureNative(t *testing.T) {
	testNativeSigninPhaseIntegration(t, "user anonymize material", testUserAnonymizeMaterialErasure)
}

func testUserAnonymizeMaterialErasure(t *testing.T, ctx context.Context, pool *database.Pool, service *SignupService, config SignupConfig, _ *keyring.Provider, fresh func(string, byte) password.SignupRequest) {
	t.Helper()
	request := fresh("erase-current-material@example.test", 'E')
	original, err := service.Signup(ctx, request)
	if err != nil || original.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("genuine native signup did not create its material", err)
	}
	neutralRequest := fresh(string(request.Email), 'F')
	neutral, err := service.Signup(ctx, neutralRequest)
	if err != nil || neutral.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("genuine neutral signup history unavailable", err)
	}
	var subject string
	if err := pool.Raw().QueryRow(ctx, `SELECT user_id FROM identity.registration_bindings WHERE command_id=$1`, base64Command(t, original.Recovery)).Scan(&subject); err != nil {
		t.Fatal("read the genuine registration's selected subject", err)
	}
	repository, err := NewRepository(pool, config.Repository)
	if err != nil {
		t.Fatal(err)
	}
	key := password.CredentialKey{TenantID: request.TenantID, SubjectID: identity.UserID(subject)}
	if _, err := repository.ReadPasswordCredential(ctx, key); err != nil {
		t.Fatal("active material must remain readable before the optional migration", err)
	}
	scope, selection := userAnonymizeMaterialPendingFixture(t, ctx, pool, key, base64Command(t, original.Recovery))
	// Another subject and the same subject in another tenant both retain real
	// verifier material. No anonymization owner is admitted for either one.
	if _, err := pool.Raw().Exec(ctx, `WITH other_user AS (
 INSERT INTO identity.users(tenant_id,user_id,status,version)
 VALUES('other-material-tenant',$1,'active',1) RETURNING tenant_id,user_id
 ), other_reference AS (
 INSERT INTO identity.credential_references(tenant_id,user_id,credential_id,kind,owner,version,enabled)
 SELECT tenant_id,user_id,'password',1,'identity/password',1,true FROM other_user RETURNING tenant_id,user_id
 ) INSERT INTO identity_password.credentials(tenant_id,user_id,credential_id,version,algorithm,encoded_hash)
 SELECT o.tenant_id,p.user_id,p.credential_id,p.version,p.algorithm,p.encoded_hash
 FROM identity_password.credentials p JOIN other_reference o USING(user_id) WHERE p.tenant_id=$2 AND p.user_id=$1`, subject, string(request.TenantID)); err != nil {
		t.Fatal("seed the separate tenant's ordinary material", err)
	}
	readHistory := func() string {
		t.Helper()
		var digest string
		if err := pool.Raw().QueryRow(ctx, `SELECT md5(COALESCE(jsonb_agg(to_jsonb(c) ORDER BY tenant_id,purpose,command_id)::text,'')) FROM identity.commands c`).Scan(&digest); err != nil {
			t.Fatal("read immutable positive and neutral command history", err)
		}
		return digest
	}
	history := readHistory()
	stage := func(selected kernel.UserAnonymizeCascadeScope, pin UserAnonymizeMaterialSelection, commit bool) (UserAnonymizeMaterialResult, error) {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		result, err := repository.StageUserAnonymizeMaterialErasure(ctx, tx, selected, pin)
		if err != nil || !commit {
			return result, err
		}
		if err := tx.Commit(ctx); err != nil {
			return UserAnonymizeMaterialResult{}, err
		}
		return result, nil
	}
	held, err := stage(scope, selection, true)
	if err != nil || held.Status != UserAnonymizeMaterialHeld || held.CredentialID != "" || held.Version != 0 {
		t.Fatal("the current lawful hold did not defer verifier inspection and erasure", err)
	}
	var erased bool
	if err := pool.Raw().QueryRow(ctx, `SELECT encoded_hash IS NULL FROM identity_password.credentials WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), subject).Scan(&erased); err != nil || erased {
		t.Fatal("held material changed", err)
	}
	// The held call above ran before any erasure columns existed, proving the
	// live hold is checked before current material is inspected.
	materialHistory, err := (UserAnonymizeMaterialMigrationSource{Base: MigrationSource{}, AddVersion: 400, ValidateVersion: 401, CutoverVersion: 402}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, migration := range materialHistory {
		if migration.Version() >= 400 {
			if _, err := pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
				t.Fatal("install the forward-only current-material state", err)
			}
		}
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), subject); err != nil {
		t.Fatal("lawfully release the fixture's current hold", err)
	}
	for _, variant := range []struct {
		name string
		edit func(*kernel.UserAnonymizeCascadeScope, *UserAnonymizeMaterialSelection)
	}{
		{"generation", func(s *kernel.UserAnonymizeCascadeScope, _ *UserAnonymizeMaterialSelection) { s.Generation++ }},
		{"cascade", func(s *kernel.UserAnonymizeCascadeScope, _ *UserAnonymizeMaterialSelection) {
			s.CascadeID, _ = identity.NewCascadeID()
		}},
		{"tenant", func(s *kernel.UserAnonymizeCascadeScope, _ *UserAnonymizeMaterialSelection) {
			s.TenantID = "other-material-tenant"
		}},
		{"subject", func(s *kernel.UserAnonymizeCascadeScope, _ *UserAnonymizeMaterialSelection) {
			s.UserID = signinTestUser
		}},
		{"contract", func(_ *kernel.UserAnonymizeCascadeScope, p *UserAnonymizeMaterialSelection) { p.Contract.Version++ }},
		{"fingerprint", func(_ *kernel.UserAnonymizeCascadeScope, p *UserAnonymizeMaterialSelection) {
			p.Contract.Fingerprint[0]++
		}},
		{"retention", func(_ *kernel.UserAnonymizeCascadeScope, p *UserAnonymizeMaterialSelection) {
			p.RetentionPolicyVersion++
		}},
	} {
		t.Run(variant.name, func(t *testing.T) {
			selected, pin := scope, selection
			variant.edit(&selected, &pin)
			if got, err := stage(selected, pin, true); err == nil || got != (UserAnonymizeMaterialResult{}) {
				t.Fatal("nonmatching admitted work reported success", err)
			}
		})
	}
	staged, err := stage(scope, selection, false)
	if err != nil || staged.Status != UserAnonymizeMaterialStaged || staged.CredentialID != "password" || staged.Version != 1 {
		t.Fatal("the exact unheld generation did not stage current verifier erasure", err)
	}
	if err := pool.Raw().QueryRow(ctx, `SELECT encoded_hash IS NULL FROM identity_password.credentials WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), subject).Scan(&erased); err != nil || erased {
		t.Fatal("a later caller rollback lost the original material", err)
	}
	committed, err := stage(scope, selection, true)
	if err != nil || committed != staged {
		t.Fatal("fresh work did not commit the same exact material outcome", err)
	}
	repeated, err := stage(scope, selection, true)
	if err != nil || repeated != committed {
		t.Fatal("a committed exact retry lost its original retained material identity", err)
	}
	var retained bool
	if err := pool.Raw().QueryRow(ctx, `SELECT p.encoded_hash IS NULL AND p.credential_id='password' AND p.version=1 AND c.version=p.version
 FROM identity_password.credentials p JOIN identity.credential_references c USING(tenant_id,user_id,credential_id)
 WHERE p.tenant_id=$1 AND p.user_id=$2`, string(scope.TenantID), subject).Scan(&retained); err != nil || !retained {
		t.Fatal("verifier erasure deleted structural signup custody or advanced material version", err)
	}
	if got, err := repository.ReadPasswordCredential(ctx, key); !errors.Is(err, password.ErrCredentialAbsent) || got.EncodedHash().String() != "" {
		t.Fatal("erased material remained eligible for fresh password authentication", err)
	}
	for _, other := range []password.CredentialKey{
		{TenantID: scope.TenantID, SubjectID: signinTestUser},
		{TenantID: "other-material-tenant", SubjectID: scope.UserID},
	} {
		if _, err := repository.ReadPasswordCredential(ctx, other); err != nil {
			t.Fatal("another subject or tenant lost its current material", err)
		}
	}
	for _, original := range []struct {
		request password.SignupRequest
		result  password.SignupResult
	}{{request, original}, {neutralRequest, neutral}} {
		recovery := password.SignupRecoveryRequest{Recovery: original.result.Recovery, Cookie: original.request.Cookie, Caller: original.request.Caller, Origin: original.request.Origin, Network: original.request.Network, Device: original.request.Device}
		got, err := service.RecoverSignup(ctx, recovery)
		if err != nil || got.Outcome != identity.CommitOutcomeCommitted || got.Recovery != original.result.Recovery {
			t.Fatal("current material erasure rewrote a genuine original signup outcome", err)
		}
	}
	if readHistory() != history {
		t.Fatal("current material erasure or recovery rewrote retained command history")
	}
	failed, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := failed.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if got, err := repository.StageUserAnonymizeMaterialErasure(ctx, failed, scope, selection); err == nil || got != (UserAnonymizeMaterialResult{}) {
		t.Fatal("closed native work returned a successful erasure result", err)
	}
}

// Only the lifecycle admission state is fixture-owned. Account creation,
// verifier storage, original positive/neutral history and recovery above use
// their actual native owners. This is not a second anonymization admission API.
func userAnonymizeMaterialPendingFixture(t *testing.T, ctx context.Context, pool *database.Pool, key password.CredentialKey, signupCommand []byte) (kernel.UserAnonymizeCascadeScope, UserAnonymizeMaterialSelection) {
	t.Helper()
	privacy := kernel.PrivacyExportMigrationSource{Base: kernel.StatusMigrationSource{Base: kernel.MigrationSource{}, Version: 10}, Version: 500}
	fence := kernel.UserAnonymizeFenceMigrationSource{Base: privacy, Version: 501, ValidationVersion: 502}
	history, err := (kernel.UserAnonymizeCascadeMigrationSource{Base: fence, Version: 503}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, migration := range history {
		if migration.Version() >= 500 {
			if _, err := pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
				t.Fatal("install the native admitted-cascade schema", err)
			}
		}
	}
	id, _ := identity.NewCommandID()
	command, _ := base64.RawURLEncoding.DecodeString(string(id))
	cascade, _ := identity.NewCascadeID()
	// Canonical protocol-v1 CBOR for lifecycle effect index zero. These fixture
	// bytes describe the original event, not an external erasure receipt.
	frame := []byte("\xa4eclassilifecycleeindex\x00gprofileuidentity-effect-id-v1jcommand_idv" + string(id))
	event := sha256.Sum256(frame)
	pin := UserAnonymizeMaterialSelection{Contract: kernel.StatusConsumerContract{Version: 1, Fingerprint: [32]byte{37}}, RetentionPolicyVersion: 1}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT $1,tenant_id,'identity.user.anonymize',fingerprint,fingerprint_key_version,safe_fields FROM identity.identity_command_id_claims WHERE command_id=$2`, []any{command, signupCommand}},
		{`INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,command_plan,result_version,terminal_class,result,terminal_at)
 SELECT $1,tenant_id,'identity.user.anonymize',state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,command_plan,result_version,terminal_class,result,terminal_at FROM identity.commands WHERE command_id=$2`, []any{command, signupCommand}},
		{`UPDATE identity.users SET status='suspended',privacy_disposition='anonymization-pending',version=version+1,authority_version=authority_version+1,privacy_epoch=privacy_epoch+1,legal_hold=true
 WHERE tenant_id=$1 AND user_id=$2`, []any{string(key.TenantID), string(key.SubjectID)}},
		{`INSERT INTO identity.user_anonymize_cascades(tenant_id,cascade_id,generation,user_id,command_key,operation,manifest_version,manifest_fingerprint,before_user_version,user_version,before_authority_version,authority_version,before_privacy_epoch,privacy_epoch,legal_hold,legal_hold_version,retention_policy_version,trigger_event_id,trigger_event_type,trigger_schema_version,requested_at,deadline,state)
 SELECT tenant_id,$3,1,user_id,$4,'identity.user.anonymize','identity-lifecycle-consumers-v1',$5,version-1,version,authority_version-1,authority_version,privacy_epoch-1,privacy_epoch,true,legal_hold_version,1,$6,'identity.anonymization_requested.v1',1,transaction_timestamp(),transaction_timestamp()+interval '1 hour','pending'
 FROM identity.users WHERE tenant_id=$1 AND user_id=$2`, []any{string(key.TenantID), string(key.SubjectID), string(cascade), command, pin.Contract.Fingerprint[:], hex.EncodeToString(event[:])}},
		{`INSERT INTO identity.user_anonymize_consumers(tenant_id,cascade_id,generation,ordinal,consumer_id,contract_version,contract_fingerprint)
 VALUES($1,$2,1,0,'identity/password',1,$3)`, []any{string(key.TenantID), string(cascade), pin.Contract.Fingerprint[:]}},
	} {
		if _, err := tx.Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatal("seed the exact native consumer admission fixture", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return kernel.UserAnonymizeCascadeScope{TenantID: key.TenantID, UserID: key.SubjectID, CascadeID: cascade, Generation: 1}, pin
}
