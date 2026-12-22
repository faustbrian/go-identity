//go:build integration

package postgres

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
	webauthn "github.com/faustbrian/go-webauthn"
	webauthnpg "github.com/faustbrian/go-webauthn/postgres"
)

// installAdminMFAResetSecurityKeyHistory adds the selected security-key MFA
// storage and the native WebAuthn history to the reset fixture.
func installAdminMFAResetSecurityKeyHistory(t *testing.T, ctx context.Context, pool *database.Pool) {
	t.Helper()
	var present bool
	if err := pool.Raw().QueryRow(ctx, `SELECT to_regclass('identity_mfa.security_key_factors') IS NOT NULL`).Scan(&present); err != nil {
		t.Fatal(err)
	}
	if present {
		return
	}
	base := mfapg.FactorReferenceMigrationSource{Base: mfapg.RecoveryMigrationSource{Base: mfapg.TOTPFactorMigrationSource{Base: mfapg.MigrationSource{Version: 1}, Version: 2}, Version: 3}, Version: 4}
	history, err := (mfapg.SecurityKeyFactorMigrationSource{Base: mfapg.SecurityKeyEnrollmentMigrationSource{Base: base, Version: 8600}, IndexVersion: 8601, Version: 8602}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range history[len(history)-3:] {
		if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("selected security-key MFA history", step.Name(), err)
		}
	}
	protocol, err := (webauthnpg.MigrationSource{}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	selected, err := (webauthnpg.SecurityKeyMigrationSource{Version: 7}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range append(protocol, selected...) {
		if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("native WebAuthn history", step.Name(), err)
		}
	}
}

// A production administrative reset of a security-key account, through the
// real session/postgres approval and execution: the selected executor erases
// the confirmed security-key factor and its pending row, returns the account
// to known-empty authority and revokes the protocol credential, all in the
// reset's one coordinator Work, so the account is recoverable.
func testAdminMFAResetSecurityKey(t *testing.T, ctx context.Context, pool *database.Pool, priorCapture *AdminMFAResetApprovalCapture, original mfa.AdminMFAResetIntent, resetRequest session.GetRequest, resetCSRF session.CSRFToken, approvalRequest session.GetRequest, approvalCSRF session.CSRFToken) {
	t.Helper()
	installAdminMFAResetSecurityKeyHistory(t, ctx, pool)
	newID := func() identity.CommandID {
		t.Helper()
		id, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	spec := original.Spec()
	spec.UserID = identity.UserID(newID())
	spec.Target, spec.FactorID, spec.ExpectedAuthorityVersion = mfa.AllFactors, "", 1
	spec.Reason = "native security-key account reset fixture"
	intent, err := mfa.NewAdminMFAResetIntent(spec)
	if err != nil {
		t.Fatal(err)
	}
	tenant, user := string(spec.TenantID), string(spec.UserID)
	seedCommand := func(purpose string) identity.CommandID {
		t.Helper()
		id := newID()
		raw := mustCommandBytes(t, id)
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES($1,$2,$3,decode(repeat('01',32),'hex'),1,decode('01','hex'))`, raw, tenant, purpose); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES($1,$2,$3)`, raw, tenant, purpose); err != nil {
			t.Fatal(err)
		}
		return id
	}
	signup := seedCommand("identity.password.signup")
	created, activated := seedCommand("identity.mfa.security-key-register-options"), seedCommand("identity.mfa.security-key-register-verify")
	factor := string(newID())
	handle := bytes.Repeat([]byte{9}, 32)
	copy(handle, []byte(user))
	credentialID := []byte("reset-security-key-" + user[:8])
	credential := webauthn.Credential{TenantID: spec.TenantID, UserID: spec.UserID, RPID: "example.com", ID: credentialID, UserHandle: handle, PublicKey: []byte{0xa5, 0x01, 0x02, 0x03, 0x26}, Algorithm: -7, Counter: 1, Version: 1}
	record, err := json.Marshal(credential)
	if err != nil {
		t.Fatal(err)
	}
	ceremony, err := json.Marshal(map[string]any{"Intent": map[string]any{"Kind": "create", "RPID": "example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES($1,$2,'active',1)`, []any{tenant, user}},
		{`INSERT INTO identity_mfa.factor_authorities(tenant_id,user_id,version,active_factors,initialized_command_id,initialized_purpose) VALUES($1,$2,1,1,$3,'identity.password.signup')`, []any{tenant, user, mustCommandBytes(t, signup)}},
		{`INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,verified,is_primary,version,verification_state,verification_version,verified_at) VALUES($1,$2,'security-key-recovery','email',$3,true,true,1,2,1,clock_timestamp())`, []any{tenant, user, user + "@example.invalid"}},
		{`INSERT INTO webauthn.relying_parties(rp_id,tenant_id) VALUES('example.com',$1) ON CONFLICT DO NOTHING`, []any{tenant}},
		{`INSERT INTO webauthn.user_handles(rp_id,user_handle,tenant_id,user_id) VALUES('example.com',$1,$2,$3)`, []any{handle, tenant, user}},
		{`INSERT INTO webauthn.credentials(rp_id,credential_id,tenant_id,user_id,user_handle,version,record) VALUES('example.com',$1,$2,$3,$4,1,$5::jsonb)`, []any{credentialID, tenant, user, handle, string(record)}},
		{`INSERT INTO webauthn.effects(command_id,tenant_id,user_id,actor_id,purpose,record_id,fingerprint,ceremony_id,ceremony,before_credential,after_credential) VALUES($1,$2,$3,$3,'identity.mfa.security-key-register-verify',$4,decode(repeat('02',32),'hex'),$5,$6::jsonb,NULL,$7::jsonb)`, []any{string(activated), tenant, user, factor, string(created), string(ceremony), string(record)}},
		{`INSERT INTO identity_mfa.security_key_enrollments(tenant_id,user_id,factor_id,row_version,authority_version,rp_id,origin,rp_version,user_handle,created_command_id,created_purpose,created_at,expires_at) VALUES($1,$2,$3,1,1,'example.com','https://login.example.com',1,$4,$5,'identity.mfa.security-key-register-options',clock_timestamp()-interval '10 minutes',clock_timestamp()-interval '6 minutes')`, []any{tenant, user, factor, handle, mustCommandBytes(t, created)}},
		{`INSERT INTO identity_mfa.security_key_factors(tenant_id,user_id,factor_id,row_version,credential_id,authority_before,activation_command_id,activation_purpose,confirmed_at) VALUES($1,$2,$3,2,$4,1,$5,'identity.mfa.security-key-register-verify',clock_timestamp()-interval '7 minutes')`, []any{tenant, user, factor, credentialID, mustCommandBytes(t, activated)}},
	} {
		if _, err := pool.Raw().Exec(ctx, step.sql, step.args...); err != nil {
			t.Fatal("seed confirmed security-key account", err)
		}
	}
	recovery, err := kernel.NewAdminMFAResetRecoveryChannel(spec.TenantID, spec.UserID, kernel.VerifiedIdentifierAdmission{IdentifierID: "security-key-recovery", Kind: identity.IdentifierEmail, IdentifierVersion: 1, VerificationVersion: 1, User: kernel.UserAuthorityAdmission{UserAuthorityVersion: 1, IdentifierAuthorityVersion: 1, CredentialAuthorityVersion: 1}})
	if err != nil {
		t.Fatal(err)
	}
	cfg := priorCapture.config
	policy := resetExecutionTestPolicy{tenant: authorization.TenantID(spec.TenantID), administrator: authorization.SubjectID(spec.AdministratorID), approver: authorization.SubjectID(spec.ApproverID), target: authorization.ResourceID(spec.UserID)}
	queryPolicy := kernel.CommandQueryPolicy{Authorization: policy, Clock: cfg.Source.Validation.Clock, PolicyVersion: cfg.PolicyVersion}
	cfg.RequestKeys.Policy = queryPolicy
	cfg.Coordinator.QueryPolicy, cfg.Coordinator.AdmissionPolicy = &queryPolicy, &queryPolicy
	capture, err := NewAdminMFAResetApprovalCapture(pool, cfg)
	if err != nil {
		t.Fatal(err)
	}
	contracts := map[string]kernel.StatusConsumerContract{}
	for i, consumer := range identity.FactorResetConsumers() {
		contracts[consumer] = kernel.StatusConsumerContract{Version: uint32(i + 1), Fingerprint: [32]byte{byte(i + 1)}}
	}
	cascade, err := kernel.NewFactorResetCascadePolicy(kernel.FactorResetCascadeConfig{PolicyVersion: 9201, MaximumDuration: time.Hour, ConsumerContracts: contracts})
	if err != nil {
		t.Fatal(err)
	}
	store, err := webauthnpg.New(pool, webauthnpg.Config{Coordinator: cfg.Coordinator, PolicyID: "security-key-reset", PolicyVersion: 1})
	if err != nil {
		t.Fatal(err)
	}
	profiles := mfapg.FactorProfiles{OTP: true, SecurityKeys: true}
	if _, err := NewAdminMFAResetExecutorWithSecurityKeys(capture, cascade, mfapg.FactorProfiles{OTP: true}, store); err == nil {
		t.Fatal("security-key executor admitted without the selected profile")
	}
	// The unselected executor cannot recover a security-key account: it denies
	// rather than leaving an unrevoked key behind.
	approve := func(name string) mfa.AdminMFAResetApprovalReference {
		t.Helper()
		key, err := identity.NewIdempotencyKey([]byte(name + "-" + user))
		if err != nil {
			t.Fatal(err)
		}
		approval, err := capture.Capture(ctx, approvalRequest, approvalCSRF, key, intent)
		if err != nil || approval.Validate() != nil {
			t.Fatal("genuine independently authenticated approval did not commit", err)
		}
		return approval
	}
	plain, err := NewAdminMFAResetExecutor(capture, cascade)
	if err != nil {
		t.Fatal(err)
	}
	denyKey, err := identity.NewIdempotencyKey([]byte("security-key-reset-unselected-" + user))
	if err != nil {
		t.Fatal(err)
	}
	if denied, err := plain.Execute(ctx, resetRequest, resetCSRF, denyKey, intent, approve("security-key-reset-unselected-approval"), recovery); err == nil && denied.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("unselected reset committed over a confirmed security key")
	}
	executor, err := NewAdminMFAResetExecutorWithSecurityKeys(capture, cascade, profiles, store)
	if err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewIdempotencyKey([]byte("security-key-reset-execution-" + user))
	if err != nil {
		t.Fatal(err)
	}
	result, err := executor.Execute(ctx, resetRequest, resetCSRF, key, intent, approve("security-key-reset-approval"), recovery)
	if err != nil || result.Validate() != nil || result.Outcome != identity.CommitOutcomeCommitted || result.AuthorityVersion != 2 {
		t.Fatal("native security-key account reset did not commit", result.Outcome, err)
	}
	var authority, journal string
	var active, confirmed, pending, references, effects int
	var keyed bool
	var credentialVersion int
	if err := pool.Raw().QueryRow(ctx, `SELECT a.version::text,a.active_factors,
(SELECT count(*) FROM identity_mfa.security_key_factors WHERE tenant_id=$1 AND user_id=$2),
(SELECT count(*) FROM identity_mfa.security_key_enrollments WHERE tenant_id=$1 AND user_id=$2),
(SELECT count(*) FROM identity_mfa.factor_references WHERE tenant_id=$1 AND user_id=$2 AND method='security-key'),
(SELECT count(*) FROM webauthn.effects WHERE tenant_id=$1 AND user_id=$2 AND purpose='identity.admin.mfa-reset' AND command_id=$4),
(SELECT COALESCE(record->>'PublicKey','')<>'' FROM webauthn.credentials WHERE rp_id='example.com' AND credential_id=$3),
(SELECT version::integer FROM webauthn.credentials WHERE rp_id='example.com' AND credential_id=$3),
c.state
FROM identity_mfa.factor_authorities a JOIN identity.commands c ON c.tenant_id=a.tenant_id AND c.command_id=$5 AND c.purpose='identity.admin.mfa-reset'
WHERE a.tenant_id=$1 AND a.user_id=$2`, tenant, user, credentialID, string(result.CommandID), mustCommandBytes(t, result.CommandID)).Scan(&authority, &active, &confirmed, &pending, &references, &effects, &keyed, &credentialVersion, &journal); err != nil {
		t.Fatal(err)
	}
	if authority != "2" || active != 0 || confirmed != 0 || pending != 0 || references != 1 || effects != 1 || keyed || credentialVersion != 2 || journal != "committed" {
		t.Fatal("security-key account reset did not erase the factor and revoke the key in one commit", authority, active, confirmed, pending, references, effects, keyed, credentialVersion, journal)
	}
}
