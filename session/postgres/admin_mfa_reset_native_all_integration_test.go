//go:build integration

package postgres

import (
	"context"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
)

// Reuses the enclosing fixture's independently current administrator/approver
// cookies, not a component invocation or synthetic approval reference. The
// target is distinct from the existing one-factor target and both actors.
func testAdminMFAResetNativeAll(t *testing.T, ctx context.Context, pool *database.Pool, priorCapture *AdminMFAResetApprovalCapture, original mfa.AdminMFAResetIntent, resetRequest session.GetRequest, resetCSRF session.CSRFToken, approvalRequest session.GetRequest, approvalCSRF session.CSRFToken) {
	t.Helper()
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
	spec.Reason = "native independently approved all-factor reset fixture"
	intent, err := mfa.NewAdminMFAResetIntent(spec)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES($1,$2,'active',1)`, string(spec.TenantID), string(spec.UserID)); err != nil {
		t.Fatal("seed isolated all-factor target", err)
	}
	seedCommand := func(purpose string) identity.CommandID {
		t.Helper()
		id := newID()
		raw := mustCommandBytes(t, id)
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES($1,$2,$3,decode(repeat('01',32),'hex'),1,decode('01','hex'))`, raw, string(spec.TenantID), purpose); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES($1,$2,$3)`, raw, string(spec.TenantID), purpose); err != nil {
			t.Fatal(err)
		}
		return id
	}
	signup := seedCommand("identity.password.signup")
	totp, otp := seedCommand("identity.mfa.enable"), seedCommand("identity.mfa.enable")
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity_mfa.factor_authorities(tenant_id,user_id,version,active_factors,initialized_command_id,initialized_purpose) VALUES($1,$2,1,1,$3,'identity.password.signup')`, string(spec.TenantID), string(spec.UserID), mustCommandBytes(t, signup)); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,verified,is_primary,version,verification_state,verification_version,verified_at)
VALUES($1,$2,'native-all-recovery','email',$3,true,true,1,2,1,clock_timestamp())`, string(spec.TenantID), string(spec.UserID), string(spec.UserID)+"@example.invalid"); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity_mfa.totp_factors(tenant_id,user_id,factor_id,state,enrollment_version,row_version,algorithm,digits,period_seconds,skew_steps,issuer,encrypted_secret,created_command_id,created_purpose,created_at,enrollment_expires_at,confirmed_at)
VALUES($1,$2,$3,2,1,1,'SHA1',6,30,0,'Fixture',decode('01','hex'),$4,'identity.mfa.enable',clock_timestamp()-interval '1 minute',clock_timestamp()+interval '4 minutes',clock_timestamp())`, string(spec.TenantID), string(spec.UserID), string(totp), mustCommandBytes(t, totp)); err != nil {
		t.Fatal("seed confirmed native TOTP", err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity_mfa.otp_factors(tenant_id,user_id,factor_id,state,enrollment_version,row_version,channel,identifier_id,identifier_version,verification_version,created_command_id,created_purpose,created_at,enrollment_expires_at)
VALUES($1,$2,$3,1,1,1,'email','native-all-recovery',1,1,$4,'identity.mfa.enable',clock_timestamp()-interval '1 minute',clock_timestamp()+interval '4 minutes')`, string(spec.TenantID), string(spec.UserID), string(otp), mustCommandBytes(t, otp)); err != nil {
		t.Fatal("seed pending native OTP", err)
	}
	var confirmed, pending, active, sessions int
	var authority string
	if err := pool.Raw().QueryRow(ctx, `SELECT a.version::text,a.active_factors,
(SELECT count(*) FROM identity_mfa.totp_factors WHERE tenant_id=$1 AND user_id=$2 AND state=2 AND row_version=1 AND encrypted_secret IS NOT NULL),
(SELECT count(*) FROM identity_mfa.otp_factors WHERE tenant_id=$1 AND user_id=$2 AND state=1 AND row_version=1 AND identifier_id IS NOT NULL),
(SELECT count(*) FROM session_store.sessions WHERE tenant_id=$1 AND user_id=$2)
FROM identity_mfa.factor_authorities a WHERE tenant_id=$1 AND user_id=$2`, string(spec.TenantID), string(spec.UserID)).Scan(&authority, &active, &confirmed, &pending, &sessions); err != nil || authority != "1" || active != 1 || confirmed != 1 || pending != 1 || sessions != 0 {
		t.Fatal("all-factor precondition did not contain both native live/pending rows", err)
	}
	foreignOwner := func() string {
		t.Helper()
		var snapshot string
		if err := pool.Raw().QueryRow(ctx, `SELECT jsonb_build_object(
'authority',(SELECT to_jsonb(a) FROM identity_mfa.factor_authorities a WHERE tenant_id=$1 AND user_id=$2),
'totp',(SELECT jsonb_agg(to_jsonb(f) ORDER BY factor_id) FROM identity_mfa.totp_factors f WHERE tenant_id=$1 AND user_id=$2),
'otp',(SELECT jsonb_agg(to_jsonb(f) ORDER BY factor_id) FROM identity_mfa.otp_factors f WHERE tenant_id=$1 AND user_id=$2),
'sessions',(SELECT jsonb_agg(to_jsonb(s) ORDER BY session_id) FROM session_store.sessions s WHERE tenant_id=$1 AND user_id=$2))::text`, string(spec.TenantID), string(spec.ApproverID)).Scan(&snapshot); err != nil {
			t.Fatal(err)
		}
		return snapshot
	}
	foreignBefore := foreignOwner()
	recovery, err := kernel.NewAdminMFAResetRecoveryChannel(spec.TenantID, spec.UserID, kernel.VerifiedIdentifierAdmission{IdentifierID: "native-all-recovery", Kind: identity.IdentifierEmail, IdentifierVersion: 1, VerificationVersion: 1, User: kernel.UserAuthorityAdmission{UserAuthorityVersion: 1, IdentifierAuthorityVersion: 1, CredentialAuthorityVersion: 1}})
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
	approvalKey, err := identity.NewIdempotencyKey([]byte("native-all-reset-approval-" + string(spec.UserID)))
	if err != nil {
		t.Fatal(err)
	}
	approval, err := capture.Capture(ctx, approvalRequest, approvalCSRF, approvalKey, intent)
	if err != nil || approval.Validate() != nil {
		t.Fatal("genuine independently authenticated all-factor approval did not commit", err)
	}
	contracts := map[string]kernel.StatusConsumerContract{}
	for i, consumer := range identity.FactorResetConsumers() {
		contracts[consumer] = kernel.StatusConsumerContract{Version: uint32(i + 1), Fingerprint: [32]byte{byte(i + 1)}}
	}
	cascade, err := kernel.NewFactorResetCascadePolicy(kernel.FactorResetCascadeConfig{PolicyVersion: 9201, MaximumDuration: time.Hour, ConsumerContracts: contracts})
	if err != nil {
		t.Fatal(err)
	}
	executor, err := NewAdminMFAResetExecutor(capture, cascade)
	if err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewIdempotencyKey([]byte("native-all-reset-execution-" + string(spec.UserID)))
	if err != nil {
		t.Fatal(err)
	}
	// Exactly one positive public Execute; replay and rollback stay in their
	// existing cases, rather than turning this variant into another matrix.
	result, err := executor.Execute(ctx, resetRequest, resetCSRF, key, intent, approval, recovery)
	if err != nil || result.Validate() != nil || result.Outcome != identity.CommitOutcomeCommitted || result.AuthorityVersion != 2 {
		t.Fatal("genuine native all-factor reset did not commit", err)
	}
	var totpErased, otpErased, reserved bool
	var factors, recoveries, devices, cascades, audits, events int
	var journal string
	if err := pool.Raw().QueryRow(ctx, `SELECT a.version::text,a.active_factors,
(SELECT state=3 AND row_version=2 AND encrypted_secret IS NULL AND last_step IS NULL FROM identity_mfa.totp_factors WHERE tenant_id=$1 AND user_id=$2 AND factor_id=$3),
(SELECT state=3 AND row_version=2 AND identifier_id IS NULL AND identifier_version IS NULL AND verification_version IS NULL AND confirmed_at IS NULL FROM identity_mfa.otp_factors WHERE tenant_id=$1 AND user_id=$2 AND factor_id=$4),
(SELECT count(*) FROM identity_mfa.factor_references WHERE tenant_id=$1 AND user_id=$2),
(SELECT count(*) FROM identity_mfa.recovery_sets WHERE tenant_id=$1 AND user_id=$2),
(SELECT count(*) FROM identity_mfa.trusted_devices WHERE tenant_id=$1 AND user_id=$2),
(SELECT count(*) FROM session_store.sessions WHERE tenant_id=$1 AND user_id=$2),
(SELECT count(*) FROM identity.status_cascades WHERE tenant_id=$1 AND user_id=$2 AND command_id=$5 AND state='pending' AND cascade_kind='lifecycle.cascade.factor_reset' AND authority_version=2),
(SELECT count(*) FROM audit.identity_command_bindings WHERE command_id=$6),
(SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$6),
(SELECT reserved_command_id=$6 FROM identity_mfa.admin_reset_approvals WHERE tenant_id=$1 AND approval_id=$7),c.state
FROM identity_mfa.factor_authorities a JOIN identity.commands c ON c.tenant_id=a.tenant_id AND c.command_id=$6 AND c.purpose='identity.admin.mfa-reset'
WHERE a.tenant_id=$1 AND a.user_id=$2`, string(spec.TenantID), string(spec.UserID), string(totp), string(otp), string(result.CommandID), mustCommandBytes(t, result.CommandID), mustCommandBytes(t, approval.ID())).Scan(&authority, &active, &totpErased, &otpErased, &factors, &recoveries, &devices, &sessions, &cascades, &audits, &events, &reserved, &journal); err != nil || authority != "2" || active != 0 || !totpErased || !otpErased || factors != 2 || recoveries != 0 || devices != 0 || sessions != 0 || cascades != 1 || audits != 1 || events != 1 || !reserved || journal != "committed" {
		t.Fatal("native-all reset split dispositions, advanced epoch twice or issued replacement material/session", err)
	}
	if foreignOwner() != foreignBefore {
		t.Fatal("all-factor reset changed foreign approver authority, factor or session")
	}
}
