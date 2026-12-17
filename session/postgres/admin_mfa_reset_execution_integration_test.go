//go:build integration

package postgres

import (
	"context"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
)

type resetExecutionTestPolicy struct {
	tenant                  authorization.TenantID
	administrator, approver authorization.SubjectID
	target                  authorization.ResourceID
}

func (p resetExecutionTestPolicy) Decide(_ context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	r := c.Request
	allowed := c.PolicyRevision == 1 && r.Tenant == p.tenant && r.Subject.Kind == authorization.SubjectUser &&
		(r.Action == adminMFAResetAction && r.Subject.ID == p.administrator || r.Action == adminMFAResetApprovalAction && r.Subject.ID == p.approver)
	if r.Resource.Type == "identity.request-admission" {
		allowed = allowed && r.Resource.ID == authorization.ResourceID(r.Action)
	} else {
		allowed = allowed && r.Resource.Type == "identity.user" && r.Resource.ID == p.target
	}
	outcome := authorization.Deny
	if allowed {
		outcome = authorization.Allow
	}
	return authorization.Decision{Outcome: outcome, Revision: 1}, nil
}

// Whole-reset positive through actual independent Capture and Execute. The
// existing fixture supplies independently current actor cookies; a third target
// has a real native TOTP row, recovery set and verified recovery email. This
// test also seeds factor-dependent and independent sessions and native
// trusted-device storage controls. All six declared cascade consumers stay
// pending; no recovery capability is issued.
func testAdminMFAResetExecution(t *testing.T, ctx context.Context, pool *database.Pool, priorCapture *AdminMFAResetApprovalCapture, original mfa.AdminMFAResetIntent, mismatchedApproval mfa.AdminMFAResetApprovalReference, resetRequest session.GetRequest, resetCSRF session.CSRFToken, approvalRequest session.GetRequest, approvalCSRF session.CSRFToken) {
	t.Helper()
	spec := original.Spec()
	newID := func() identity.CommandID {
		t.Helper()
		id, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		return id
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
	factor := seedCommand("identity.mfa.enable")
	setCommand := seedCommand("identity.mfa.enable")
	setID := newID()
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity_mfa.factor_authorities(tenant_id,user_id,version,active_factors,initialized_command_id,initialized_purpose) VALUES($1,$2,1,1,$3,'identity.password.signup')`, string(spec.TenantID), string(spec.UserID), mustCommandBytes(t, signup)); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity_mfa.totp_factors(tenant_id,user_id,factor_id,state,enrollment_version,row_version,algorithm,digits,period_seconds,skew_steps,issuer,encrypted_secret,created_command_id,created_purpose,created_at,enrollment_expires_at,confirmed_at)
VALUES($1,$2,$3,2,1,1,'SHA1',6,30,0,'Fixture',decode('01','hex'),$4,'identity.mfa.enable',clock_timestamp()-interval '1 minute',clock_timestamp()+interval '4 minutes',clock_timestamp())`, string(spec.TenantID), string(spec.UserID), string(factor), mustCommandBytes(t, factor)); err != nil {
		t.Fatal("seed constrained native target TOTP", err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity_mfa.recovery_sets(tenant_id,user_id,set_id,factor_id,set_version,row_version,state,code_count,key_version,created_command_id,created_purpose,created_at)
VALUES($1,$2,$3,$4,1,1,2,1,1,$5,'identity.mfa.enable',clock_timestamp())`, string(spec.TenantID), string(spec.UserID), string(setID), string(factor), mustCommandBytes(t, setCommand)); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("native reset fixture historical code digest"))
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity_mfa.recovery_codes(tenant_id,set_id,code_index,digest) VALUES($1,$2,0,$3)`, string(spec.TenantID), string(setID), digest[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,verified,is_primary,version,verification_state,verification_version,verified_at)
VALUES($1,$2,'reset-target-recovery','email','native-reset-target@example.invalid',true,true,1,2,1,clock_timestamp())`, string(spec.TenantID), string(spec.UserID)); err != nil {
		t.Fatal("seed verified native recovery channel", err)
	}
	recovery, err := kernel.NewAdminMFAResetRecoveryChannel(spec.TenantID, spec.UserID, kernel.VerifiedIdentifierAdmission{IdentifierID: "reset-target-recovery", Kind: identity.IdentifierEmail, IdentifierVersion: 1, VerificationVersion: 1, User: kernel.UserAuthorityAdmission{UserAuthorityVersion: 1, IdentifierAuthorityVersion: 1, CredentialAuthorityVersion: 1}})
	if err != nil {
		t.Fatal(err)
	}
	spec.Target, spec.FactorID, spec.ExpectedAuthorityVersion, spec.Reason = mfa.OneFactor, mfa.FactorID(factor), 1, "native independently approved reset fixture"
	intent, err := mfa.NewAdminMFAResetIntent(spec)
	if err != nil {
		t.Fatal(err)
	}
	cfg := priorCapture.config
	targetSessions := seedAdminMFAResetAffectedSessionFixture(t, ctx, pool, cfg.Source, intent, mfa.FactorID(factor), resetRequest, approvalRequest)
	defer targetSessions.cleanup(t, ctx, pool)
	testAdminMFAResetSessionBatchRollback(t, ctx, pool, cfg.Source.Repository, targetSessions.created[1])
	approverFactor, err := targetSessions.controls[1].record.MFAAuthentication().Bindings()
	if err != nil {
		t.Fatal("genuine approver factor required for unrelated device", err)
	}
	devices := seedAdminMFAResetTrustedDeviceFixture(t, ctx, pool, cfg.Source.Repository.Schema, intent, mfa.FactorID(factor), identity.UserID(spec.ApproverID), mfa.FactorID(approverFactor.FactorID))
	defer devices.cleanup(t, ctx, pool)
	policy := resetExecutionTestPolicy{tenant: authorization.TenantID(spec.TenantID), administrator: authorization.SubjectID(spec.AdministratorID), approver: authorization.SubjectID(spec.ApproverID), target: authorization.ResourceID(spec.UserID)}
	queryPolicy := kernel.CommandQueryPolicy{Authorization: policy, Clock: cfg.Source.Validation.Clock, PolicyVersion: cfg.PolicyVersion}
	cfg.RequestKeys.Policy = queryPolicy
	cfg.Coordinator.QueryPolicy, cfg.Coordinator.AdmissionPolicy = &queryPolicy, &queryPolicy
	capture, err := NewAdminMFAResetApprovalCapture(pool, cfg)
	if err != nil {
		t.Fatal(err)
	}
	approvalKey, err := identity.NewIdempotencyKey([]byte("native-whole-reset-approval"))
	if err != nil {
		t.Fatal(err)
	}
	approval, err := capture.Capture(ctx, approvalRequest, approvalCSRF, approvalKey, intent)
	if err != nil || approval.Validate() != nil {
		t.Fatal("fresh exact one-factor approval did not commit", err)
	}
	contracts := map[string]kernel.StatusConsumerContract{}
	consumers := identity.FactorResetConsumers()
	if len(consumers) != 6 {
		t.Fatal("unexpected factor reset consumer contract")
	}
	for i, consumer := range consumers {
		contracts[consumer] = kernel.StatusConsumerContract{Version: uint32(i + 1), Fingerprint: [32]byte{byte(i + 1)}}
	}
	cascadePolicy, err := kernel.NewFactorResetCascadePolicy(kernel.FactorResetCascadeConfig{PolicyVersion: 9201, MaximumDuration: time.Hour, ConsumerContracts: contracts})
	if err != nil {
		t.Fatal(err)
	}
	executor, err := NewAdminMFAResetExecutor(capture, cascadePolicy)
	if err != nil {
		t.Fatal(err)
	}
	approverSnapshot := func() string {
		t.Helper()
		var snapshot string
		if err := pool.Raw().QueryRow(ctx, `SELECT jsonb_build_object('factor',(SELECT jsonb_agg(to_jsonb(f) ORDER BY factor_id) FROM identity_mfa.totp_factors f WHERE tenant_id=$1 AND user_id=$2),'sessions',(SELECT jsonb_agg(to_jsonb(s) ORDER BY session_id) FROM session_store.sessions s WHERE tenant_id=$1 AND user_id=$2))::text`, string(spec.TenantID), string(spec.ApproverID)).Scan(&snapshot); err != nil {
			t.Fatal(err)
		}
		return snapshot
	}
	approverBefore := approverSnapshot()
	noResetEffects := func() {
		t.Helper()
		var version string
		var state int16
		var cascades int
		var recoveryUntouched, approvalUnreserved bool
		if err := pool.Raw().QueryRow(ctx, `SELECT a.version::text,f.state,
(SELECT count(*) FROM identity.status_cascades WHERE tenant_id=$1 AND user_id=$2 AND cascade_kind='lifecycle.cascade.factor_reset'),
(SELECT state=2 AND row_version=1 FROM identity_mfa.recovery_sets WHERE tenant_id=$1 AND set_id=$4),
(SELECT reserved_command_id IS NULL FROM identity_mfa.admin_reset_approvals WHERE tenant_id=$1 AND approval_id=$5)
FROM identity_mfa.factor_authorities a JOIN identity_mfa.totp_factors f USING(tenant_id,user_id) WHERE a.tenant_id=$1 AND a.user_id=$2 AND f.factor_id=$3`, string(spec.TenantID), string(spec.UserID), string(factor), string(setID), mustCommandBytes(t, approval.ID())).Scan(&version, &state, &cascades, &recoveryUntouched, &approvalUnreserved); err != nil || version != "1" || state != 2 || cascades != 0 || !recoveryUntouched || !approvalUnreserved || approverSnapshot() != approverBefore {
			t.Fatal("denied execution changed target/approval/approver effects", err)
		}
	}
	for _, denial := range []struct {
		actor    session.GetRequest
		csrf     session.CSRFToken
		approval mfa.AdminMFAResetApprovalReference
		key      string
	}{
		{approvalRequest, approvalCSRF, approval, "wrong-reset-actor"},
		{resetRequest, resetCSRF, mismatchedApproval, "mismatched-reset-approval"},
	} {
		key, err := identity.NewIdempotencyKey([]byte(denial.key))
		if err != nil {
			t.Fatal(err)
		}
		result, err := executor.Execute(ctx, denial.actor, denial.csrf, key, intent, denial.approval, recovery)
		if err == nil || result.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal("wrong actor/original intent was accepted")
		}
		noResetEffects()
	}
	testAdminMFAResetCommitRollback(t, ctx, pool, capture, cascadePolicy, resetRequest, resetCSRF, intent, approval, recovery)
	key, err := identity.NewIdempotencyKey([]byte("native-whole-reset-execution"))
	if err != nil {
		t.Fatal(err)
	}
	result, err := executor.Execute(ctx, resetRequest, resetCSRF, key, intent, approval, recovery)
	if err != nil || result.Validate() != nil || result.Outcome != identity.CommitOutcomeCommitted || result.AuthorityVersion != 2 {
		t.Fatal("whole native administrative reset did not commit", err)
	}
	assertCommitted := func() {
		t.Helper()
		var erased, retired, exactReservation bool
		var version, journal string
		var active, cascades, audits, events, sessions, retainedDevices int
		if err := pool.Raw().QueryRow(ctx, `SELECT a.version::text,a.active_factors,f.state=3 AND f.encrypted_secret IS NULL AND f.last_step IS NULL,
(SELECT state=3 AND row_version=2 FROM identity_mfa.recovery_sets WHERE tenant_id=$1 AND set_id=$4),c.state,
(SELECT count(*) FROM identity.status_cascades WHERE tenant_id=$1 AND user_id=$2 AND command_id=$5 AND state='pending' AND cascade_kind='lifecycle.cascade.factor_reset' AND authority_version=2),
(SELECT count(*) FROM audit.identity_command_bindings WHERE command_id=$6),
(SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$6),
(SELECT count(*) FROM session_store.sessions WHERE tenant_id=$1 AND user_id=$2),
(SELECT count(*) FROM identity_mfa.trusted_devices WHERE tenant_id=$1 AND user_id=$2),
(SELECT reserved_command_id=$6 FROM identity_mfa.admin_reset_approvals WHERE tenant_id=$1 AND approval_id=$7)
FROM identity_mfa.factor_authorities a JOIN identity_mfa.totp_factors f USING(tenant_id,user_id)
JOIN identity.commands c ON c.tenant_id=a.tenant_id AND c.command_id=$6 AND c.purpose='identity.admin.mfa-reset'
WHERE a.tenant_id=$1 AND a.user_id=$2 AND f.factor_id=$3`, string(spec.TenantID), string(spec.UserID), string(factor), string(setID), string(result.CommandID), mustCommandBytes(t, result.CommandID), mustCommandBytes(t, approval.ID())).Scan(&version, &active, &erased, &retired, &journal, &cascades, &audits, &events, &sessions, &retainedDevices, &exactReservation); err != nil || version != "2" || active != 0 || !erased || !retired || journal != "committed" || cascades != 1 || audits != 1 || events != 1 || sessions != 2 || retainedDevices != 1 || !exactReservation {
			t.Fatal("native reset split effects or created replacement session/device", err)
		}
		rows, err := pool.Raw().Query(ctx, `SELECT m.consumer_id,m.contract_version,m.contract_fingerprint,m.state FROM identity.status_consumers m JOIN identity.status_cascades c USING(tenant_id,cascade_id) WHERE c.tenant_id=$1 AND c.command_id=$2 ORDER BY m.ordinal`, string(spec.TenantID), string(result.CommandID))
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		index := 0
		for rows.Next() {
			var consumer, state string
			var version int64
			var fingerprint []byte
			if err := rows.Scan(&consumer, &version, &fingerprint, &state); err != nil {
				t.Fatal(err)
			}
			contract := contracts[consumer]
			if index >= len(consumers) || consumer != consumers[index] || state != "pending" || version != int64(contract.Version) || string(fingerprint) != string(contract.Fingerprint[:]) {
				t.Fatal("cascade altered exact original six pending consumer contracts")
			}
			index++
		}
		if err := rows.Err(); err != nil || index != 6 {
			t.Fatal("cascade omitted exact consumer set", err)
		}
		if approverSnapshot() != approverBefore {
			t.Fatal("reset changed independent approver factor/session")
		}
		targetSessions.assertAfterReset(t, ctx, pool)
		devices.assertAfterReset(t, ctx, pool)
	}
	assertCommitted()
	replayed, err := executor.Execute(ctx, resetRequest, resetCSRF, key, intent, approval, recovery)
	if err != nil || replayed != result {
		t.Fatal("same-key whole reset replay did not retain original result", err)
	}
	assertCommitted()
	t.Run("native recovery issue approval capture commits keyed original", func(t *testing.T) {
		testAdminMFARecoveryIssueApprovalCapture(t, ctx, pool, cfg.Source, cfg.CSRF, intent, result, resetRequest, resetCSRF, approvalRequest, approvalCSRF)
	})
}

func installAdminMFAResetExecutionTestHistory(t *testing.T, ctx context.Context, pool *database.Pool) {
	t.Helper()
	var base migrations.Source = mfapg.TOTPFactorMigrationSource{Base: mfapg.MigrationSource{Version: 1}, Version: 2}
	base = mfapg.RecoveryMigrationSource{Base: base, Version: 3}
	base = mfapg.FactorReferenceMigrationSource{Base: base, Version: 4}
	base = mfapg.OTPFactorMigrationSource{Base: base, Version: 5}
	base = mfapg.FactorVerificationMigrationSource{Base: base, Version: 6}
	base = mfapg.FactorManagementMigrationSource{Base: base, Version: 7}
	base = mfapg.OTPFactorVerificationMigrationSource{Base: base, Version: 8}
	base = mfapg.OTPFactorManagementMigrationSource{Base: base, Version: 9}
	history, err := base.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	markers := map[string]string{"identity_mfa_recovery_sets": "identity_mfa.recovery_sets", "identity_mfa_factor_references": "identity_mfa.factor_references", "identity_mfa_otp_factors": "identity_mfa.otp_factors", "identity_mfa_factor_verifications": "identity_mfa.factor_verifications", "identity_mfa_factor_management": "identity_mfa.factor_update_effects", "identity_mfa_otp_factor_verifications": "identity_mfa.otp_factor_verifications", "identity_mfa_otp_factor_management": "identity_mfa.otp_factor_update_effects"}
	for _, step := range history {
		if table, ok := markers[step.Name()]; ok {
			var present bool
			if err := pool.Raw().QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, table).Scan(&present); err != nil {
				t.Fatal(err)
			}
			if !present {
				applyResetApprovalCaptureTestMigration(t, ctx, pool, step)
			}
		}
	}
	var trusted bool
	if err := pool.Raw().QueryRow(ctx, `SELECT to_regclass('identity_mfa.trusted_devices') IS NOT NULL`).Scan(&trusted); err != nil {
		t.Fatal(err)
	}
	if !trusted {
		steps, err := (mfapg.TrustedDeviceIssueMigrationSource{Version: 8500}).Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range steps {
			applyResetApprovalCaptureTestMigration(t, ctx, pool, step)
		}
	}
	var attribution bool
	if err := pool.Raw().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema='identity_mfa' AND table_name='trusted_devices' AND column_name='revoked_command_id')`).Scan(&attribution); err != nil {
		t.Fatal(err)
	}
	if !attribution {
		revoke := mfapg.TrustedDeviceRevokeStorageMigrationSource{
			Base:    mfapg.TrustedDeviceIssueMigrationSource{Version: 8500},
			Version: 8501, ValidationVersion: 8502, ActiveIndexVersion: 8503, TombstoneIndexVersion: 8504,
		}
		steps, err := revoke.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range steps {
			switch step.Name() {
			case "identity_mfa_trusted_device_revoke_storage_expand", "identity_mfa_trusted_device_revoke_storage_validate":
				applyResetApprovalCaptureTestMigration(t, ctx, pool, step)
			}
		}
	}
	status := kernel.StatusMigrationSource{Base: kernel.MigrationSource{}, Version: 10}
	identifier := kernel.IdentifierRemovalCascadeMigrationSource{Base: status, Version: 11}
	cascades, err := (kernel.FactorResetCascadeMigrationSource{Base: identifier, Version: 12, ValidationVersion: 13}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range cascades {
		var present bool
		switch step.Name() {
		case "identity_status_admission":
			if err := pool.Raw().QueryRow(ctx, `SELECT to_regclass('identity.status_cascades') IS NOT NULL`).Scan(&present); err != nil {
				t.Fatal(err)
			}
		case "identity_identifier_removal_cascade":
			if err := pool.Raw().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema='identity' AND table_name='status_cascades' AND column_name='cascade_kind')`).Scan(&present); err != nil {
				t.Fatal(err)
			}
		case "identity_factor_reset_cascade_expand", "identity_factor_reset_cascade_validate":
			present = false
		default:
			continue
		}
		if !present {
			applyResetApprovalCaptureTestMigration(t, ctx, pool, step)
		}
	}
}
