//go:build integration

package postgres

import (
	"context"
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

// The local policy is an exact capture decision, not an authentication double.
// Real cookie/current password/TOTP/CSRF admission and coordinator owners still
// run. No permission is inferred from a role label or a caller-owned GetResult.
type resetApprovalCaptureTestPolicy struct {
	tenant   authorization.TenantID
	approver authorization.SubjectID
	target   authorization.ResourceID
	deny     bool
}

func (p resetApprovalCaptureTestPolicy) Decide(_ context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	r := c.Request
	allow := !p.deny && c.PolicyRevision == 1 && r.Tenant == p.tenant && r.Subject.Kind == authorization.SubjectUser && r.Subject.ID == p.approver && r.Action == adminMFAResetApprovalAction
	if r.Resource.Type == "identity.request-admission" {
		allow = allow && r.Resource.ID == adminMFAResetApprovalAction
	} else {
		allow = allow && r.Resource.Type == "identity.user" && r.Resource.ID == p.target
	}
	outcome := authorization.Deny
	if allow {
		outcome = authorization.Allow
	}
	return authorization.Decision{Outcome: outcome, Revision: 1}, nil
}

// Called only inside the existing two native actor-cookie fixture. These are
// actual coordinator Capture calls and durable owner rows, not a manually
// invoked participant. They do not execute or establish successful MFA reset.
func testAdminMFAResetApprovalCapture(t *testing.T, ctx context.Context, pool *database.Pool, source SessionServiceConfig, csrfKey session.CSRFKey, intent mfa.AdminMFAResetIntent, resetRequest session.GetRequest, resetCSRF session.CSRFToken, approvalRequest session.GetRequest, approvalCSRF session.CSRFToken) {
	t.Helper()
	// The prepare-only parent intentionally advances a frozen fixture clock.
	// Genuine protected Work uses database time: use a real trusted clock here
	// so a synthetic future acceptedAt cannot masquerade as original custody.
	// This config is a local copy; the enclosing fixture's clock is unchanged.
	source.Validation.Clock = sessionReadClock(func() time.Time { return time.Now().UTC() })
	// The enclosing genuine session fixture already owns native audit/outbox
	// history. Refuse fake audit tables or a fixture that omitted those owners.
	for _, table := range []string{"audit.identity_command_bindings", "public.identity_outbox_bindings"} {
		var present bool
		if err := pool.Raw().QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, table).Scan(&present); err != nil || !present {
			t.Fatal("native audit/outbox fixture history required: "+table, err)
		}
	}
	// Append actual optional keyed history, never re-run kernel root CREATEs.
	base := kernel.RequestKeyMigrationSource{Base: kernel.MigrationSource{}, Version: 8200}
	prepared := kernel.RequestKeyPreparationMigrationSource{Base: base, Version: 8201}
	history, err := (kernel.RequestKeyExpiryMigrationSource{Base: prepared, Version: 8202}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range history {
		var readiness string
		switch step.Name() {
		case "identity_request_keys":
			readiness = `SELECT to_regclass('identity.request_key_mappings') IS NOT NULL`
		case "identity_request_key_preparation":
			readiness = `SELECT EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema='identity' AND table_name='request_key_mappings' AND column_name='request_preparation_identity')`
		case "identity_request_key_expiry":
			readiness = `SELECT EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema='identity' AND table_name='identity_command_id_claims' AND column_name='request_key_expiry_fingerprint')`
		default:
			continue
		}
		var installed bool
		if err := pool.Raw().QueryRow(ctx, readiness).Scan(&installed); err != nil {
			t.Fatal(err)
		}
		if installed {
			continue
		}
		applyResetApprovalCaptureTestMigration(t, ctx, pool, step)
	}
	var approvalTable bool
	if err := pool.Raw().QueryRow(ctx, `SELECT to_regclass('identity_mfa.admin_reset_approvals') IS NOT NULL`).Scan(&approvalTable); err != nil {
		t.Fatal(err)
	}
	if !approvalTable {
		steps, err := (mfapg.AdminMFAResetApprovalMigrationSource{Version: 8203}).Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range steps {
			applyResetApprovalCaptureTestMigration(t, ctx, pool, step)
		}
	}
	spec := intent.Spec()
	// The actor-source fixture intentionally has no reset target mutation. Add
	// only the exact target user's real FK parent needed for approval storage.
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES($1,$2,'active',1)`, string(spec.TenantID), string(spec.UserID)); err != nil {
		t.Fatal("seed exact capture target user", err)
	}
	policy := resetApprovalCaptureTestPolicy{tenant: authorization.TenantID(spec.TenantID), approver: authorization.SubjectID(spec.ApproverID), target: authorization.ResourceID(spec.UserID)}
	configuration := func(policy resetApprovalCaptureTestPolicy) AdminMFAResetApprovalCaptureConfig {
		t.Helper()
		queryPolicy := kernel.CommandQueryPolicy{Authorization: policy, Clock: source.Validation.Clock, PolicyVersion: 1}
		keys, err := kernel.NewRequestKeyConfig("m13-native-approval-capture", [32]byte{91}, queryPolicy)
		if err != nil {
			t.Fatal(err)
		}
		return AdminMFAResetApprovalCaptureConfig{
			Source: source, CSRF: csrfKey, PolicyID: "native-reset-approval", PolicyVersion: 1, AuditRetentionVersion: 1, ApprovalTTL: time.Minute,
			Coordinator: kernel.CoordinatorConfig{MaximumDuration: 3 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {92}}, QueryPolicy: &queryPolicy, AdmissionPolicy: &queryPolicy},
			RequestKeys: keys,
		}
	}
	capture, err := NewAdminMFAResetApprovalCapture(pool, configuration(policy))
	if err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewIdempotencyKey([]byte("native-reset-independent-approval"))
	if err != nil {
		t.Fatal(err)
	}
	ref, err := capture.Capture(ctx, approvalRequest, approvalCSRF, key, intent)
	if err != nil || ref.Validate() != nil {
		t.Fatal("genuine independently authenticated capture did not commit", err)
	}
	raw := mustCommandBytes(t, ref.ID())
	digest, err := intent.Digest()
	if err != nil {
		t.Fatal(err)
	}
	type retained struct {
		captured, cutoff          time.Time
		journal                   string
		approvals, audits, events int
	}
	observe := func() retained {
		t.Helper()
		var r retained
		var target, administrator, approver string
		var actualDigest, reserved []byte
		if err := pool.Raw().QueryRow(ctx, `SELECT a.captured_at,a.valid_until,a.user_id,a.administrator_id,a.approver_id,a.intent_digest,a.reserved_command_id,c.state,
(SELECT count(*) FROM identity_mfa.admin_reset_approvals WHERE tenant_id=$1),
(SELECT count(*) FROM audit.identity_command_bindings WHERE command_id=$2),
(SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$2)
FROM identity_mfa.admin_reset_approvals a JOIN identity.commands c ON c.tenant_id=a.tenant_id AND c.command_id=a.approval_id AND c.purpose='identity.mfa.admin-reset-approval'
WHERE a.tenant_id=$1 AND a.approval_id=$2`, string(spec.TenantID), raw).Scan(&r.captured, &r.cutoff, &target, &administrator, &approver, &actualDigest, &reserved, &r.journal, &r.approvals, &r.audits, &r.events); err != nil {
			t.Fatal("read actual committed capture owner rows", err)
		}
		if target != string(spec.UserID) || administrator != string(spec.AdministratorID) || approver != string(spec.ApproverID) || string(actualDigest) != string(digest[:]) || reserved != nil || r.journal != "committed" || r.approvals != 1 || r.audits != 1 || r.events != 1 || !r.captured.Before(r.cutoff) {
			t.Fatal("capture split original binding, journal, approval, audit or lifecycle")
		}
		return r
	}
	original := observe()
	// Reconstruct the entire native service/coordinator, retaining only policy,
	// keys and actual actor credentials. In-memory phase state cannot explain this
	// replay. The committed original decision and its cutoff must not be renewed.
	rebuilt, err := NewAdminMFAResetApprovalCapture(pool, configuration(policy))
	if err != nil {
		t.Fatal(err)
	}
	replayed, err := rebuilt.Capture(ctx, approvalRequest, approvalCSRF, key, intent)
	if err != nil || replayed.ID() != ref.ID() || observe() != original {
		t.Fatal("reconstructed coordinator replaced original approval/reference/cutoff", err)
	}
	assertDenied := func(result mfa.AdminMFAResetApprovalReference, err error) {
		t.Helper()
		if err == nil || result.ID() != "" || observe() != original {
			t.Fatal("denied/changed capture produced approval or changed original durable state", err)
		}
	}
	changed := spec
	changed.Reason = "changed original intent"
	changedIntent, err := mfa.NewAdminMFAResetIntent(changed)
	if err != nil {
		t.Fatal(err)
	}
	denied, err := rebuilt.Capture(ctx, approvalRequest, approvalCSRF, key, changedIntent)
	assertDenied(denied, err)
	denied, err = rebuilt.Capture(ctx, resetRequest, resetCSRF, key, intent)
	assertDenied(denied, err)
	denied, err = rebuilt.Capture(ctx, approvalRequest, resetCSRF, key, intent)
	assertDenied(denied, err)
	deniedPolicy := policy
	deniedPolicy.deny = true
	forbidden, err := NewAdminMFAResetApprovalCapture(pool, configuration(deniedPolicy))
	if err != nil {
		t.Fatal(err)
	}
	otherKey, err := identity.NewIdempotencyKey([]byte("native-reset-policy-denied"))
	if err != nil {
		t.Fatal(err)
	}
	denied, err = forbidden.Capture(ctx, approvalRequest, approvalCSRF, otherKey, intent)
	assertDenied(denied, err)
	installAdminMFAResetExecutionTestHistory(t, ctx, pool)
	t.Run("whole native one-factor administrative reset", func(t *testing.T) {
		testAdminMFAResetExecution(t, ctx, pool, capture, intent, ref, resetRequest, resetCSRF, approvalRequest, approvalCSRF)
	})
	t.Run("whole native all-factor administrative reset", func(t *testing.T) {
		testAdminMFAResetNativeAll(t, ctx, pool, capture, intent, resetRequest, resetCSRF, approvalRequest, approvalCSRF)
	})
	t.Run("whole native security-key account administrative reset", func(t *testing.T) {
		testAdminMFAResetSecurityKey(t, ctx, pool, capture, intent, resetRequest, resetCSRF, approvalRequest, approvalCSRF)
	})
}

func applyResetApprovalCaptureTestMigration(t *testing.T, ctx context.Context, pool *database.Pool, step migrations.Migration) {
	t.Helper()
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	if _, err := tx.Exec(ctx, step.UpSQL()); err != nil {
		t.Fatal("apply actual optional native capture history", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}
