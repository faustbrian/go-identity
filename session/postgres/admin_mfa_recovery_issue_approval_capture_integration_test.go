//go:build integration

package postgres

import (
	"context"
	"encoding/json"
	"strconv"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
)

// Only the application policy callback is supplied here. Authentication, native
// Work, keyed admission, audit, outbox and approval custody use their real owners.
type recoveryIssueApprovalCaptureTestPolicy struct {
	tenant   authorization.TenantID
	approver authorization.SubjectID
	target   authorization.ResourceID
	deny     bool
}

func (p recoveryIssueApprovalCaptureTestPolicy) Decide(_ context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	r := c.Request
	allowed := !p.deny && c.PolicyRevision == 1 && r.Tenant == p.tenant && r.Subject.Kind == authorization.SubjectUser && r.Subject.ID == p.approver && r.Action == adminMFARecoveryIssueApprovalAction
	if r.Resource.Type == "identity.request-admission" {
		allowed = allowed && r.Resource.ID == adminMFARecoveryIssueApprovalAction
	} else {
		allowed = allowed && r.Resource.Type == "identity.user" && r.Resource.ID == p.target
	}
	outcome := authorization.Deny
	if allowed {
		outcome = authorization.Allow
	}
	return authorization.Decision{Outcome: outcome, Revision: 1}, nil
}

// Invoked after the existing whole-reset fixture has actually committed and
// replayed its native one-factor reset, while both real actor cookies remain
// live. This proves separate approval capture, not credential issue or delivery.
func testAdminMFARecoveryIssueApprovalCapture(t *testing.T, ctx context.Context, pool *database.Pool, source SessionServiceConfig, csrfKey session.CSRFKey, resetIntent mfa.AdminMFAResetIntent, reset mfa.AdminMFAResetResult, administratorRequest session.GetRequest, administratorCSRF session.CSRFToken, approverRequest session.GetRequest, approverCSRF session.CSRFToken) {
	t.Helper()
	if reset.Validate() != nil || reset.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("real committed reset fixture required")
	}
	source.Validation.Clock = sessionReadClock(func() time.Time { return time.Now().UTC() })
	for _, table := range []string{"audit.identity_command_bindings", "public.identity_outbox_bindings", "identity.request_key_mappings"} {
		var present bool
		if err := pool.Raw().QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, table).Scan(&present); err != nil || !present {
			t.Fatal("native capture owner history required: "+table, err)
		}
	}
	steps, err := (mfapg.AdminMFARecoveryIssueApprovalMigrationSource{Version: 8600}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range steps {
		applyResetApprovalCaptureTestMigration(t, ctx, pool, step)
	}

	r := resetIntent.Spec()
	var cascade, generation, authority, identifier, kind, identifierVersion, verificationVersion string
	if err := pool.Raw().QueryRow(ctx, `SELECT c.cascade_id,c.generation::text,c.authority_version::text,i.identifier_id,i.kind,i.version::text,i.verification_version::text
FROM identity.status_cascades c
JOIN identity.commands j ON j.tenant_id=c.tenant_id AND j.command_id=$4 AND j.purpose='identity.admin.mfa-reset' AND j.state='committed'
JOIN identity.identifiers i ON i.tenant_id=c.tenant_id AND i.user_id=c.user_id AND i.identifier_id='reset-target-recovery' AND i.verified AND i.verification_state=2
WHERE c.tenant_id=$1 AND c.user_id=$2 AND c.command_id=$3 AND c.cascade_kind='lifecycle.cascade.factor_reset'`, string(r.TenantID), string(r.UserID), string(reset.CommandID), mustCommandBytes(t, reset.CommandID)).Scan(&cascade, &generation, &authority, &identifier, &kind, &identifierVersion, &verificationVersion); err != nil {
		t.Fatal("read actual committed reset generation and verified channel", err)
	}
	version := func(raw string) uint64 {
		t.Helper()
		n, err := strconv.ParseUint(raw, 10, 64)
		if err != nil || n == 0 {
			t.Fatal("invalid native fixture version", err)
		}
		return n
	}
	intent, err := mfa.NewAdminMFARecoveryIssueIntent(mfa.AdminMFARecoveryIssueIntentSpec{
		TenantID: r.TenantID, UserID: r.UserID, AdministratorID: r.AdministratorID, ApproverID: r.ApproverID,
		ResetCommandID: reset.CommandID, ResetFactorAuthorityVersion: version(authority), ResetCascadeID: identity.CascadeID(cascade), ResetCascadeGeneration: version(generation),
		IdentifierKind: identity.IdentifierKind(kind), IdentifierID: identity.IdentifierID(identifier), IdentifierVersion: version(identifierVersion), VerificationVersion: version(verificationVersion),
		Reason: "independent native recovery issue approval",
	})
	if err != nil {
		t.Fatal(err)
	}
	spec := intent.Spec()
	policy := recoveryIssueApprovalCaptureTestPolicy{tenant: authorization.TenantID(spec.TenantID), approver: authorization.SubjectID(spec.ApproverID), target: authorization.ResourceID(spec.UserID)}
	configuration := func(policy recoveryIssueApprovalCaptureTestPolicy) AdminMFARecoveryIssueApprovalCaptureConfig {
		t.Helper()
		queryPolicy := kernel.CommandQueryPolicy{Authorization: policy, Clock: source.Validation.Clock, PolicyVersion: 1}
		keys, err := kernel.NewRequestKeyConfig("m13-native-recovery-issue-approval", [32]byte{93}, queryPolicy)
		if err != nil {
			t.Fatal(err)
		}
		return AdminMFARecoveryIssueApprovalCaptureConfig{
			Source: source, CSRF: csrfKey, PolicyID: "native-recovery-issue-approval", PolicyVersion: 1, AuditRetentionVersion: 1, ApprovalTTL: time.Minute,
			Coordinator: kernel.CoordinatorConfig{MaximumDuration: 3 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {94}}, QueryPolicy: &queryPolicy, AdmissionPolicy: &queryPolicy},
			RequestKeys: keys,
		}
	}
	capture, err := NewAdminMFARecoveryIssueApprovalCapture(pool, configuration(policy))
	if err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewIdempotencyKey([]byte("native-independent-recovery-issue-approval"))
	if err != nil {
		t.Fatal(err)
	}
	ref, err := capture.Capture(ctx, approverRequest, approverCSRF, key, intent)
	if err != nil || ref.Validate() != nil || ref.ID() == reset.CommandID {
		t.Fatal("independent native recovery issue approval did not commit", err)
	}
	if _, err := json.Marshal(ref); err == nil {
		t.Fatal("opaque typed reference allowed implicit export")
	}
	raw := mustCommandBytes(t, ref.ID())
	digest, err := intent.Digest()
	if err != nil {
		t.Fatal(err)
	}
	type retained struct {
		captured, cutoff                                time.Time
		userVersion, authorityVersion                   string
		approvals, journals, audits, events, issueCalls int
	}
	observe := func() retained {
		t.Helper()
		var out retained
		var journal, target, administrator, approver, resetAuthority, resetCascade, resetGeneration, channel, channelKind, channelVersion, verifiedVersion, policyID, policyVersion, namespace string
		var actualDigest, reserved, originalReset []byte
		if err := pool.Raw().QueryRow(ctx, `SELECT a.captured_at,a.valid_until,a.approver_user_version::text,a.approver_authority_version::text,
a.user_id,a.administrator_id,a.approver_id,a.reset_command_id,a.reset_factor_authority_version::text,a.reset_cascade_id,a.reset_cascade_generation::text,
a.identifier_id,a.identifier_kind,a.identifier_version::text,a.verification_version::text,a.intent_digest,a.reserved_command_id,a.policy_id,a.policy_version::text,a.authority_namespace,j.state,
(SELECT count(*) FROM identity_mfa.admin_recovery_issue_approvals WHERE tenant_id=$1),
(SELECT count(*) FROM identity.commands WHERE tenant_id=$1 AND purpose='identity.mfa.admin-recovery-issue-approval'),
(SELECT count(*) FROM audit.identity_command_bindings WHERE command_id=$2),
(SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$2),
(SELECT count(*) FROM identity.commands WHERE tenant_id=$1 AND purpose='identity.admin.mfa-recovery-issue')
FROM identity_mfa.admin_recovery_issue_approvals a JOIN identity.commands j ON j.tenant_id=a.tenant_id AND j.command_id=a.approval_id AND j.purpose='identity.mfa.admin-recovery-issue-approval'
WHERE a.tenant_id=$1 AND a.approval_id=$2`, string(spec.TenantID), raw).Scan(&out.captured, &out.cutoff, &out.userVersion, &out.authorityVersion,
			&target, &administrator, &approver, &originalReset, &resetAuthority, &resetCascade, &resetGeneration,
			&channel, &channelKind, &channelVersion, &verifiedVersion, &actualDigest, &reserved, &policyID, &policyVersion, &namespace, &journal,
			&out.approvals, &out.journals, &out.audits, &out.events, &out.issueCalls); err != nil {
			t.Fatal("read actual native committed issue approval rows", err)
		}
		if target != string(spec.UserID) || administrator != string(spec.AdministratorID) || approver != string(spec.ApproverID) || string(originalReset) != string(mustCommandBytes(t, spec.ResetCommandID)) ||
			resetAuthority != authority || resetCascade != cascade || resetGeneration != generation || channel != identifier || channelKind != kind || channelVersion != identifierVersion || verifiedVersion != verificationVersion ||
			string(actualDigest) != string(digest[:]) || reserved != nil || policyID != "native-recovery-issue-approval" || policyVersion != "1" || namespace != source.Profile.PolicyNamespace ||
			version(out.userVersion) == 0 || version(out.authorityVersion) == 0 || journal != "committed" || out.approvals != 1 || out.journals != 1 || out.audits != 1 || out.events != 1 || out.issueCalls != 0 ||
			!out.captured.Before(out.cutoff) || out.cutoff.After(out.captured.Add(time.Minute)) {
			t.Fatal("capture split original intent, custody, journal, audit or lifecycle; or issued a credential")
		}
		return out
	}
	original := observe()
	rebuilt, err := NewAdminMFARecoveryIssueApprovalCapture(pool, configuration(policy))
	if err != nil {
		t.Fatal(err)
	}
	replayed, err := rebuilt.Capture(ctx, approverRequest, approverCSRF, key, intent)
	if err != nil || replayed != ref || observe() != original {
		t.Fatal("reconstructed capture replaced original reference, epochs, cutoff or durable counts", err)
	}
	assertDenied := func(result mfa.AdminMFARecoveryIssueApprovalReference, err error) {
		t.Helper()
		if err == nil || result != (mfa.AdminMFARecoveryIssueApprovalReference{}) || observe() != original {
			t.Fatal("denied capture returned a locator or changed original durable state", err)
		}
	}
	for _, mutation := range []struct {
		name   string
		change func(*mfa.AdminMFARecoveryIssueIntentSpec)
	}{
		{"reason", func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.Reason = "different recovery issue reason" }},
		{"reset authority", func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.ResetFactorAuthorityVersion++ }},
		{"cascade generation", func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.ResetCascadeGeneration++ }},
		{"channel version", func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.IdentifierVersion++ }},
		{"verification version", func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.VerificationVersion++ }},
	} {
		changed := spec
		mutation.change(&changed)
		changedIntent, err := mfa.NewAdminMFARecoveryIssueIntent(changed)
		if err != nil {
			t.Fatal(err)
		}
		denied, err := rebuilt.Capture(ctx, approverRequest, approverCSRF, key, changedIntent)
		if err == nil || denied != (mfa.AdminMFARecoveryIssueApprovalReference{}) || observe() != original {
			t.Fatalf("same-key changed %s returned approval or changed original durable state", mutation.name)
		}
	}
	denied, err := rebuilt.Capture(ctx, administratorRequest, administratorCSRF, key, intent)
	assertDenied(denied, err)
	denied, err = rebuilt.Capture(ctx, approverRequest, administratorCSRF, key, intent)
	assertDenied(denied, err)
	deniedPolicy := policy
	deniedPolicy.deny = true
	forbidden, err := NewAdminMFARecoveryIssueApprovalCapture(pool, configuration(deniedPolicy))
	if err != nil {
		t.Fatal(err)
	}
	denied, err = forbidden.Capture(ctx, approverRequest, approverCSRF, key, intent)
	assertDenied(denied, err)
	t.Run("native recovery issuance commits and replays", func(t *testing.T) {
		testAdminMFARecoveryIssueExecution(t, ctx, pool, capture, intent, ref, administratorRequest, administratorCSRF, approverRequest, approverCSRF)
	})
}
