//go:build integration

package postgres

import (
	"bytes"
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	issuerpg "github.com/faustbrian/go-capability/postgres/identity"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

// Only application policy is supplied; actor admission and all effects use
// their actual native owners. Each action admits exactly its own human actor.
type recoveryIssueExecutionTestPolicy struct {
	intent                          mfa.AdminMFARecoveryIssueIntent
	attributes                      authorization.Attributes
	denyAdministrator, denyApprover bool
}

func (p recoveryIssueExecutionTestPolicy) Decide(_ context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	s, r := p.intent.Spec(), c.Request
	administrator := r.Action == adminMFARecoveryIssueAction && r.Subject.ID == authorization.SubjectID(s.AdministratorID) && !p.denyAdministrator
	approver := r.Action == adminMFARecoveryIssueApprovalAction && r.Subject.ID == authorization.SubjectID(s.ApproverID) && !p.denyApprover
	allowed := c.PolicyRevision == 1 && r.Subject.Kind == authorization.SubjectUser && r.Tenant == authorization.TenantID(s.TenantID) && (administrator || approver) && reflect.DeepEqual(r.Attributes, p.attributes)
	if r.Resource.Type == "identity.request-admission" {
		allowed = allowed && r.Resource.ID == authorization.ResourceID(r.Action)
	} else {
		allowed = allowed && r.Resource.Type == "identity.user" && r.Resource.ID == authorization.ResourceID(s.UserID)
	}
	outcome := authorization.Deny
	if allowed {
		outcome = authorization.Allow
	}
	return authorization.Decision{Outcome: outcome, Revision: 1}, nil
}

// Runs after the real reset and independent native capture and before cleanup.
// Durable queuing is proved here, not dispatch, recipient receipt or consumption.
func testAdminMFARecoveryIssueExecution(t *testing.T, ctx context.Context, pool *database.Pool, prior *AdminMFARecoveryIssueApprovalCapture, intent mfa.AdminMFARecoveryIssueIntent, approval mfa.AdminMFARecoveryIssueApprovalReference, administratorRequest session.GetRequest, administratorCSRF session.CSRFToken, approverRequest session.GetRequest, approverCSRF session.CSRFToken) {
	t.Helper()
	installAdminMFARecoveryIssueExecutionTestHistory(t, ctx, pool)
	config := newAdminMFARecoveryIssueExecutionTestConfig(t)
	policy := recoveryIssueExecutionTestPolicy{intent: intent, attributes: prior.caller(intent).Request.Attributes}
	newExecutor := func(policy recoveryIssueExecutionTestPolicy) *AdminMFARecoveryIssueExecutor {
		t.Helper()
		cfg := prior.config
		query := kernel.CommandQueryPolicy{Authorization: policy, Clock: prior.actors.clock, PolicyVersion: cfg.PolicyVersion}
		cfg.RequestKeys.Policy = query
		cfg.Coordinator.QueryPolicy, cfg.Coordinator.AdmissionPolicy = &query, &query
		capture, err := NewAdminMFARecoveryIssueApprovalCapture(pool, cfg)
		if err != nil {
			t.Fatal("reconstruct native approval owner", err)
		}
		owner, err := NewAdminMFARecoveryIssueExecutor(capture, config)
		if err != nil {
			t.Fatal("construct native issuance executor", err)
		}
		return owner
	}
	key := func(value string) identity.IdempotencyKey {
		t.Helper()
		out, err := identity.NewIdempotencyKey([]byte(value))
		if err != nil {
			t.Fatal("construct native issuance fixture request key", err)
		}
		return out
	}
	s := intent.Spec()
	// Compared only in memory. All stored credential custody is encrypted;
	// failure messages deliberately never print the snapshot.
	snapshot := func() string {
		t.Helper()
		var out string
		if err := pool.Raw().QueryRow(ctx, `SELECT jsonb_build_object(
'capabilities',(SELECT jsonb_agg(to_jsonb(c) ORDER BY capability_id) FROM public.capability_identity_one_use c WHERE tenant_id=$1 AND subject_id=$2 AND purpose='identity.mfa.admin-account-recovery'),
'deliveries',(SELECT jsonb_agg(to_jsonb(d) ORDER BY effect_id) FROM identity.delivery_intents d WHERE tenant_id=$1 AND subject_id=$2 AND purpose='identity.admin.mfa-recovery-issue'),
'approvals',(SELECT jsonb_agg(to_jsonb(a) ORDER BY approval_id) FROM identity_mfa.admin_recovery_issue_approvals a WHERE tenant_id=$1 AND user_id=$2),
'charges',(SELECT jsonb_agg(to_jsonb(r) ORDER BY command_id) FROM m13_issue_risk.counter_charges r WHERE tenant_id=$1 AND operation='identity.admin.mfa-recovery-issue'))::text`, string(s.TenantID), string(s.UserID)).Scan(&out); err != nil {
			t.Fatal("snapshot actual issue effects", err)
		}
		return out
	}
	before := snapshot()
	executor := newExecutor(policy)
	for _, denial := range []struct {
		name    string
		request session.GetRequest
		csrf    session.CSRFToken
		policy  recoveryIssueExecutionTestPolicy
	}{
		{"wrong-administrator", approverRequest, approverCSRF, policy},
		{"wrong-csrf", administratorRequest, approverCSRF, policy},
		{"administrator-policy-denied", administratorRequest, administratorCSRF, recoveryIssueExecutionTestPolicy{intent: intent, attributes: policy.attributes, denyAdministrator: true}},
		{"approver-policy-denied", administratorRequest, administratorCSRF, recoveryIssueExecutionTestPolicy{intent: intent, attributes: policy.attributes, denyApprover: true}},
	} {
		result, err := newExecutor(denial.policy).Issue(ctx, denial.request, denial.csrf, key("native-issue-denied-"+denial.name), intent, approval, "192.0.2.13")
		if err == nil || result.Outcome == identity.CommitOutcomeCommitted || snapshot() != before {
			t.Fatalf("%s changed issue effects or committed", denial.name)
		}
	}
	requestKey := key("native-recovery-issue-execution")
	result, err := executor.Issue(ctx, administratorRequest, administratorCSRF, requestKey, intent, approval, "192.0.2.13")
	if err != nil || result.Validate() != nil || result.Outcome != identity.CommitOutcomeCommitted || result.Feature == nil || result.Feature.Operation != adminMFARecoveryIssueRegistration().Operation || result.Feature.BeforeVersion != s.ResetFactorAuthorityVersion || result.Feature.AfterVersion != s.ResetFactorAuthorityVersion || result.Cascade != nil || result.AuditEventID == "" || result.Binding.TenantID != s.TenantID || result.Binding.UserID != s.UserID || result.Binding.ActorID != s.AdministratorID {
		t.Fatal("authorized native issue did not return its safe committed receipt", err)
	}
	type original struct {
		capability, effect, outputDigest string
		issued, expires                  time.Time
		generation                       string
	}
	observe := func() original {
		t.Helper()
		var out original
		var grantState, deliveryState, journal string
		var uses, grants, deliveries, audits, events, charges, dimensions int
		var sealed, reserved, scoped bool
		if err := pool.Raw().QueryRow(ctx, `SELECT c.capability_id,c.signed_issued_at,c.expires_at,c.origin_generation::text,c.state,c.uses,d.effect_id,d.state,j.state,md5(j.preparation_ciphertext),
d.ciphertext IS NOT NULL AND d.envelope_key_id IS NOT NULL AND NOT d.no_op AND d.payload_erased_at IS NULL,
a.reserved_command_id=$2,c.supersession_scope IS NOT NULL,
(SELECT count(*) FROM public.capability_identity_one_use WHERE origin_command_id=$3),
(SELECT count(*) FROM identity.delivery_intents WHERE tenant_id=$1 AND command_id=$2),
(SELECT count(*) FROM audit.identity_command_bindings WHERE command_id=$2),
(SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$2),
(SELECT count(*) FROM m13_issue_risk.counter_charges WHERE command_id=$2 AND allowed),
(SELECT count(*) FROM m13_issue_risk.counter_snapshots WHERE command_id=$2)
FROM public.capability_identity_one_use c
JOIN identity.commands j ON j.tenant_id=c.tenant_id AND j.command_id=$2 AND j.purpose='identity.admin.mfa-recovery-issue'
JOIN identity.delivery_intents d ON d.tenant_id=c.tenant_id AND d.command_id=$2 AND d.effect_index=0 AND d.purpose='identity.admin.mfa-recovery-issue'
JOIN identity_mfa.admin_recovery_issue_approvals a ON a.tenant_id=c.tenant_id AND a.approval_id=$4
WHERE c.tenant_id=$1 AND c.origin_command_id=$3 AND c.purpose='identity.mfa.admin-account-recovery' AND c.subject_id=$5 AND c.max_uses=1 AND c.expires_at=d.expires_at`, string(s.TenantID), mustCommandBytes(t, result.Binding.CommandID), string(result.Binding.CommandID), mustCommandBytes(t, approval.ID()), string(s.UserID)).Scan(&out.capability, &out.issued, &out.expires, &out.generation, &grantState, &uses, &out.effect, &deliveryState, &journal, &out.outputDigest, &sealed, &reserved, &scoped, &grants, &deliveries, &audits, &events, &charges, &dimensions); err != nil {
			t.Fatal("read actual committed issue owners", err)
		}
		if out.capability == "" || out.effect == "" || out.outputDigest == "" || out.generation != "1" || !out.issued.Before(out.expires) || out.expires.Sub(out.issued) != config.TTL || grantState != "issued" || uses != 0 || deliveryState != "planned" || journal != "committed" || !sealed || !reserved || !scoped || grants != 1 || deliveries != 1 || audits != 1 || events != 1 || charges != 1 || dimensions != 4 {
			t.Fatal("native issue split capability, delivery, approval, risk, audit or journal")
		}
		return out
	}
	originalIssue := observe()
	after := snapshot()
	rebuilt := newExecutor(policy)
	replayed, err := rebuilt.Issue(ctx, administratorRequest, administratorCSRF, requestKey, intent, approval, "192.0.2.13")
	if err != nil || !reflect.DeepEqual(replayed, result) || observe() != originalIssue || snapshot() != after {
		t.Fatal("reconstructed issue changed original receipt, generation, custody or effects", err)
	}
	changed := s
	changed.Reason = "different native issue intent"
	changedIntent, err := mfa.NewAdminMFARecoveryIssueIntent(changed)
	if err != nil {
		t.Fatal(err)
	}
	for _, replay := range []struct {
		name    string
		intent  mfa.AdminMFARecoveryIssueIntent
		network string
	}{
		{"changed typed intent", changedIntent, "192.0.2.13"},
		{"changed network", intent, "192.0.2.14"},
	} {
		denied, err := rebuilt.Issue(ctx, administratorRequest, administratorCSRF, requestKey, replay.intent, approval, replay.network)
		if err == nil || denied.Outcome == identity.CommitOutcomeCommitted || snapshot() != after {
			t.Fatalf("same-key %s changed original issue effects", replay.name)
		}
	}
	t.Run("native successor supersession and final-denial rollback", func(t *testing.T) {
		testAdminMFARecoveryIssueSuccessorAndRollback(t, ctx, pool, executor, config, intent, approval, result, requestKey, administratorRequest, administratorCSRF, approverRequest, approverCSRF)
	})
}

func newAdminMFARecoveryIssueExecutionTestConfig(t *testing.T) AdminMFARecoveryIssueConfig {
	t.Helper()
	// Matches native issuer/delivery construction in the accepted delivery
	// preparation fixture. No synthetic payload or grant enters the Issue call.
	signing := bytes.Repeat([]byte{41}, 32)
	signer, err := capability.NewHMACSHA256Signer("recovery-signing", signing)
	if err != nil {
		t.Fatal("construct capability signer", err)
	}
	verifier, err := capability.NewHMACSHA256Verifier(signing)
	if err != nil {
		t.Fatal("construct capability verifier", err)
	}
	keys, err := capability.NewKeySet([]capability.Key{{Issuer: "https://identity.test", ID: "recovery-signing", Verifier: verifier}})
	if err != nil {
		t.Fatal("construct capability key set", err)
	}
	issuer, err := issuerpg.NewIssuer(issuerpg.IssuerConfig{Crypto: capability.ServiceConfig{Issuer: "https://identity.test", Signer: signer, Resolver: keys, Clock: time.Now, Limits: capability.DefaultLimits()}, Audience: "recovery", CurrentReplayKeyVersion: 1, RetainedReplayKeys: map[uint32][32]byte{1: {42}}, PreparationTimeout: time.Second})
	if err != nil {
		t.Fatal("construct capability issuer", err)
	}
	codec, err := issuerpg.NewIssuancePreparationCodec(issuer, issuerpg.IssuancePreparationConfig{Deployment: "recovery-test", ActiveEnvelopeKey: "issuer", EnvelopeKeys: map[string][]byte{"issuer": bytes.Repeat([]byte{43}, 32)}, VerificationKeys: []issuerpg.PreparationVerificationKey{{ID: "recovery-signing", HMAC: signing}}, Clock: time.Now})
	if err != nil {
		t.Fatal("construct issuance preparation codec", err)
	}
	provider, err := keyring.New(map[string][]byte{"delivery": bytes.Repeat([]byte{44}, 32)})
	if err != nil {
		t.Fatal("construct delivery keyring", err)
	}
	crypto, err := envelope.NewService(provider)
	if err != nil {
		t.Fatal("construct delivery envelope", err)
	}
	owner, err := deliverypg.NewContributor(deliverypg.ContributorConfig{Deployment: "recovery-test", CurrentDigestKeyVersion: 1, RetainedDigestKeys: map[uint32][32]byte{1: {45}}, ActiveEnvelopeKeyID: "delivery", PreparationTimeout: time.Second, ProviderProfiles: map[uint64]deliverypg.ProviderProfile{1: {Provider: "test", PolicyVersion: 1}}}, crypto)
	if err != nil {
		t.Fatal("construct delivery contributor", err)
	}
	renderer, err := delivery.NewTemplateRenderer([]delivery.Template{{ID: "admin-recovery", Version: 1, Channel: delivery.ChannelEmail, Locale: "en", Body: "Recover: {{.link}}", ContentType: "text/plain", RequiredVariables: []string{"link"}, VariableSchema: []delivery.VariableSchema{{Name: "link", Kind: "url", Sensitive: true}}, AllowedOrigins: []string{"https://identity.test"}, MaxRenderedBytes: 4096}})
	if err != nil {
		t.Fatal("construct recovery template", err)
	}
	profile, err := mfa.NewAdminMFARecoveryCapabilityProfile(mfa.AdminMFARecoveryCapabilityProfileConfig{Issuer: "https://identity.test", Audience: "recovery"})
	if err != nil {
		t.Fatal("construct recovery capability profile", err)
	}
	pc := risk.PolicyConfig{Version: 3, Limits: risk.VelocityLimits{MaxDimensions: 4, MaxCounters: 16, MaxWindow: time.Hour, MaxLimit: 120, KeyBytes: 64, RetryAfterMax: time.Hour}, Profiles: []risk.Profile{
		{Class: risk.Authentication, Phase: risk.BeforeCredential, Dimensions: []risk.Dimension{risk.TenantDimension, risk.NetworkDimension, risk.DeviceDimension, risk.IdentifierDimension}, Window: 5 * time.Minute, Limit: 10, ThresholdAction: risk.Throttle, EvidenceTTL: 5 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"status", "velocity"}},
		{Class: risk.CredentialMutation, Phase: risk.ReserveWithCommand, Dimensions: []risk.Dimension{risk.TenantDimension, risk.SubjectDimension, risk.SessionDimension, risk.NetworkDimension}, Window: 15 * time.Minute, Limit: 5, ThresholdAction: risk.Deny, EvidenceTTL: 15 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"status", "velocity"}},
		{Class: risk.Privileged, Phase: risk.ReserveWithCommand, Dimensions: []risk.Dimension{risk.TenantDimension, risk.ActorDimension, risk.ResourceDimension, risk.NetworkDimension}, Window: time.Hour, Limit: 20, ThresholdAction: risk.Deny, EvidenceTTL: 15 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"status", "velocity"}},
		{Class: risk.StateNeutralRead, Phase: risk.BeforeReturn, Dimensions: []risk.Dimension{risk.TenantDimension, risk.SubjectOrNetworkDimension}, Window: time.Minute, Limit: 120, ThresholdAction: risk.Throttle, EvidenceTTL: time.Minute, Unknown: risk.StepUpWithIndependentFactor, MaxCounters: 2, RequiredSignals: []string{"status", "velocity"}},
	}}
	policy, err := risk.NewPolicy(pc)
	if err != nil {
		t.Fatal("construct recovery risk policy", err)
	}
	digest, err := risk.NewCounterDigestKey(7, bytes.Repeat([]byte{49}, 32))
	if err != nil {
		t.Fatal("construct counter digest key", err)
	}
	evidence, err := risk.NewEvidenceKey(1, bytes.Repeat([]byte{50}, 32), bytes.Repeat([]byte{51}, 32))
	if err != nil {
		t.Fatal("construct risk evidence key", err)
	}
	return AdminMFARecoveryIssueConfig{
		Delivery:          mfapg.AdminMFARecoveryIssueDeliveryConfig{Issuer: issuer, Codec: codec, Profile: profile, Delivery: owner, Renderer: renderer, Resolver: keys, Endpoint: "https://identity.test/recover", AllowedEndpoints: []string{"https://identity.test/recover"}, Template: "admin-recovery", TemplateVersion: 1, ProviderVersion: 1, Locales: []string{"en"}, ScopeKey: [32]byte{46}, Timeout: time.Second},
		Counters:          riskpg.Config{Schema: "m13_issue_risk", PolicyVersion: 3, EvidenceKeys: []risk.EvidenceKey{evidence}, EnvelopeKeys: map[string][]byte{"risk": bytes.Repeat([]byte{52}, 32)}, CurrentEnvelopeKey: "risk", CommandCounters: &risk.CommandCounterPolicyConfig{Policy: policy, Keys: []risk.CounterDigestKey{digest}}, EnforceLockouts: true},
		PreparationCrypto: crypto, PreparationKey: "delivery", PreparationProfile: [32]byte{53}, TTL: 2 * time.Minute,
	}
}

func installAdminMFARecoveryIssueExecutionTestHistory(t *testing.T, ctx context.Context, pool *database.Pool) {
	t.Helper()
	// The native transfer/MFA fixture installed 001–008 and prepared commands.
	// Refuse a missing prerequisite instead of fabricating/adopting native rows.
	var prepared bool
	if err := pool.Raw().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema='identity' AND table_name='commands' AND column_name='preparation_declaration') AND EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema='public' AND table_name='capability_identity_one_use' AND column_name='supersession_scope')`).Scan(&prepared); err != nil || !prepared {
		t.Fatal("actual populated capability and prepared-command histories required", err)
	}
	capabilities, err := (issuerpg.AdminMFARecoverySupersessionMigrationSource{}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range capabilities {
		if step.Version() < 9 {
			continue
		}
		// 011 is CREATE INDEX CONCURRENTLY: never wrap the selected suffix in
		// one transaction. Each actual source owns its declared phase.
		if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("apply actual native recovery supersession history", err)
		}
	}
	var deliveryInstalled bool
	if err := pool.Raw().QueryRow(ctx, `SELECT to_regclass('identity.delivery_intents') IS NOT NULL`).Scan(&deliveryInstalled); err != nil {
		t.Fatal(err)
	}
	if !deliveryInstalled {
		history, err := (deliverypg.MigrationSource{Base: kernel.MigrationSource{}, Version: 8700}).Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		applyResetApprovalCaptureTestMigration(t, ctx, pool, history[len(history)-1])
	}
	base := riskpg.CounterMigrationSource{Base: riskpg.ReservationMigrationSource{Base: riskpg.IssuanceIDMigrationSource{Base: riskpg.MigrationSource{Schema: "m13_issue_risk", Version: 8710}, Version: 8711}, Version: 8712}, Version: 8713}
	history, err := (riskpg.LockoutMigrationSource{Base: base, Version: 8714}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range history {
		applyResetApprovalCaptureTestMigration(t, ctx, pool, step)
	}
}
