//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestReferencePostgresAdminMFARecoveryIssueGo(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, adminMFARecoveryIssueGo: true,
	}, true)
}

func parseReferenceAdminMFARecoveryVersion(t *testing.T, value string) uint64 {
	t.Helper()
	version, err := strconv.ParseUint(value, 10, 64)
	if err != nil || version == 0 {
		t.Fatal("observed authority did not contain a valid nonzero version")
	}
	return version
}

// configureReferenceAdminMFAResetGo selects the native Go two-person
// administrative MFA reset with its pending reset consumer manifest.
func configureReferenceAdminMFAResetGo(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	query := c.OTP.RequestKeys.Policy
	c.OTP.Coordinator.QueryPolicy, c.OTP.Coordinator.AdmissionPolicy = &query, &query
	contracts := make(map[string]kernel.StatusConsumerContract)
	for _, owner := range identity.FactorResetConsumers() {
		contracts[owner] = kernel.StatusConsumerContract{Version: 1, Fingerprint: [32]byte{1}}
	}
	cascade, err := kernel.NewFactorResetCascadePolicy(kernel.FactorResetCascadeConfig{
		PolicyVersion: 1, MaximumDuration: time.Hour, ConsumerContracts: contracts,
	})
	if err != nil {
		t.Fatal("configure pending reset consumer manifest", err)
	}
	c.AdminMFAReset = &reference.AdminMFAResetConfiguration{
		PolicyID: "reference-admin-mfa-reset", PolicyVersion: 9, AuditRetentionVersion: 1,
		ApprovalTTL: 5 * time.Minute, Cascade: cascade,
	}
}

// This is deployment authorization only. Native owners must independently
// authenticate both humans, retain approvals, and establish committed reset.
type referenceAdminMFARecoveryIssuePolicy struct {
	administrator, approver, target identity.UserID
}

func (p *referenceAdminMFARecoveryIssuePolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	r := c.Request
	var actor identity.UserID
	switch r.Action {
	case "identity.admin.mfa-reset", "identity.admin.mfa-recovery-issue":
		actor = p.administrator
	case "identity.mfa.admin-reset-approval", "identity.mfa.admin-recovery-issue-approval":
		actor = p.approver
	default:
		// A graph with organizations keeps their policy for their actions.
		if strings.HasPrefix(string(r.Action), "identity.organization.") {
			return (referenceOrganizationPolicy{}).Decide(ctx, c)
		}
		return (referenceRegistrationPolicy{}).Decide(ctx, c)
	}
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	allowed := actor != "" && p.target != "" && c.PolicyRevision == 9 && r.Tenant == otpTenant &&
		r.Subject.Kind == authorization.SubjectUser && r.Subject.ID == authorization.SubjectID(actor) &&
		(r.Resource.Type == "identity.user" && r.Resource.ID == authorization.ResourceID(p.target) ||
			r.Resource.Type == "identity.request-admission" && r.Resource.ID == authorization.ResourceID(r.Action))
	outcome := authorization.Deny
	if allowed {
		outcome = authorization.Allow
	}
	return authorization.Decision{Outcome: outcome, Revision: 9}, nil
}

func configureReferenceAdminMFARecoveryIssueGo(t *testing.T, c *reference.StoreConfiguration, origin string) {
	t.Helper()
	configureReferenceAdminMFAResetGo(t, c)
	counters := c.PasswordSignup.Counters
	commandCounters := *counters.CommandCounters
	commandCounters.Policy, commandCounters.Keys = c.Velocity.Native.Policy, c.Velocity.Native.Keys
	counters.CommandCounters = &commandCounters
	counters.EnforceLockouts = true
	admission, err := commandCounters.Policy.Admit("identity.admin.mfa-recovery-issue")
	if err != nil {
		t.Fatal("select recovery issuance native risk operation", err)
	}
	counters.PolicyVersion = admission.PolicyVersion
	c.Delivery.Templates = append(c.Delivery.Templates, delivery.Template{
		ID: "admin-recovery", Version: 1, Channel: delivery.ChannelEmail, Locale: "en",
		Body: "Recover: {{.link}}", ContentType: "text/plain", RequiredVariables: []string{"link"},
		VariableSchema: []delivery.VariableSchema{{Name: "link", Kind: "url", Sensitive: true}},
		AllowedOrigins: []string{origin}, MaxRenderedBytes: 4096,
	})
	issuer := c.PasswordSignup.Issuer
	issuer.Audience = "administrative-account-recovery"
	c.AdminMFARecoveryIssue = &reference.AdminMFARecoveryIssueConfiguration{
		RequestKeys: c.OTP.RequestKeys, Issuer: issuer, Preparation: c.PasswordSignup.Preparation,
		Counters: counters, PolicyID: "reference-admin-recovery-issue", ApprovalTTL: 5 * time.Minute,
		TTL: time.Minute, PreparationKey: "issue-envelope", PreparationProfile: [32]byte{231},
		Endpoint: origin + "/administrative-recovery", AllowedEndpoints: []string{origin + "/administrative-recovery"},
		Template: "admin-recovery", TemplateVersion: 1, ProviderVersion: 1, Locales: []string{"en"},
		ScopeKey: [32]byte{232}, Timeout: time.Second,
	}
}

// The selected owner requires all eleven immutable native steps on its existing
// ledger. In particular 008 and 011 keep their original nontransactional mode;
// Reference's transactional predecessor is already committed at this call site.
func installReferenceAdminMFARecoveryIssueCapabilityHistory(t *testing.T, ctx context.Context, f liveStores, stores reference.StoreSet) {
	t.Helper()
	source, err := stores.AdminMFARecoveryIssueCapabilityMigrations(ctx)
	if err != nil {
		t.Fatal("obtain selected native recovery capability history", err)
	}
	history, err := source.Load(ctx)
	if err != nil || len(history) != 11 || history[10].Version() != 11 || history[10].Name() != "admin_mfa_recovery_supersession_candidates" || history[10].TransactionMode() != migrations.TransactionModeNone {
		t.Fatal("selected recovery capability history lost its pinned native index", err)
	}
	db := stdlib.OpenDBFromPool(f.pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal("construct native capability migration backend", err)
	}
	backend, err = backend.ForNamespace("identity_capability")
	if err != nil {
		t.Fatal("select original capability ledger namespace", err)
	}
	runner, err := migrations.NewRunner(source, backend)
	if err != nil {
		t.Fatal("construct native recovery capability runner", err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("apply complete native recovery capability history after Reference bootstrap", err)
	}
	records, err := backend.ReadLedger(ctx)
	if err != nil || len(records) != len(history) {
		t.Fatal("native recovery capability ledger is not complete", err)
	}
	for i, step := range history {
		if records[i].Version() != step.Version() || records[i].Name() != step.Name() || records[i].Checksum() != step.Checksum() || records[i].Dirty() {
			t.Fatal("native recovery capability ledger changed immutable source identity")
		}
	}
	var indexReady bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_index
WHERE indexrelid=pg_catalog.to_regclass('public.capability_admin_mfa_recovery_supersession_candidates')
AND indrelid=pg_catalog.to_regclass('public.capability_identity_one_use')
AND indisvalid AND indisready AND indislive)`).Scan(&indexReady); err != nil || !indexReady {
		t.Fatal("native recovery capability index is not ready", err)
	}
}

// Genuine setup, reset and independent approval stay with their existing owners.
// Only issuance selects either the native Go or browser HTTPS entry point; both
// share the same durable-effect and actual worker-delivery proof below.
func proveReferenceAdminMFARecoveryIssueJourney(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, config reference.StoreConfiguration, policy *referenceAdminMFARecoveryIssuePolicy, client *http.Client, base, origin string, messages <-chan string, browser, browserReset bool) {
	t.Helper()
	reset, err := features.AdminMFAReset()
	if err != nil {
		t.Fatal("selected native reset prerequisite unavailable", err)
	}
	issue, err := features.AdminMFARecoveryIssue()
	if err != nil {
		t.Fatal("selected native recovery issuer unavailable", err)
	}
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	transport := *client
	transport.Jar = nil
	administratorCookies, administratorCSRF := referenceAdminThroughMFA(t, ctx, &transport, base, origin, features, workers, messages,
		"m13-recovery-administrator", "synthetic-registration-password", nil, nil)
	approverCookies, approverCSRF := referenceAdminThroughMFA(t, ctx, &transport, base, origin, features, workers, messages,
		"m13-recovery-approver", "synthetic-registration-password", nil, nil)
	administrator := organizationHumanFromSession(t, ctx, sessions, administratorCookies, administratorCSRF)
	approver := organizationHumanFromSession(t, ctx, sessions, approverCookies, approverCSRF)
	waitReferenceAdminMFARecoveryIssueSetupBudget(t, ctx, config)
	var target organizationTestHuman
	referenceAdminThroughMFA(t, ctx, &transport, base, origin, features, workers, messages,
		"m13-recovery-target", "synthetic-registration-password", nil, nil,
		func(registered organizationTestHuman) { target = registered })
	if administrator.user == approver.user || administrator.user == target.user || approver.user == target.user || target.identifier == "" {
		t.Fatal("recovery requires three independent genuine registered humans and the target's verified identifier")
	}
	policy.administrator, policy.approver, policy.target = administrator.user, approver.user, target.user
	request := func(cookies []*http.Cookie, rawCSRF string) (session.GetRequest, session.CSRFToken) {
		t.Helper()
		token, err := session.ParseToken(cookies[0].Value)
		if err != nil {
			t.Fatal("parse original native cookie")
		}
		credential, err := session.NewCredential(session.CredentialCookie, token)
		if err != nil {
			t.Fatal("retain original native credential")
		}
		csrf, err := session.ParseCSRFToken(rawCSRF)
		if err != nil {
			t.Fatal("parse original native synchronizer")
		}
		return session.GetRequest{TenantID: otpTenant, Credential: credential}, csrf
	}
	administratorRequest, administratorSync := request(administratorCookies, administratorCSRF)
	approverRequest, approverSync := request(approverCookies, approverCSRF)
	key := func(text string) identity.IdempotencyKey {
		t.Helper()
		key, err := identity.NewIdempotencyKey([]byte(text))
		if err != nil {
			t.Fatal("construct stable administrative request key")
		}
		return key
	}
	activeFactors := 1
	var securityKey []byte
	if f.securityKeys {
		securityKey, activeFactors = seedReferenceConfirmedSecurityKey(t, ctx, f, target.user), 2
	}
	var factorVersionWire, identifierVersionWire, verificationVersionWire, userAuthorityWire, identifierAuthorityWire, credentialAuthorityWire string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT a.version::text,i.version::text,i.verification_version::text,u.authority_version::text,u.identifier_version::text,u.credential_version::text
FROM identity_mfa.factor_authorities a JOIN identity.users u USING(tenant_id,user_id)
JOIN identity.identifiers i USING(tenant_id,user_id)
WHERE a.tenant_id=$1 AND a.user_id=$2 AND i.identifier_id=$3 AND i.kind='email' AND i.verified AND i.verification_state=2 AND a.active_factors=$4`,
		otpTenant, string(target.user), string(target.identifier), activeFactors).Scan(&factorVersionWire, &identifierVersionWire, &verificationVersionWire, &userAuthorityWire, &identifierAuthorityWire, &credentialAuthorityWire); err != nil {
		t.Fatal("observe real enrolled target and verified channel authority", err)
	}
	parseVersion := func(value string) uint64 {
		return parseReferenceAdminMFARecoveryVersion(t, value)
	}
	factorVersion, identifierVersion, verificationVersion := parseVersion(factorVersionWire), parseVersion(identifierVersionWire), parseVersion(verificationVersionWire)
	userAuthority, identifierAuthority, credentialAuthority := parseVersion(userAuthorityWire), parseVersion(identifierAuthorityWire), parseVersion(credentialAuthorityWire)
	recovery, err := kernel.NewAdminMFAResetRecoveryChannel(otpTenant, target.user, kernel.VerifiedIdentifierAdmission{
		IdentifierID: target.identifier, Kind: identity.IdentifierEmail, IdentifierVersion: identifierVersion, VerificationVersion: verificationVersion,
		User: kernel.UserAuthorityAdmission{UserAuthorityVersion: userAuthority, IdentifierAuthorityVersion: identifierAuthority, CredentialAuthorityVersion: credentialAuthority},
	})
	if err != nil {
		t.Fatal("select actual verified recovery channel", err)
	}
	resetIntent, err := mfa.NewAdminMFAResetIntent(mfa.AdminMFAResetIntentSpec{
		TenantID: otpTenant, UserID: target.user, AdministratorID: identity.ActorID(administrator.user), ApproverID: identity.ActorID(approver.user),
		Target: mfa.AllFactors, ExpectedAuthorityVersion: factorVersion, Reason: "independently approved account recovery",
	})
	if err != nil {
		t.Fatal(err)
	}
	resetApproval, err := reset.Capture(ctx, approverRequest, approverSync, key("m13-reference-reset-approval"), resetIntent)
	if err != nil {
		t.Fatal("capture genuine independent reset approval", err)
	}
	var resetResult mfa.AdminMFAResetResult
	if browserReset {
		// A second genuine approval of the same intent stays unused until the
		// first commit moves factor authority, so it proves the version fence.
		second, err := reset.Capture(ctx, approverRequest, approverSync, key("m13-reference-reset-approval-second"), resetIntent)
		if err != nil || second.ID() == resetApproval.ID() {
			t.Fatal("capture second independent reset approval", err)
		}
		resetResult = proveReferenceAdminMFAResetHTTPS(t, ctx, &transport, base, origin, administratorCookies, administratorCSRF, approverCookies, approverCSRF, resetIntent, resetApproval, second, referenceAdminMFAResetChannel{
			identifier: target.identifier, identifierVersion: identifierVersion, verificationVersion: verificationVersion,
			userAuthority: userAuthority, identifierAuthority: identifierAuthority, credentialAuthority: credentialAuthority,
		}, func() uint64 {
			var wire string
			if err := f.pool.Raw().QueryRow(ctx, `SELECT version::text FROM identity_mfa.factor_authorities WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(target.user)).Scan(&wire); err != nil {
				t.Fatal("read target factor authority", err)
			}
			return parseVersion(wire)
		})
	} else {
		resetResult, err = reset.Execute(ctx, administratorRequest, administratorSync, key("m13-reference-reset"), resetIntent, resetApproval, recovery)
	}
	if err != nil || resetResult.Outcome != identity.CommitOutcomeCommitted || resetResult.AuthorityVersion != factorVersion+1 {
		t.Fatal("commit real target reset prerequisite", err)
	}
	if f.securityKeys {
		requireReferenceSecurityKeyReset(t, ctx, f, target.user, securityKey, resetResult.CommandID)
	}
	var cascade identity.CascadeID
	var generationWire string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT cascade_id,generation::text FROM identity.status_cascades
WHERE tenant_id=$1 AND user_id=$2 AND command_id=$3 AND cascade_kind='lifecycle.cascade.factor_reset' AND authority_version=$4 AND state='pending'`,
		otpTenant, string(target.user), string(resetResult.CommandID), resetResult.AuthorityVersion).Scan(&cascade, &generationWire); err != nil {
		t.Fatal("read actual committed pending reset cascade", err)
	}
	generation := parseVersion(generationWire)
	intent, err := mfa.NewAdminMFARecoveryIssueIntent(mfa.AdminMFARecoveryIssueIntentSpec{
		TenantID: otpTenant, UserID: target.user, AdministratorID: identity.ActorID(administrator.user), ApproverID: identity.ActorID(approver.user),
		ResetCommandID: resetResult.CommandID, ResetFactorAuthorityVersion: resetResult.AuthorityVersion, ResetCascadeID: cascade, ResetCascadeGeneration: generation,
		IdentifierKind: identity.IdentifierEmail, IdentifierID: target.identifier, IdentifierVersion: identifierVersion, VerificationVersion: verificationVersion,
		Reason: "separately approved delivery after the committed reset",
	})
	if err != nil {
		t.Fatal(err)
	}
	neutralState := func() string {
		t.Helper()
		var snapshot string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT jsonb_build_object(
'user',(SELECT to_jsonb(u) FROM identity.users u WHERE tenant_id=$1 AND user_id=$2),
'authority',(SELECT to_jsonb(a) FROM identity_mfa.factor_authorities a WHERE tenant_id=$1 AND user_id=$2),
'cascade',(SELECT to_jsonb(c) FROM identity.status_cascades c WHERE tenant_id=$1 AND cascade_id=$3),
'sessions',(SELECT jsonb_agg(to_jsonb(s) ORDER BY session_id) FROM `+pgx.Identifier{config.Session.Native.Execution.Repository.Schema, "sessions"}.Sanitize()+` s WHERE tenant_id=$1 AND user_id=$2))::text`,
			otpTenant, string(target.user), string(cascade)).Scan(&snapshot); err != nil {
			t.Fatal("observe original reset state without disclosing custody", err)
		}
		return snapshot
	}
	originalReset := neutralState()
	approvalKey := key("m13-reference-recovery-approval")
	approval, err := issue.Capture(ctx, approverRequest, approverSync, approvalKey, intent)
	if err != nil || approval.Validate() != nil || approval.ID() == resetApproval.ID() {
		t.Fatal("capture separate genuine recovery approval", err)
	}
	if replay, err := issue.Capture(ctx, approverRequest, approverSync, approvalKey, intent); err != nil || replay.ID() != approval.ID() {
		t.Fatal("same-key capture did not retain original independent approval", err)
	}
	var grantsBeforeIssue, deliveriesBeforeIssue int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT
(SELECT count(*) FROM public.capability_identity_one_use WHERE tenant_id=$1 AND subject_id=$2 AND purpose='identity.mfa.admin-account-recovery'),
(SELECT count(*) FROM identity.delivery_intents WHERE tenant_id=$1 AND subject_id=$2 AND purpose='identity.admin.mfa-recovery-issue')`,
		otpTenant, string(target.user)).Scan(&grantsBeforeIssue, &deliveriesBeforeIssue); err != nil || grantsBeforeIssue != 0 || deliveriesBeforeIssue != 0 || neutralState() != originalReset {
		t.Fatal("approval capture issued recovery material or changed the original reset", err)
	}
	var issueCommand identity.CommandID
	var replay, conflict func()
	if browser {
		issueCommand, replay, conflict = beginReferenceAdminMFARecoveryIssueHTTPS(t, ctx, &transport, base, origin, administratorCookies, administratorCSRF, intent, approval)
	} else {
		issueKey := key("m13-reference-recovery-issue")
		result, err := issue.Issue(ctx, administratorRequest, administratorSync, issueKey, intent, approval, "127.0.0.1")
		if err != nil || result.Validate() != nil || result.Outcome != identity.CommitOutcomeCommitted || result.Feature == nil || result.Cascade != nil ||
			result.Feature.BeforeVersion != resetResult.AuthorityVersion || result.Feature.AfterVersion != resetResult.AuthorityVersion ||
			result.Binding.UserID != target.user || result.Binding.ActorID != identity.ActorID(administrator.user) {
			t.Fatal("issue did not return exact safe committed metadata without another reset", err)
		}
		issueCommand = result.Binding.CommandID
		replay = func() {
			t.Helper()
			borrowedAgain, err := features.AdminMFARecoveryIssue()
			if err != nil {
				t.Fatal(err)
			}
			if repeated, err := borrowedAgain.Issue(ctx, administratorRequest, administratorSync, issueKey, intent, approval, "127.0.0.1"); err != nil || !reflect.DeepEqual(repeated, result) {
				t.Fatal("same-key issue changed its original safe committed receipt", err)
			}
		}
	}
	if neutralState() != originalReset {
		t.Fatal("issuance changed the original target reset, user or session state")
	}
	commandBytes, err := base64.RawURLEncoding.Strict().DecodeString(string(issueCommand))
	if err != nil {
		t.Fatal("decode native issue command correlation")
	}
	approvalBytes, err := base64.RawURLEncoding.Strict().DecodeString(string(approval.ID()))
	if err != nil {
		t.Fatal("decode native approval correlation")
	}
	snapshot := func() string {
		t.Helper()
		var snapshot string
		var grants, deliveries, audits, events, charges int
		var reserved, sealed bool
		riskCharges := pgx.Identifier{config.AdminMFARecoveryIssue.Counters.Schema, "counter_charges"}.Sanitize()
		if err := f.pool.Raw().QueryRow(ctx, `SELECT
(SELECT count(*) FROM public.capability_identity_one_use WHERE origin_command_id=$3 AND tenant_id=$1 AND subject_id=$2 AND purpose='identity.mfa.admin-account-recovery' AND max_uses=1 AND uses=0 AND state='issued'),
(SELECT count(*) FROM identity.delivery_intents WHERE command_id=$4 AND tenant_id=$1 AND subject_id=$2 AND purpose='identity.admin.mfa-recovery-issue' AND state='planned'),
(SELECT count(*) FROM audit.identity_command_bindings WHERE command_id=$4),
(SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$4),
(SELECT count(*) FROM `+riskCharges+` WHERE command_id=$4 AND allowed),
(SELECT reserved_command_id=$4 FROM identity_mfa.admin_recovery_issue_approvals WHERE tenant_id=$1 AND approval_id=$5),
(SELECT ciphertext IS NOT NULL AND envelope_key_id IS NOT NULL AND NOT no_op AND payload_erased_at IS NULL FROM identity.delivery_intents WHERE tenant_id=$1 AND command_id=$4 AND effect_index=0),
jsonb_build_object(
'grant',(SELECT jsonb_agg(to_jsonb(c) ORDER BY capability_id) FROM public.capability_identity_one_use c WHERE origin_command_id=$3),
'delivery',(SELECT jsonb_agg(to_jsonb(d) ORDER BY effect_id) FROM identity.delivery_intents d WHERE command_id=$4),
'approval',(SELECT to_jsonb(a) FROM identity_mfa.admin_recovery_issue_approvals a WHERE tenant_id=$1 AND approval_id=$5),
'journal',(SELECT to_jsonb(j) FROM identity.commands j WHERE tenant_id=$1 AND command_id=$4),
'charge',(SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text) FROM `+riskCharges+` r WHERE command_id=$4),
'counters',(SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text) FROM `+pgx.Identifier{config.AdminMFARecoveryIssue.Counters.Schema, "counter_snapshots"}.Sanitize()+` r WHERE command_id=$4),
'authority',(SELECT to_jsonb(a) FROM identity_mfa.factor_authorities a WHERE tenant_id=$1 AND user_id=$2),
'sessions',(SELECT jsonb_agg(to_jsonb(s) ORDER BY session_id) FROM `+pgx.Identifier{config.Session.Native.Execution.Repository.Schema, "sessions"}.Sanitize()+` s WHERE tenant_id=$1 AND user_id=$2))::text`,
			otpTenant, string(target.user), string(issueCommand), commandBytes, approvalBytes).Scan(&grants, &deliveries, &audits, &events, &charges, &reserved, &sealed, &snapshot); err != nil {
			t.Fatal("observe actual capability, delivery, approval and protected command effects", err)
		}
		if grants != 1 || deliveries != 1 || audits != 1 || events != 1 || charges != 1 || !reserved || !sealed {
			t.Fatal("issuance split or duplicated durable capability, encrypted delivery, approval, risk or protected effects")
		}
		return snapshot
	}
	original := snapshot()
	replay()
	if conflict != nil {
		conflict()
	}
	if snapshot() != original {
		t.Fatal("same-command retry or conflict changed original durable effects")
	}
	proveReferenceAdminMFARecoveryDelivery(t, ctx, f, workers, config, intent, issueCommand, replay)
}
