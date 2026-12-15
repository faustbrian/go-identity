//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/jackc/pgx/v5"
)

func TestReferenceOriginalBreakGlassConsumeFromRealPasswordTOTP(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true,
		enforcementAdminAdmission: true, breakGlassIssue: true, ssoBreakGlassIssueHTTPS: true,
		ssoBreakGlassConsumeReference: true,
	}, true)
}

func (fixture *referenceEnforcementAdminFixture) proveReferenceOriginalBreakGlassConsume(t *testing.T, ctx context.Context, stores liveStores,
	c reference.StoreConfiguration, deps reference.ReferenceDependencies, workers []deliverypg.WorkerConfig,
	issueConfig ssopg.BreakGlassIssueConfig, authentication ssopg.EnforcementAdminRequest,
) {
	t.Helper()
	const origin = "https://reference-recovery.example.invalid"
	const actor identity.ActorID = "reference-original-recovery-service"
	const policy = "reference-original-recovery"
	issuer := c.PasswordSignup.Issuer
	issuer.Audience = "identity.sso.break-glass"
	browserKey, err := session.NewDigestKey(41, bytes.Repeat([]byte{241}, 32))
	if err != nil {
		t.Fatal(err)
	}
	recoveryKey, err := session.NewDigestKey(42, bytes.Repeat([]byte{242}, 32))
	if err != nil {
		t.Fatal(err)
	}
	csrfKey, err := session.NewCSRFKey(43, bytes.Repeat([]byte{243}, 32))
	if err != nil {
		t.Fatal(err)
	}
	c.SSOBreakGlassConsume = &reference.SSOBreakGlassConsumeConfiguration{
		TenantID: otpTenant, OrganizationID: string(fixture.organization), Origin: origin, ActorID: actor, PolicyID: policy,
		Authorization: referenceBreakGlassConsumePolicy{actor: actor, recipient: fixture.breakGlass.recipient}, RecoveryIssuer: issuer,
		BrowserLookupKeys: map[uint32]session.DigestKey{41: browserKey}, BrowserLookupKeyVersion: 41,
		RecoveryLookupKey: recoveryKey, RecoveryCSRFKey: csrfKey,
	}
	if consume := fixture.breakGlass.httpsConsume; consume != nil {
		consume(ctx, stores, c, issueConfig, authentication)
		return
	}
	compose := func(configuration reference.StoreConfiguration) (reference.StoreSet, reference.FeatureSet) {
		t.Helper()
		graph, err := reference.ComposeStores(configuration, deps)
		if err != nil {
			t.Fatal("compose original recovery stores", err)
		}
		t.Cleanup(func() {
			cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
			defer stop()
			if err := graph.Close(cleanup); err != nil {
				t.Error("close original recovery graph", err)
			}
		})
		providers, err := reference.ComposeProviders(graph)
		if err != nil {
			t.Fatal(err)
		}
		workerSet, err := reference.ComposeWorkers(graph, providers, workers...)
		if err != nil {
			t.Fatal(err)
		}
		features, err := reference.ComposeFeatures(graph, providers, workerSet)
		if err != nil {
			t.Fatal(err)
		}
		return graph, features
	}
	off := c
	off.SSOBreakGlassConsume = nil
	_, unselected := compose(off)
	if handle, err := unselected.SSOBreakGlassConsume(); err == nil || handle != nil {
		t.Fatal("original required-SSO graph implicitly granted redemption")
	}
	graph, features := compose(c)
	owner, err := features.SSOBreakGlassConsume()
	if err != nil {
		t.Fatal("select original recovery handle", err)
	}
	if _, err := owner.BeginBreakGlassRecovery(ctx, ssopg.BreakGlassBeginRequest{TenantID: otpTenant, OrganizationID: fixture.organization}); err == nil {
		t.Fatal("uninitialized graph reached original recovery owner")
	}
	apply := applyRequest(t, ctx, graph, []reference.ModuleID{"identity/postgres"})
	apply.CommandID = enterpriseCommand(t)
	apply.IdempotencyKey = enterpriseKey(t, "original-break-glass-consume-history")
	if result, err := graph.ReferenceMigrationApply(ctx, apply); err != nil || result.Result.State() != reference.MigrationApplied {
		t.Fatal("apply selected original redemption histories", err)
	}
	if err := features.Initialize(ctx); err != nil {
		t.Fatal("initialize original recovery graph", err)
	}

	// This fresh capability is issued by the genuine current password/TOTP
	// administrator, not reconstructed from a consumed sibling's storage row.
	issue, err := ssopg.NewBreakGlassIssueService(stores.pool, issueConfig)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := issue.BreakGlassIssue(ctx, ssopg.BreakGlassIssueRequest{
		Authentication: authentication, CommandID: commandIDForReference(t), PolicyVersion: 7,
		Recipient: fixture.breakGlass.recipient, Reason: "Synthetic original Reference recovery exercise",
	})
	if err != nil {
		t.Fatal("issue distinct original grant through current MFA administrator", err)
	}
	var proof capability.Proof
	var grant capability.Grant
	if err := issued.Reveal(ctx, func(ctx context.Context, raw []byte) error {
		var err error
		grant, err = capability.Verify(ctx, string(raw), issuer.Crypto.Resolver, capability.VerifyOptions{Issuer: issuer.Crypto.Issuer, Now: time.Now().UTC(), Limits: issuer.Crypto.Limits})
		if err != nil {
			return err
		}
		proof, err = capability.ParseProof(string(raw), issuer.Crypto.Limits)
		return err
	}); err != nil {
		t.Fatal("receive original signed recovery grant", err)
	}
	defer func() {
		if err := proof.Transfer(context.Background(), func(context.Context, []byte) error { return nil }); err != nil {
			t.Error("dispose recovery proof", err)
		}
	}()
	payload := grant.Payload()
	if payload.Tenant != otpTenant || payload.Resource != string(fixture.organization) || payload.Subject != string(fixture.breakGlass.recipient) || payload.MaxUses != 1 || !payload.ExpiresAt.Equal(issued.ExpiresAt) {
		t.Fatal("fresh original recovery grant lost actual administrator-selected scope")
	}
	repository := c.Session.Native.Execution.Repository
	snapshot := func() string {
		t.Helper()
		var snapshot string
		for _, table := range []pgx.Identifier{{repository.Schema, "sessions"}, {"identity_password", "credentials"}, {"sso_providers", "enforcement_policies"}} {
			var rows string
			if err := stores.pool.Raw().QueryRow(ctx, `SELECT COALESCE(jsonb_agg(row_data ORDER BY row_data::text),'[]'::jsonb)::text FROM (SELECT to_jsonb(t) AS row_data FROM `+table.Sanitize()+` t) snapshot`).Scan(&rows); err != nil {
				t.Fatal("snapshot independent regular authority", err)
			}
			snapshot += rows
		}
		return snapshot
	}
	unchanged := snapshot()
	assertGrant := func(wantState string, wantUses, wantSessions int) {
		t.Helper()
		var state string
		var uses, sessions int
		if err := stores.pool.Raw().QueryRow(ctx, `SELECT state,uses,(SELECT count(*) FROM `+pgx.Identifier{repository.Schema, "sso_recovery_sessions"}.Sanitize()+` WHERE tenant_id=$1 AND capability_id=$2) FROM public.capability_identity_one_use WHERE tenant_id=$1 AND capability_id=$2`, otpTenant, payload.ID).Scan(&state, &uses, &sessions); err != nil || state != wantState || uses != wantUses || sessions != wantSessions {
			t.Fatal("original Reference consumption spent or duplicated authority unexpectedly", err)
		}
		if snapshot() != unchanged {
			t.Fatal("original Reference consumption changed independent regular authority")
		}
	}
	begin := ssopg.BreakGlassBeginRequest{TenantID: otpTenant, OrganizationID: fixture.organization, PolicyVersion: 7, Origin: origin, Proof: proof, CommandID: commandIDForReference(t)}
	for _, variant := range []string{"tenant", "organization", "origin", "revision"} {
		r := begin
		r.CommandID = commandIDForReference(t)
		switch variant {
		case "tenant":
			r.TenantID = "foreign-recovery-tenant"
		case "organization":
			r.OrganizationID = "foreign-recovery-organization"
		case "origin":
			r.Origin = "https://foreign-recovery.example.invalid"
		case "revision":
			r.PolicyVersion++
		}
		denied, err := owner.BeginBreakGlassRecovery(ctx, r)
		if err == nil {
			t.Fatal("cross-scope Reference initiation was admitted", variant)
		}
		if err := denied.Reveal(ctx, func(context.Context, session.Token, http.Cookie) error {
			t.Fatal("denied initiation disclosed a token")
			return nil
		}); err == nil {
			t.Fatal("denied initiation gained reveal custody")
		}
		assertGrant("issued", 0, 0)
	}
	browser, err := owner.BeginBreakGlassRecovery(ctx, begin)
	if err != nil || browser.CommitOutcome != identity.CommitOutcomeCommitted || browser.Replayed {
		t.Fatal("Reference could not begin original grant recovery", err)
	}
	bound, err := browser.Flow.SSORecoveryBindings()
	if err != nil || bound.Scope.OrganizationID != string(fixture.organization) || bound.Scope.RecipientID != fixture.breakGlass.recipient || bound.Scope.CapabilityID != payload.ID || bound.Scope.PolicyVersion != 7 {
		t.Fatal("Reference browser lost exact original recovery scope", err)
	}
	var cookie session.Token
	if err := browser.Reveal(ctx, func(ctx context.Context, token session.Token, policy http.Cookie) error {
		if policy.Name != "__Host-identity_sso_recovery_flow" || policy.Value != "" || !policy.Secure || !policy.HttpOnly || policy.SameSite != http.SameSiteStrictMode || policy.Path != "/" || policy.Domain != "" {
			return identity.ForbiddenError{}
		}
		digest, err := token.SSORecoveryPreAuthDigest(browserKey, bound.Transaction.Binding, bound.Scope)
		if err != nil || digest != bound.Transaction.Cookie {
			return identity.ForbiddenError{}
		}
		cookie = token
		return nil
	}); err != nil {
		t.Fatal("Reference did not lend exact native browser custody", err)
	}
	if err := browser.Reveal(ctx, func(context.Context, session.Token, http.Cookie) error {
		t.Fatal("browser result disclosed twice")
		return nil
	}); !errors.Is(err, sso.ErrConflict) {
		t.Fatal("browser copy renewed disclosure", err)
	}
	assertGrant("issued", 0, 0)
	r := ssopg.BreakGlassConsumeRequest{TenantID: otpTenant, OrganizationID: fixture.organization, PolicyVersion: 7, Origin: origin, Proof: proof, CommandID: commandIDForReference(t), PreAuthID: bound.Transaction.Binding.ID, Cookie: cookie}
	wrong := r
	wrong.CommandID = commandIDForReference(t)
	wrong.Cookie, err = session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	if denied, err := owner.BreakGlassConsume(ctx, wrong); err == nil || denied.SessionID != "" {
		t.Fatal("Reference accepted an unrelated browser cookie", err)
	}
	assertGrant("issued", 0, 0)
	consumed, err := owner.BreakGlassConsume(ctx, r)
	if err != nil || consumed.SessionID == "" || consumed.AuditID == "" {
		t.Fatal("Reference could not consume original scoped grant", err)
	}
	durable, err := sessionpg.ReadSSORecoverySession(ctx, stores.pool.Raw(), repository, otpTenant, consumed.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	recovery, err := durable.Bindings()
	if err != nil || recovery.TenantID != otpTenant || recovery.OrganizationID != string(fixture.organization) || recovery.RecipientID != fixture.breakGlass.recipient || recovery.PolicyVersion != 7 || recovery.CapabilityID != payload.ID || recovery.ConsumeCommandID != r.CommandID || recovery.PreAuthID != r.PreAuthID || recovery.Origin != origin || recovery.Audience != "identity.sso.enforcement.disable" || !recovery.ExpiresAt.Equal(consumed.ExpiresAt) || !recovery.CapabilityExpiresAt.Equal(payload.ExpiresAt) || !recovery.PreAuthExpiresAt.Equal(bound.Transaction.Binding.ExpiresAt) || recovery.ExpiresAt.Sub(recovery.IssuedAt) > 5*time.Minute {
		t.Fatal("Reference changed immutable bounded recovery custody", err)
	}
	if err := consumed.Reveal(ctx, func(ctx context.Context, token session.Token, csrf session.CSRFToken) error {
		digest, err := token.Digest(recoveryKey, otpTenant)
		if err != nil || digest != recovery.Lookup || recovery.CSRF.Check(session.CSRFBinding{TenantID: otpTenant, SessionID: string(consumed.SessionID), SessionVersion: 1}, csrf, csrfKey) != nil {
			return identity.ForbiddenError{}
		}
		ordinary, err := sessionpg.NewRepository(stores.pool, repository)
		if err != nil {
			return err
		}
		if _, err := ordinary.Lookup(ctx, otpTenant, digest); !errors.Is(err, sessionpg.ErrRecordAbsent) {
			return identity.ForbiddenError{}
		}
		return nil
	}); err != nil {
		t.Fatal("Reference recovery credential pair lost isolated native custody", err)
	}
	if err := consumed.Reveal(ctx, func(context.Context, session.Token, session.CSRFToken) error {
		t.Fatal("recovery result disclosed twice")
		return nil
	}); !errors.Is(err, sso.ErrConflict) {
		t.Fatal("recovery copy renewed disclosure", err)
	}
	assertGrant("finalized", 1, 1)
	for _, command := range []identity.CommandID{r.CommandID, commandIDForReference(t)} {
		retry := r
		retry.CommandID = command
		denied, err := owner.BreakGlassConsume(ctx, retry)
		if err == nil || denied.SessionID != "" {
			t.Fatal("Reference replay created recovery authority", err)
		}
		assertGrant("finalized", 1, 1)
	}
	commandBytes, err := base64.RawURLEncoding.DecodeString(string(r.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	var audits int
	if err := stores.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM audit.identity_command_bindings b JOIN audit.records a ON a.record_id=b.event_id WHERE b.command_id=$1 AND a.record_id=$2 AND a.action='identity.sso.use_break_glass' AND a.actor_id=$3 AND a.subject_id=$4`, commandBytes, consumed.AuditID, string(actor), string(fixture.organization)).Scan(&audits); err != nil || audits != 1 {
		t.Fatal("Reference omitted or duplicated distinct original use audit", err)
	}
	query := identity.RecoveryQuery{TenantID: otpTenant, CommandID: r.CommandID, UserID: fixture.breakGlass.recipient, ActorID: actor, ActorKind: authorization.SubjectServiceAccount, RecordID: string(fixture.organization), OperationID: "identity.sso.break-glass.consume"}
	caller := authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{Tenant: otpTenant, Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: authorization.SubjectID(actor)}, Action: "identity.sso.break-glass.consume", Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(fixture.breakGlass.recipient)}}}
	receipt, err := owner.RecoverBreakGlassConsume(ctx, query, caller)
	if err != nil || receipt.Outcome != identity.CommitOutcomeCommitted || receipt.Binding.CommandID != r.CommandID || receipt.AuditEventID != consumed.AuditID || receipt.Feature == nil || receipt.Feature.BeforeVersion != 7 || receipt.Feature.AfterVersion != 7 {
		t.Fatal("Reference did not reconcile exact original outcome without credentials", err)
	}
	if err := graph.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.RecoverBreakGlassConsume(ctx, query, caller); err == nil {
		t.Fatal("retained Reference consume owner survived graph close")
	}
	_, resumed := compose(c)
	if err := resumed.Initialize(ctx); err != nil {
		t.Fatal("resume original recovery graph", err)
	}
	resumedOwner, err := resumed.SSOBreakGlassConsume()
	if err != nil {
		t.Fatal(err)
	}
	recovered, err := resumedOwner.RecoverBreakGlassConsume(ctx, query, caller)
	if err != nil || recovered.AuditEventID != receipt.AuditEventID || recovered.Binding != receipt.Binding {
		t.Fatal("Reference restart lost original metadata-only receipt", err)
	}
	assertGrant("finalized", 1, 1)
}
