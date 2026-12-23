//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/jackc/pgx/v5"
)

type referenceBreakGlassConsumePolicy struct {
	actor     identity.ActorID
	recipient identity.UserID
}

func (p referenceBreakGlassConsumePolicy) Decide(ctx context.Context, dc authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	r := dc.Request
	outcome := authorization.Deny
	if dc.PolicyRevision == 9 && r.Tenant == otpTenant && r.Subject.Kind == authorization.SubjectServiceAccount && r.Subject.ID == authorization.SubjectID(p.actor) {
		if r.Action == "identity.session.preauth-issue" && r.Resource.Type == "identity.anonymous-flow" {
			outcome = authorization.Allow
		}
		if r.Action == "identity.sso.break-glass.consume" && r.Resource.Type == "identity.user" && r.Resource.ID == authorization.ResourceID(p.recipient) {
			outcome = authorization.Allow
		}
	}
	return authorization.Decision{Outcome: outcome, Revision: 9}, nil
}

func (f *referenceEnforcementAdminFixture) proveBreakGlassRedemption(t *testing.T, ctx context.Context, stores liveStores, issuer *capabilitypg.Issuer, proof capability.Proof, unknownProofs []capability.Proof, grant capability.Grant) {
	t.Helper()
	const origin = "https://recovery.example.invalid"
	const actor identity.ActorID = "reference-sso-recovery-service"
	const policyID = "reference-break-glass-consume"
	const foreignTenant = "foreign-recovery-tenant"
	payload := grant.Payload()
	if f.breakGlass == nil || payload.Subject != string(f.breakGlass.recipient) || payload.Resource != string(f.organization) || payload.Tenant != otpTenant {
		t.Fatal("redemption requires the real original issued recipient and organization")
	}
	repository := f.configuration.Session.Native.Execution.Repository
	var installed bool
	if err := stores.pool.Raw().QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, pgx.Identifier{repository.Schema, "sso_recovery_sessions"}.Sanitize()).Scan(&installed); err != nil {
		t.Fatal("inspect isolated recovery storage", err)
	}
	if !installed {
		history, err := (sessionpg.SSORecoverySessionMigrationSource{Schema: repository.Schema, Version: 1499}).Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range history {
			if _, err := stores.pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("install additive recovery-only session storage", err)
			}
		}
	}
	browserKey, err := session.NewDigestKey(31, bytes.Repeat([]byte{231}, 32))
	if err != nil {
		t.Fatal(err)
	}
	recoveryKey, err := session.NewDigestKey(32, bytes.Repeat([]byte{232}, 32))
	if err != nil {
		t.Fatal(err)
	}
	csrfKey, err := session.NewCSRFKey(33, bytes.Repeat([]byte{233}, 32))
	if err != nil {
		t.Fatal(err)
	}
	clock := f.configuration.Session.Native.Execution.Clock
	policy := referenceBreakGlassConsumePolicy{actor: actor, recipient: f.breakGlass.recipient}
	coordinator := f.configuration.OTP.Coordinator
	coordinator.FinalAuthentication = nil
	coordinator.QueryPolicy = &kernel.CommandQueryPolicy{Authorization: policy, Clock: clock, PolicyVersion: 9}
	config := ssopg.BreakGlassConsumeConfig{Repository: repository, Coordinator: coordinator, Issuer: issuer,
		BrowserAuthorization: policy, BrowserLookupKeyVersion: 31, BrowserLookupKeys: map[uint32]session.DigestKey{31: browserKey},
		RecoveryLookupKey: recoveryKey, RecoveryCSRFKey: csrfKey, Origin: origin, ActorID: actor,
		PolicyID: policyID, PolicyVersion: 9, MaximumDuration: 4 * time.Second}
	service, err := ssopg.NewBreakGlassConsumeService(stores.pool, config)
	if err != nil {
		t.Fatal("compose genuine native break-glass redemption", err)
	}
	for _, name := range []string{"missing browser policy", "missing active browser key", "shared browser and recovery key", "non-HTTPS origin"} {
		t.Run("strict browser profile/"+name, func(t *testing.T) {
			invalid := config
			switch name {
			case "missing browser policy":
				invalid.BrowserAuthorization = nil
			case "missing active browser key":
				invalid.BrowserLookupKeyVersion = 34
			case "shared browser and recovery key":
				invalid.RecoveryLookupKey = browserKey
			case "non-HTTPS origin":
				invalid.Origin = "http://recovery.example.invalid"
			}
			if _, err := ssopg.NewBreakGlassConsumeService(stores.pool, invalid); err == nil {
				t.Fatal("redemption accepted an incomplete or unisolated trusted browser profile")
			}
		})
	}

	// Insert a storage-only sibling witness with the same lookup coordinates.
	// It has no issuance provenance or signed credential for the foreign tenant.
	if tag, err := stores.pool.Raw().Exec(ctx, `INSERT INTO public.capability_identity_one_use
 (tenant_id,purpose,replay_key_version,replay_digest,capability_id,proof_fingerprint,expires_at,max_uses)
 SELECT $3,purpose,replay_key_version,replay_digest,capability_id,proof_fingerprint,expires_at,max_uses
 FROM public.capability_identity_one_use WHERE tenant_id=$1 AND capability_id=$2 AND purpose='identity.sso.break-glass.consume'`,
		otpTenant, payload.ID, foreignTenant); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("could not establish a populated sibling-tenant storage witness", err)
	}
	// Compare complete rows rather than treating an unchanged count as evidence
	// that ordinary authority and the sibling tenant survived.
	snapshot := func(t *testing.T) string {
		t.Helper()
		tables := []pgx.Identifier{{repository.Schema, "sessions"}, {"identity_password", "credentials"}, {"sso_providers", "enforcement_policies"}}
		if f.configuration.SocialOAuth != nil {
			tables = append(tables, pgx.Identifier{f.configuration.SocialOAuth.Schema, "transactions"})
		}
		var result string
		for _, table := range tables {
			var rows string
			if err := stores.pool.Raw().QueryRow(ctx, `SELECT COALESCE(jsonb_agg(row_data ORDER BY row_data::text),'[]'::jsonb)::text FROM (SELECT to_jsonb(t) AS row_data FROM `+table.Sanitize()+` t) snapshot`).Scan(&rows); err != nil {
				t.Fatal("snapshot independent authority", err)
			}
			result += rows
		}
		var siblings string
		if err := stores.pool.Raw().QueryRow(ctx, `SELECT COALESCE(jsonb_agg(row_data ORDER BY row_data::text),'[]'::jsonb)::text FROM (SELECT to_jsonb(t) AS row_data FROM public.capability_identity_one_use t WHERE tenant_id<>$1) snapshot`, otpTenant).Scan(&siblings); err != nil {
			t.Fatal(err)
		}
		return result + siblings
	}
	unchanged := snapshot(t)
	assertUnchanged := func(t *testing.T) {
		t.Helper()
		if snapshot(t) != unchanged {
			t.Fatal("redemption changed ordinary session, password, OAuth, enforcement or sibling-tenant authority")
		}
	}
	assertUnused := func(t *testing.T) {
		t.Helper()
		var state string
		var uses, recoverySessions int
		if err := stores.pool.Raw().QueryRow(ctx, `SELECT state,uses,(SELECT count(*) FROM `+pgx.Identifier{repository.Schema, "sso_recovery_sessions"}.Sanitize()+` WHERE tenant_id=$1 AND capability_id=$2) FROM public.capability_identity_one_use WHERE tenant_id=$1 AND capability_id=$2`, otpTenant, payload.ID).Scan(&state, &uses, &recoverySessions); err != nil || state != "issued" || uses != 0 || recoverySessions != 0 {
			t.Fatal("rejected recovery input spent the original grant or created recovery authority", err)
		}
		assertUnchanged(t)
	}
	begin := ssopg.BreakGlassBeginRequest{TenantID: otpTenant, OrganizationID: f.organization, PolicyVersion: 7,
		Origin: origin, Proof: proof, CommandID: commandIDForReference(t)}
	for _, name := range []string{"wrong origin", "wrong enforcement revision", "wrong tenant"} {
		t.Run("initiation rejects/"+name, func(t *testing.T) {
			request := begin
			request.CommandID = commandIDForReference(t)
			switch name {
			case "wrong origin":
				request.Origin = "https://other-recovery.example.invalid"
			case "wrong enforcement revision":
				request.PolicyVersion++
			case "wrong tenant":
				request.TenantID = foreignTenant
			}
			denied, err := service.BeginBreakGlassRecovery(ctx, request)
			if err == nil || denied.Token != (session.Token{}) || denied.Flow != (session.PreAuthTransaction{}) || !reflect.DeepEqual(denied.Cookie, http.Cookie{}) {
				t.Fatal("invalid initiation disclosed an original browser credential", err)
			}
			assertUnused(t)
		})
	}
	browser, err := service.BeginBreakGlassRecovery(ctx, begin)
	if err != nil || browser.CommitOutcome != identity.CommitOutcomeCommitted || browser.Replayed || browser.CommandID != begin.CommandID {
		t.Fatal("original grant could not initiate genuine scoped recovery browser", err)
	}
	bound, err := browser.Flow.SSORecoveryBindings()
	if err != nil {
		t.Fatal(err)
	}
	intent := bound.Transaction.Binding.Intent
	if bound.Scope != (session.SSORecoveryPreAuthScope{OrganizationID: string(f.organization), RecipientID: f.breakGlass.recipient, PolicyVersion: 7, CapabilityID: payload.ID}) ||
		intent.TenantID != otpTenant || intent.Origin != origin || intent.Action != session.SSORecoveryPreAuthAction || intent.PolicyID != policyID || intent.PolicyVersion != 9 ||
		intent.Purpose != session.PreAuthSSORecovery || intent.Remember != (session.RememberPolicy{}) || intent.CallbackURL != "" || intent.IdentifierBinding != ([32]byte{}) ||
		bound.Transaction.Binding.ExpiresAt.Sub(bound.Transaction.Binding.IssuedAt) != 5*time.Minute ||
		browser.Cookie.Name != "__Host-identity_sso_recovery_flow" || browser.Cookie.Value != "" || !browser.Cookie.Secure || !browser.Cookie.HttpOnly ||
		browser.Cookie.SameSite != http.SameSiteStrictMode || browser.Cookie.Path != "/" || browser.Cookie.Domain != "" || browser.Cookie.MaxAge < 1 || browser.Cookie.MaxAge > 300 {
		t.Fatal("native browser initiation lost original scope, fixed lifetime or isolated strict profile")
	}
	cookieWire, err := browser.Token.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	cookie, err := session.ParseToken(cookieWire)
	if err != nil {
		t.Fatal(err)
	}
	cookieDigest, err := cookie.SSORecoveryPreAuthDigest(browserKey, bound.Transaction.Binding, bound.Scope)
	if err != nil || cookieDigest != bound.Transaction.Cookie {
		t.Fatal("original browser token did not retain exact recovery commitment", err)
	}
	otherBegin := begin
	otherBegin.CommandID = commandIDForReference(t)
	otherBrowser, err := service.BeginBreakGlassRecovery(ctx, otherBegin)
	otherBound, otherBindingErr := otherBrowser.Flow.SSORecoveryBindings()
	if err != nil || otherBindingErr != nil || otherBrowser.CommitOutcome != identity.CommitOutcomeCommitted ||
		otherBrowser.Token == (session.Token{}) || otherBound.Scope != bound.Scope || otherBound.Transaction.Binding.ID == bound.Transaction.Binding.ID {
		t.Fatal("could not establish a separate valid browser flow for the same grant", err, otherBindingErr)
	}
	assertUnused(t)
	assertFlow := func(t *testing.T, wantState, wantVersion string) {
		t.Helper()
		loaded, err := sessionpg.ReadSSORecoveryPreAuth(ctx, stores.pool.Raw(), repository, otpTenant, bound.Transaction.Binding.ID)
		retained, bindingErr := loaded.SSORecoveryBindings()
		if err != nil || bindingErr != nil || retained != bound {
			t.Fatal("redemption rewrote the original recovery scope, cookie or timeline", err, bindingErr)
		}
		var state, version string
		if err := stores.pool.Raw().QueryRow(ctx, `SELECT state,version::text FROM `+pgx.Identifier{repository.Schema, "preauth_transactions"}.Sanitize()+` WHERE tenant_id=$1 AND flow_id=$2`, otpTenant, string(bound.Transaction.Binding.ID)).Scan(&state, &version); err != nil || state != wantState || version != wantVersion {
			t.Fatal("unexpected original recovery browser state", err)
		}
	}
	request := ssopg.BreakGlassConsumeRequest{TenantID: otpTenant, OrganizationID: f.organization, PolicyVersion: 7,
		Origin: origin, Proof: proof, CommandID: commandIDForReference(t), PreAuthID: bound.Transaction.Binding.ID, Cookie: cookie}
	assertDenied := func(t *testing.T, result ssopg.BreakGlassConsumeResult, err error) {
		t.Helper()
		called := false
		revealErr := result.Reveal(ctx, func(context.Context, session.Token, session.CSRFToken) error { called = true; return nil })
		if err == nil || result.AuditID != "" || result.SessionID != "" || !result.ExpiresAt.IsZero() || revealErr == nil || called {
			t.Fatal("rejected redemption disclosed recovery authority", err)
		}
	}
	var unknownGrantErr error
	for _, name := range []string{"unknown grant", "never-committed grant", "wrong cookie", "valid cookie from another flow", "wrong origin", "wrong enforcement revision", "wrong tenant"} {
		t.Run("redemption rejects/"+name, func(t *testing.T) {
			deniedRequest := request
			deniedRequest.CommandID = commandIDForReference(t)
			switch name {
			case "unknown grant":
				deniedRequest.Proof = unknownProofs[0]
			case "never-committed grant":
				deniedRequest.Proof = unknownProofs[1]
			case "wrong cookie":
				deniedRequest.Cookie, err = session.NewToken(32)
				if err != nil {
					t.Fatal(err)
				}
			case "valid cookie from another flow":
				deniedRequest.Cookie = otherBrowser.Token
			case "wrong origin":
				deniedRequest.Origin = "https://other-recovery.example.invalid"
			case "wrong enforcement revision":
				deniedRequest.PolicyVersion++
			case "wrong tenant":
				deniedRequest.TenantID = foreignTenant
			}
			denied, err := service.BreakGlassConsume(ctx, deniedRequest)
			assertDenied(t, denied, err)
			switch name {
			case "unknown grant":
				unknownGrantErr = err
			case "never-committed grant":
				if unknownGrantErr == nil || err != unknownGrantErr {
					t.Fatal("a signed never-committed grant answered differently from a forged one", err, unknownGrantErr)
				}
			}
			assertUnused(t)
			assertFlow(t, "issued", "1")
		})
	}
	consumed, err := service.BreakGlassConsume(ctx, request)
	if err != nil || consumed.AuditID == "" || consumed.SessionID == "" || !clock.Now().Before(consumed.ExpiresAt) {
		t.Fatal("original proof and original browser could not redeem genuine recovery authority", err)
	}
	assertFlow(t, "consumed", "3")
	assertUnchanged(t)
	recovery, err := sessionpg.ReadSSORecoverySession(ctx, stores.pool.Raw(), repository, otpTenant, consumed.SessionID)
	if err != nil {
		t.Fatal("read actual durable recovery-only session", err)
	}
	recovered, err := recovery.Bindings()
	if err != nil || recovered.TenantID != otpTenant || recovered.OrganizationID != string(f.organization) || recovered.RecipientID != f.breakGlass.recipient ||
		recovered.PolicyVersion != 7 || recovered.Origin != origin || recovered.Audience != "identity.sso.enforcement.disable" || recovered.CapabilityID != payload.ID ||
		recovered.ConsumeCommandID != request.CommandID || recovered.PreAuthID != request.PreAuthID || recovered.SessionID != consumed.SessionID ||
		!recovered.ExpiresAt.Equal(consumed.ExpiresAt) || !recovered.PreAuthExpiresAt.Equal(bound.Transaction.Binding.ExpiresAt) || !recovered.CapabilityExpiresAt.Equal(payload.ExpiresAt) ||
		recovered.ExpiresAt.Sub(recovered.IssuedAt) > 5*time.Minute || recovered.ExpiresAt.After(payload.ExpiresAt) || recovered.ExpiresAt.After(bound.Transaction.Binding.ExpiresAt) {
		t.Fatal("durable recovery session lost exact original grant, browser, recipient or bounded lifetime", err)
	}
	var state string
	var uses, sessions, audits, events int
	commandBytes, err := base64.RawURLEncoding.DecodeString(string(request.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	assertCommitted := func(t *testing.T) {
		t.Helper()
		if err := stores.pool.Raw().QueryRow(ctx, `SELECT state,uses,
 (SELECT count(*) FROM `+pgx.Identifier{repository.Schema, "sso_recovery_sessions"}.Sanitize()+` WHERE tenant_id=$1 AND capability_id=$2),
 (SELECT count(*) FROM audit.identity_command_bindings b JOIN audit.records r ON r.record_id=b.event_id WHERE b.command_id=$3 AND r.record_id=$4 AND r.action='identity.sso.use_break_glass' AND r.actor_id=$5 AND r.subject_type='organization' AND r.subject_id=$6 AND r.outcome=1),
 (SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$3)
 FROM public.capability_identity_one_use WHERE tenant_id=$1 AND capability_id=$2`, otpTenant, payload.ID, commandBytes, consumed.AuditID, string(actor), string(f.organization)).Scan(&state, &uses, &sessions, &audits, &events); err != nil || state != "finalized" || uses != 1 || sessions != 1 || audits != 1 || events != 0 {
			t.Fatalf("expected finalized grant and one recovery session/use audit only: state=%s uses=%d sessions=%d audits=%d events=%d: %v", state, uses, sessions, audits, events, err)
		}
		assertUnchanged(t)
		assertFlow(t, "consumed", "3")
	}
	assertCommitted(t)
	var audit []byte
	if err := stores.pool.Raw().QueryRow(ctx, `SELECT canonical_record FROM audit.records WHERE record_id=$1`, consumed.AuditID).Scan(&audit); err != nil {
		t.Fatal(err)
	}
	var record struct {
		Policy     struct{ Version string }
		Changes    struct{ Redacted bool }
		Attributes map[string]string
	}
	if json.Unmarshal(audit, &record) != nil || record.Policy.Version != "9" || !record.Changes.Redacted || record.Attributes["retention.class"] != "protected" ||
		record.Attributes["aggregate.before_version"] != "7" || record.Attributes["aggregate.after_version"] != "7" || bytes.Contains(audit, []byte(cookieWire)) {
		t.Fatal("use audit lost protected redaction, authorization revision or non-mutation scope")
	}
	alias := consumed
	reveals := 0
	err = consumed.Reveal(ctx, func(ctx context.Context, token session.Token, csrf session.CSRFToken) error {
		reveals++
		digest, err := token.Digest(recoveryKey, otpTenant)
		if err != nil || digest != recovered.Lookup || recovered.CSRF.Check(session.CSRFBinding{TenantID: otpTenant, SessionID: string(consumed.SessionID), SessionVersion: 1}, csrf, csrfKey) != nil {
			return identity.ForbiddenError{}
		}
		ordinary, err := sessionpg.NewRepository(stores.pool, repository)
		if err != nil {
			return err
		}
		if _, err := ordinary.Get(ctx, otpTenant, string(consumed.SessionID)); !errors.Is(err, sessionpg.ErrRecordAbsent) {
			return identity.ForbiddenError{}
		}
		if _, err := ordinary.Lookup(ctx, otpTenant, digest); !errors.Is(err, sessionpg.ErrRecordAbsent) {
			return identity.ForbiddenError{}
		}
		return nil
	})
	if err != nil || reveals != 1 {
		t.Fatal("committed recovery credentials did not match isolated session or entered ordinary authority", err)
	}
	if err := alias.Reveal(ctx, func(context.Context, session.Token, session.CSRFToken) error { reveals++; return nil }); err == nil || reveals != 1 {
		t.Fatal("result alias renewed recovery credential disclosure")
	}
	otherCommand := request
	otherCommand.CommandID = commandIDForReference(t)
	for _, repeat := range []ssopg.BreakGlassConsumeRequest{request, otherCommand} {
		denied, err := service.BreakGlassConsume(ctx, repeat)
		assertDenied(t, denied, err)
		// A used grant must not be told apart from one that was never
		// issued, whether the retry reuses its command or starts a new one.
		if unknownGrantErr == nil || err != unknownGrantErr {
			t.Fatal("a used grant answered differently from an unknown grant", err, unknownGrantErr)
		}
		assertCommitted(t)
	}
	query := identity.RecoveryQuery{TenantID: otpTenant, CommandID: request.CommandID, UserID: f.breakGlass.recipient,
		ActorID: actor, ActorKind: authorization.SubjectServiceAccount, RecordID: string(f.organization), OperationID: "identity.sso.break-glass.consume"}
	caller := authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{Tenant: otpTenant,
		Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: authorization.SubjectID(actor)}, Action: "identity.sso.break-glass.consume",
		Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(f.breakGlass.recipient)}}}
	receipt, err := service.RecoverBreakGlassConsume(ctx, query, caller)
	if err != nil || receipt.Outcome != identity.CommitOutcomeCommitted || receipt.AuditEventID != consumed.AuditID || receipt.Feature == nil ||
		receipt.Feature.BeforeVersion != 7 || receipt.Feature.AfterVersion != 7 || receipt.Binding.CommandID != request.CommandID || receipt.Binding.ActorID != actor || receipt.Binding.UserID != f.breakGlass.recipient {
		t.Fatal("original service could not recover precise outcome-only redemption receipt", err)
	}
	if observe := f.breakGlass.onConsumed; observe != nil {
		originalCaller := caller.Clone()
		observe(consumed.SessionID, receipt, func(ctx context.Context) (identity.CommandResult, error) {
			return service.RecoverBreakGlassConsume(ctx, query, originalCaller)
		})
	}
	if observe := f.breakGlass.onBrowserFlows; observe != nil {
		observe(bound.Transaction.Binding.ID, otherBound.Transaction.Binding.ID)
	}
	caller.Request.Subject.ID = "foreign-recovery-service"
	if _, err := service.RecoverBreakGlassConsume(ctx, query, caller); err == nil {
		t.Fatal("foreign service obtained original redemption receipt")
	}
	assertCommitted(t)
}
