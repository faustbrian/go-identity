//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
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

type referenceEmergencyDisableRecoveryPolicy struct {
	consume referenceBreakGlassConsumePolicy
}

func (p referenceEmergencyDisableRecoveryPolicy) Decide(ctx context.Context, dc authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	r := dc.Request
	if dc.PolicyRevision == 9 && r.Tenant == otpTenant && r.Subject.Kind == authorization.SubjectUser &&
		r.Subject.ID == authorization.SubjectID(p.consume.recipient) && r.Action == "identity.sso.enforcement.disable" &&
		r.Resource.Type == "identity.user" && r.Resource.ID == authorization.ResourceID(p.consume.recipient) {
		return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
	}
	return p.consume.Decide(ctx, dc)
}

// This consumer starts only after the actual owner's required-v2 activation.
// The separate recipient and administrator are real registered humans; no
// policy, grant, session or use marker is manufactured by the fixture.
func (f *referenceEnforcementAdminFixture) proveEmergencyEnforcementDisable(t *testing.T, ctx context.Context, stores liveStores,
	issue *ssopg.BreakGlassIssueService, issuer *capabilitypg.Issuer, recipient identity.UserID, administrator ssopg.EnforcementAdminRequest,
) {
	t.Helper()
	if issue == nil || issuer == nil || recipient == "" || recipient == f.owner || administrator.TenantID != otpTenant || administrator.OrganizationID != f.organization {
		t.Fatal("emergency acceptance requires real distinct recipient and exact original owner authentication")
	}
	repository := f.configuration.Session.Native.Execution.Repository
	steps, err := (sessionpg.SSORecoverySessionUseMigrationSource{Schema: repository.Schema, Version: 1500}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range steps {
		if _, err := stores.pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("install only the native recovery-session use marker", err)
		}
	}
	ordinarySnapshot := func(t *testing.T) string {
		t.Helper()
		var snapshot string
		for _, table := range []pgx.Identifier{{repository.Schema, "sessions"}, {repository.Schema, "session_issuances"}, {"identity_password", "credentials"}} {
			var rows string
			if err := stores.pool.Raw().QueryRow(ctx, `SELECT COALESCE(jsonb_agg(row_data ORDER BY row_data::text),'[]'::jsonb)::text
 FROM (SELECT to_jsonb(t) AS row_data FROM `+table.Sanitize()+` t WHERE tenant_id=$1) snapshot`, otpTenant).Scan(&rows); err != nil {
				t.Fatal("snapshot ordinary authority before emergency recovery", err)
			}
			snapshot += rows
		}
		return snapshot
	}
	ordinaryBefore := ordinarySnapshot(t)
	assertOrdinaryUnchanged := func(t *testing.T) {
		t.Helper()
		if ordinarySnapshot(t) != ordinaryBefore {
			t.Fatal("restricted recovery changed ordinary password, session or issuance authority")
		}
	}
	assertPolicy := func(t *testing.T, version, mode string) {
		t.Helper()
		var actualVersion, actualMode string
		var cleared bool
		if err := stores.pool.Raw().QueryRow(ctx, `SELECT version::text,mode,
 num_nonnulls(recovery_user_id,recovery_totp_id,recovery_totp_version,recovery_factor_authority_version)=0
 FROM sso_providers.enforcement_policies WHERE tenant_id=$1 AND organization_id=$2`,
			otpTenant, string(f.organization)).Scan(&actualVersion, &actualMode, &cleared); err != nil || actualVersion != version || actualMode != mode || cleared != (mode == "disabled") {
			t.Fatal("emergency recovery changed an unexpected policy revision or recovery binding", err)
		}
	}
	assertPolicy(t, "2", "required")
	issued, err := issue.BreakGlassIssue(ctx, ssopg.BreakGlassIssueRequest{Authentication: administrator, CommandID: commandIDForReference(t),
		PolicyVersion: 2, Recipient: recipient, Reason: "Synthetic isolated required-SSO recovery exercise"})
	if err != nil || issued.AuditID == "" || issued.ExpiresAt.IsZero() {
		t.Fatal("genuine owner could not issue exact required-v2 grant to real recipient", err)
	}
	var proof capability.Proof
	var grant capability.Grant
	parsed := false
	defer func() {
		if parsed {
			if err := proof.Transfer(context.Background(), func(context.Context, []byte) error { return nil }); err != nil {
				t.Error("release original signed emergency grant custody", err)
			}
		}
	}()
	crypto := f.configuration.PasswordSignup.Issuer.Crypto
	err = issued.Reveal(ctx, func(ctx context.Context, wire []byte) error {
		verified, err := capability.Verify(ctx, string(wire), crypto.Resolver,
			capability.VerifyOptions{Issuer: crypto.Issuer, Now: time.Now().UTC(), Limits: crypto.Limits})
		if err != nil {
			return err
		}
		payload := verified.Payload()
		if payload.Tenant != otpTenant || payload.Subject != string(recipient) || payload.Resource != string(f.organization) ||
			payload.Operation != "identity.sso.break-glass.consume" || payload.MaxUses != 1 || payload.Caveats["sso.break-glass.policy-version"] != "2" {
			return identity.ForbiddenError{}
		}
		proof, err = capability.ParseProof(string(wire), crypto.Limits)
		if err == nil {
			parsed, grant = true, verified
		}
		return err
	})
	if err != nil || !parsed {
		t.Fatal("newly issued required-v2 grant did not verify and reveal", err)
	}
	const origin = "https://emergency-recovery.example.invalid"
	const actor identity.ActorID = "reference-emergency-recovery-service"
	clock := f.configuration.Session.Native.Execution.Clock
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
	policy := referenceEmergencyDisableRecoveryPolicy{consume: referenceBreakGlassConsumePolicy{actor: actor, recipient: recipient}}
	coordinator := f.configuration.OTP.Coordinator
	coordinator.FinalAuthentication = nil
	coordinator.QueryPolicy = &kernel.CommandQueryPolicy{Authorization: policy, Clock: clock, PolicyVersion: 9}
	service, err := ssopg.NewBreakGlassConsumeService(stores.pool, ssopg.BreakGlassConsumeConfig{Repository: repository,
		Coordinator: coordinator, Issuer: issuer, BrowserAuthorization: policy, BrowserLookupKeyVersion: 41,
		BrowserLookupKeys: map[uint32]session.DigestKey{41: browserKey}, RecoveryLookupKey: recoveryKey, RecoveryCSRFKey: csrfKey,
		Origin: origin, ActorID: actor, PolicyID: "reference-emergency-disable", PolicyVersion: 9, MaximumDuration: 4 * time.Second})
	if err != nil {
		t.Fatal("compose actual signed restricted recovery owner", err)
	}
	begin := ssopg.BreakGlassBeginRequest{TenantID: otpTenant, OrganizationID: f.organization, PolicyVersion: 2,
		Origin: origin, Proof: proof, CommandID: commandIDForReference(t)}
	wrongRevision := begin
	wrongRevision.PolicyVersion, wrongRevision.CommandID = 1, commandIDForReference(t)
	if denied, err := service.BeginBreakGlassRecovery(ctx, wrongRevision); err == nil || denied.Token != (session.Token{}) || denied.Flow != (session.PreAuthTransaction{}) {
		t.Fatal("signed v2 grant authorized a different enforcement revision", err)
	}
	browser, err := service.BeginBreakGlassRecovery(ctx, begin)
	if err != nil || browser.CommitOutcome != identity.CommitOutcomeCommitted || browser.Replayed {
		t.Fatal("real signed grant did not initiate native restricted browser flow", err)
	}
	flow, err := browser.Flow.SSORecoveryBindings()
	if err != nil || flow.Scope.RecipientID != recipient || flow.Scope.PolicyVersion != 2 || flow.Scope.OrganizationID != string(f.organization) {
		t.Fatal("original browser flow lost the named recipient or exact required revision", err)
	}
	consumed, err := service.BreakGlassConsume(ctx, ssopg.BreakGlassConsumeRequest{TenantID: otpTenant, OrganizationID: f.organization,
		PolicyVersion: 2, Origin: origin, Proof: proof, CommandID: commandIDForReference(t), PreAuthID: flow.Transaction.Binding.ID, Cookie: browser.Token})
	if err != nil || consumed.AuditID == "" || consumed.SessionID == "" {
		t.Fatal("real grant and original browser did not redeem restricted session", err)
	}
	original, err := sessionpg.ReadSSORecoverySession(ctx, stores.pool.Raw(), repository, otpTenant, consumed.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	scope, err := original.Bindings()
	if err != nil || scope.PolicyVersion != 2 || scope.RecipientID != recipient || scope.OrganizationID != string(f.organization) ||
		scope.CapabilityID != grant.Payload().ID || scope.Audience != "identity.sso.enforcement.disable" || scope.Origin != origin {
		t.Fatal("actual durable recovery session changed signed scope", err)
	}
	request := ssopg.EmergencyEnforcementDisableRequest{TenantID: otpTenant, OrganizationID: f.organization,
		ExpectedVersion: 2, Origin: origin, SessionID: consumed.SessionID}
	reveals := 0
	err = consumed.Reveal(ctx, func(ctx context.Context, cookie session.Token, csrf session.CSRFToken) error {
		reveals++
		digest, err := cookie.Digest(recoveryKey, otpTenant)
		if err != nil || digest != scope.Lookup || scope.CSRF.Check(session.CSRFBinding{TenantID: otpTenant,
			SessionID: string(consumed.SessionID), SessionVersion: 1}, csrf, csrfKey) != nil {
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
		request.Cookie, request.CSRF = cookie, csrf
		return nil
	})
	if err != nil || reveals != 1 {
		t.Fatal("restricted credential pair did not reveal together or entered ordinary authority", err)
	}
	if err := consumed.Reveal(ctx, func(context.Context, session.Token, session.CSRFToken) error { reveals++; return nil }); err == nil || reveals != 1 {
		t.Fatal("restricted pair was revealed more than once")
	}
	assertOrdinaryUnchanged(t)
	assertPolicy(t, "2", "required")
	recoveryTable := pgx.Identifier{repository.Schema, "sso_recovery_sessions"}.Sanitize()
	assertMarker := func(t *testing.T, command identity.CommandID) {
		t.Helper()
		var used, actualCommand *string
		if err := stores.pool.Raw().QueryRow(ctx, `SELECT used_at,use_command_id FROM `+recoveryTable+` WHERE tenant_id=$1 AND session_id=$2`,
			otpTenant, string(consumed.SessionID)).Scan(&used, &actualCommand); err != nil {
			t.Fatal(err)
		}
		if command == "" {
			if used != nil || actualCommand != nil {
				t.Fatal("denied input spent restricted emergency authority")
			}
		} else if used == nil || actualCommand == nil || *actualCommand != string(command) {
			t.Fatal("restricted use marker did not bind the actual disabling command")
		}
		retained, err := sessionpg.ReadSSORecoverySession(ctx, stores.pool.Raw(), repository, otpTenant, consumed.SessionID)
		if err != nil || !reflect.DeepEqual(retained, original) {
			t.Fatal("using restricted recovery changed its immutable original evidence", err)
		}
	}
	assertCommandEffects := func(t *testing.T, command identity.CommandID, want int) {
		t.Helper()
		id, err := base64.RawURLEncoding.DecodeString(string(command))
		if err != nil {
			t.Fatal(err)
		}
		var audits, events int
		if err := stores.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM audit.identity_command_bindings b JOIN audit.records r ON r.record_id=b.event_id
 WHERE b.command_id=$1 AND r.action='identity.sso.enforcement.disable' AND r.actor_id=$2 AND r.subject_type='organization' AND r.subject_id=$3 AND r.outcome=1),
 (SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$1)`, id, string(recipient), string(f.organization)).Scan(&audits, &events); err != nil || audits != want || events != want {
			t.Fatalf("emergency effects audits=%d events=%d: %v", audits, events, err)
		}
	}
	assertMarker(t, "")
	for _, name := range []string{"wrong CSRF", "wrong origin", "wrong tenant", "wrong policy revision", "ordinary token"} {
		t.Run("emergency disable rejects/"+name, func(t *testing.T) {
			deniedRequest := request
			deniedRequest.CommandID = commandIDForReference(t)
			switch name {
			case "wrong CSRF":
				deniedRequest.CSRF, err = session.NewCSRFToken()
				if err != nil {
					t.Fatal(err)
				}
			case "wrong origin":
				deniedRequest.Origin = "https://foreign-emergency.example.invalid"
			case "wrong tenant":
				deniedRequest.TenantID = "foreign-emergency-tenant"
			case "wrong policy revision":
				deniedRequest.ExpectedVersion = 3
			case "ordinary token":
				deniedRequest.Cookie, deniedRequest.CSRF = administrator.Cookie, administrator.CSRF
			}
			if denied, err := service.EmergencyDisableEnforcement(ctx, deniedRequest); err == nil || denied.Outcome == identity.CommitOutcomeCommitted {
				t.Fatal("invalid restricted input disabled enforcement", err)
			}
			assertPolicy(t, "2", "required")
			assertMarker(t, "")
			assertCommandEffects(t, deniedRequest.CommandID, 0)
			assertOrdinaryUnchanged(t)
		})
	}
	request.CommandID = commandIDForReference(t)
	disabled, err := service.EmergencyDisableEnforcement(ctx, request)
	if err != nil || disabled.Outcome != identity.CommitOutcomeCommitted || disabled.AuditEventID == "" || disabled.Binding.CommandID != request.CommandID ||
		disabled.Binding.UserID != recipient || disabled.Binding.ActorID != identity.ActorID(recipient) || disabled.Feature == nil ||
		disabled.Feature.Operation.OperationID != "identity.sso.enforcement.disable" || disabled.Feature.BeforeVersion != 2 || disabled.Feature.AfterVersion != 3 {
		t.Fatal("real restricted pair did not commit exactly required-v2 to disabled-v3", err)
	}
	assertPolicy(t, "3", "disabled")
	assertMarker(t, request.CommandID)
	assertCommandEffects(t, request.CommandID, 1)
	assertOrdinaryUnchanged(t)
	var canonical []byte
	if err := stores.pool.Raw().QueryRow(ctx, `SELECT canonical_record FROM audit.records WHERE record_id=$1`, disabled.AuditEventID).Scan(&canonical); err != nil {
		t.Fatal(err)
	}
	var record struct {
		Policy     struct{ Version string }
		Changes    struct{ Redacted bool }
		Attributes map[string]string
	}
	if json.Unmarshal(canonical, &record) != nil || record.Policy.Version != "9" || !record.Changes.Redacted ||
		record.Attributes["retention.class"] != "protected" || record.Attributes["aggregate.before_version"] != "2" || record.Attributes["aggregate.after_version"] != "3" {
		t.Fatal("emergency audit lost protected redaction or exact successor revisions")
	}
	second := request
	second.CommandID = commandIDForReference(t)
	if result, err := service.EmergencyDisableEnforcement(ctx, second); err == nil || result.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("used restricted session authorized a second disable", err)
	}
	assertCommandEffects(t, second.CommandID, 0)
	query := identity.RecoveryQuery{CommandID: request.CommandID, TenantID: otpTenant, UserID: recipient,
		ActorID: identity.ActorID(recipient), ActorKind: authorization.SubjectUser, RecordID: string(f.organization), OperationID: "identity.sso.enforcement.disable"}
	caller := authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{Tenant: otpTenant,
		Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(recipient)}, Action: "identity.sso.enforcement.disable",
		Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(recipient)}}}
	recovered, err := service.RecoverEmergencyDisable(ctx, query, caller)
	if err != nil || !reflect.DeepEqual(recovered, disabled) {
		t.Fatal("exact named recipient could not recover the original disable receipt without another effect", err)
	}
	caller.Request.Subject.ID = authorization.SubjectID(f.owner)
	if _, err := service.RecoverEmergencyDisable(ctx, query, caller); err == nil {
		t.Fatal("issuing owner substituted for the named recovery recipient")
	}
	assertPolicy(t, "3", "disabled")
	assertMarker(t, request.CommandID)
	assertCommandEffects(t, request.CommandID, 1)
	assertOrdinaryUnchanged(t)
}
