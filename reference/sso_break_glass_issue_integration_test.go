//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestReferenceNativeBreakGlassIssueFromRealPasswordTOTP(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true,
		enforcementAdminAdmission: true, breakGlassIssue: true,
	}, true)
}

type referenceBreakGlassFixture struct {
	dependencies   reference.ReferenceDependencies
	recipient      identity.UserID
	onConsumed     func(identity.CommandID, identity.CommandResult, func(context.Context) (identity.CommandResult, error))
	onBrowserFlows func(redeemed, unredeemed identity.PreAuthTransactionID)
	httpsIssue     func(context.Context, liveStores, ssopg.BreakGlassIssueConfig, ssopg.EnforcementAdminRequest)
	httpsConsume   func(context.Context, liveStores, reference.StoreConfiguration, ssopg.BreakGlassIssueConfig, ssopg.EnforcementAdminRequest)
}

type referenceBreakGlassAuthorization struct {
	owner        referenceEnforcementAdminPolicy
	mu           sync.Mutex
	observations []authorization.DecisionContext
}

func (p *referenceBreakGlassAuthorization) ObserveBreakGlassIssueAuthorization(ctx context.Context, dc authorization.DecisionContext, epoch uint64) (ssopg.ProviderUpdateAuthorizationEvidence, error) {
	p.mu.Lock()
	p.observations = append(p.observations, dc.Clone())
	p.mu.Unlock()
	return p.owner.ObserveEnforcementUpdateAuthorization(ctx, dc, epoch)
}

type referenceBreakGlassRecoveryPolicy struct {
	owner     identity.UserID
	recipient identity.UserID
}

func (p referenceBreakGlassRecoveryPolicy) Decide(ctx context.Context, dc authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	outcome := authorization.Deny
	r := dc.Request
	if dc.PolicyRevision == 9 && r.Tenant == otpTenant && r.Subject.Kind == authorization.SubjectUser &&
		r.Subject.ID == authorization.SubjectID(p.owner) && r.Action == "identity.sso.break-glass.issue" &&
		r.Resource.Type == "identity.user" && r.Resource.ID == authorization.ResourceID(p.recipient) {
		outcome = authorization.Allow
	}
	return authorization.Decision{Outcome: outcome, Revision: 9}, nil
}

func (f *referenceEnforcementAdminFixture) proveBreakGlassIssue(t *testing.T, ctx context.Context, stores liveStores, cookie session.Token, csrf session.CSRFToken) {
	t.Helper()
	fixture := f.breakGlass
	if fixture.recipient == "" || fixture.recipient == f.owner {
		t.Fatal("break-glass issue requires separately registered active recipient")
	}
	if fixture.httpsIssue == nil {
		for _, source := range []migrations.Source{ssopg.ProviderMigrationSource{Version: 1}, ssopg.ProviderEnforcementMigrationSource{Version: 2}} {
			steps, err := source.Load(ctx)
			if err != nil {
				t.Fatal(err)
			}
			for _, step := range steps {
				if _, err := stores.pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
					t.Fatal("install native break-glass policy schema", err)
				}
			}
		}
	}
	// This is policy configuration only. The native organization, users, factor,
	// authentication and every capability/audit effect come from real owners.
	if _, err := stores.pool.Raw().Exec(ctx, `INSERT INTO sso_providers.enforcement_policies(tenant_id,organization_id,version,mode) VALUES($1,$2,7,'disabled')`, otpTenant, string(f.organization)); err != nil {
		t.Fatal("configure original enforcement revision", err)
	}
	var issuanceInstalled bool
	if err := stores.pool.Raw().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema='public' AND table_name='capability_identity_one_use' AND column_name='origin_command_id')`).Scan(&issuanceInstalled); err != nil || !issuanceInstalled {
		t.Fatal("real signup graph did not install native capability issuance", err)
	}
	issuerConfig := f.configuration.PasswordSignup.Issuer
	issuerConfig.Audience = "identity.sso.break-glass"
	issuer, err := capabilitypg.NewIssuer(issuerConfig)
	if err != nil {
		t.Fatal("compose dedicated real break-glass capability issuer", err)
	}
	crypto, err := envelope.NewService(fixture.dependencies.EnvelopeKeys)
	if err != nil {
		t.Fatal(err)
	}
	var now time.Time
	if err := stores.pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	policy := &referenceBreakGlassAuthorization{owner: f.policy(t, "org:sso-break-glass", now.Add(time.Minute))}
	native := f.admissionConfiguration(t, now.Add(time.Minute))
	coordinator := f.configuration.OTP.Coordinator
	coordinator.QueryPolicy = &kernel.CommandQueryPolicy{Clock: native.Session.Validation.Clock, PolicyVersion: 9,
		Authorization: referenceBreakGlassRecoveryPolicy{owner: f.owner, recipient: fixture.recipient}}
	config := ssopg.BreakGlassIssueConfig{
		Session: native.Session, Authorization: policy, PolicyID: "reference-break-glass", PolicyVersion: 9,
		MaximumDuration: 4 * time.Second, MaximumTOTPAge: 5 * time.Minute, CSRFKeys: native.CSRFKeys,
		Coordinator: coordinator, Issuer: issuer, Envelope: crypto, KeyReference: "issue-envelope", ReasonCommitmentKey: [32]byte{219},
	}
	service, err := ssopg.NewBreakGlassIssueService(stores.pool, config)
	if err != nil {
		t.Fatal("compose real native break-glass issue service", err)
	}
	authentication := ssopg.EnforcementAdminRequest{TenantID: otpTenant, OrganizationID: f.organization, Cookie: cookie, CSRF: csrf}
	if fixture.httpsIssue != nil {
		fixture.httpsIssue(ctx, stores, config, authentication)
		return
	}
	request := ssopg.BreakGlassIssueRequest{Authentication: authentication, PolicyVersion: 7, Recipient: fixture.recipient,
		Reason: "Synthetic isolated recovery exercise"}
	assertEffects := func(t *testing.T, command identity.CommandID, want int) {
		t.Helper()
		id, err := base64.RawURLEncoding.DecodeString(string(command))
		if err != nil {
			t.Fatal(err)
		}
		var grants, audits, events int
		var version, mode string
		err = stores.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM public.capability_identity_one_use WHERE tenant_id=$1 AND origin_command_id=$3 AND purpose='identity.sso.break-glass.consume'),
 (SELECT count(*) FROM audit.identity_command_bindings b JOIN audit.records r ON r.record_id=b.event_id
 WHERE b.command_id=$4 AND r.action='identity.sso.issue_break_glass' AND r.outcome=1 AND r.actor_id=$5 AND r.subject_type='organization' AND r.subject_id=$2),
 (SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$4),
 version::text,mode FROM sso_providers.enforcement_policies WHERE tenant_id=$1 AND organization_id=$2`,
			otpTenant, string(f.organization), string(command), id, string(f.owner)).Scan(&grants, &audits, &events, &version, &mode)
		if err != nil || grants != want || audits != want || events != 0 || version != "7" || mode != "disabled" {
			t.Fatalf("break-glass effects grants=%d audits=%d events=%d policy=%s/%s: %v", grants, audits, events, version, mode, err)
		}
	}
	for _, name := range []string{"wrong CSRF", "stale enforcement revision", "ordinary enforcement permission"} {
		t.Run(name, func(t *testing.T) {
			deniedRequest := request
			deniedRequest.CommandID = commandIDForReference(t)
			issue := service
			switch name {
			case "wrong CSRF":
				deniedRequest.Authentication.CSRF, err = session.NewCSRFToken()
				if err != nil {
					t.Fatal(err)
				}
			case "stale enforcement revision":
				deniedRequest.PolicyVersion = 8
			case "ordinary enforcement permission":
				enforceOnly := config
				enforceOnly.Authorization = &referenceBreakGlassAuthorization{owner: f.policy(t, "org:sso-enforce", now.Add(time.Minute))}
				issue, err = ssopg.NewBreakGlassIssueService(stores.pool, enforceOnly)
				if err != nil {
					t.Fatal(err)
				}
			}
			denied, err := issue.BreakGlassIssue(ctx, deniedRequest)
			called := false
			revealErr := denied.Reveal(ctx, func(context.Context, []byte) error { called = true; return nil })
			if err == nil || denied.AuditID != "" || !denied.ExpiresAt.IsZero() || revealErr == nil || called {
				t.Fatal("denied break-glass input exposed an issued credential", err)
			}
			assertEffects(t, deniedRequest.CommandID, 0)
		})
	}
	f.proveBoundedBreakGlassExpiry(t, ctx, stores, service, request, issuerConfig, now, assertEffects)
	request.CommandID = commandIDForReference(t)
	issued, err := service.BreakGlassIssue(ctx, request)
	if err != nil || issued.AuditID == "" || !now.Before(issued.ExpiresAt) {
		t.Fatal("genuine native owner could not issue recovery capability", err)
	}
	assertEffects(t, request.CommandID, 1)
	var canonicalAudit []byte
	if err := stores.pool.Raw().QueryRow(ctx, `SELECT canonical_record FROM audit.records WHERE record_id=$1`, issued.AuditID).Scan(&canonicalAudit); err != nil {
		t.Fatal("read real protected issue audit", err)
	}
	var auditRecord struct {
		Policy     struct{ Version string }
		Changes    struct{ Redacted bool }
		Attributes map[string]string
	}
	if json.Unmarshal(canonicalAudit, &auditRecord) != nil || auditRecord.Policy.Version != "9" || !auditRecord.Changes.Redacted ||
		auditRecord.Attributes["retention.class"] != "protected" || auditRecord.Attributes["aggregate.before_version"] != "0" ||
		auditRecord.Attributes["aggregate.after_version"] != "0" || bytes.Contains(canonicalAudit, []byte(request.Reason)) {
		t.Fatal("real issue audit lost protected redaction, exact authorization revision or non-mutation scope")
	}
	alias := issued
	var borrowed []byte
	var verified capability.Grant
	var originalProof, unknownProof, uncommittedProof capability.Proof
	var parsedProof bool
	defer unknownProof.Destroy()
	defer uncommittedProof.Destroy()
	defer func() {
		if parsedProof {
			if err := originalProof.Transfer(context.Background(), func(context.Context, []byte) error { return nil }); err != nil {
				t.Error("release signed fixture custody", err)
			}
		}
	}()
	calls := 0
	err = issued.Reveal(ctx, func(ctx context.Context, proof []byte) error {
		calls++
		borrowed = proof
		grant, err := capability.Verify(ctx, string(proof), issuerConfig.Crypto.Resolver,
			capability.VerifyOptions{Issuer: issuerConfig.Crypto.Issuer, Now: time.Now().UTC(), Limits: issuerConfig.Crypto.Limits})
		if err != nil {
			return err
		}
		p := grant.Payload()
		if p.Tenant != otpTenant || p.Subject != string(fixture.recipient) || p.Resource != string(f.organization) ||
			p.Operation != "identity.sso.break-glass.consume" || len(p.Audiences) != 1 || p.Audiences[0] != "identity.sso.break-glass" ||
			p.CorrelationID != string(request.CommandID) || p.MaxUses != 1 || p.Bearer ||
			p.ExpiresAt != issued.ExpiresAt || p.ExpiresAt.Sub(p.IssuedAt) != 15*time.Minute ||
			len(p.Caveats) != 1 || p.Caveats["sso.break-glass.policy-version"] != "7" {
			return identity.ForbiddenError{}
		}
		originalProof, err = capability.ParseProof(string(proof), issuerConfig.Crypto.Limits)
		if err != nil {
			return err
		}
		// A never-issued grant: the same structure with one signature byte
		// changed, so it parses but no issuer signed it.
		forged := []byte(string(proof))
		at := len(forged) - 5
		if forged[at] == 'A' {
			forged[at] = 'B'
		} else {
			forged[at] = 'A'
		}
		unknownProof, err = capability.ParseProof(string(forged), issuerConfig.Crypto.Limits)
		clear(forged)
		if err != nil {
			return err
		}
		// A validly signed grant for another capability ID that no issuance
		// ever committed.
		uncommitted := grant.Payload()
		otherID, err := identity.NewCommandID()
		if err != nil {
			return err
		}
		uncommitted.ID = string(otherID)
		wire, err := capability.Issue(ctx, uncommitted, issuerConfig.Crypto.Signer, issuerConfig.Crypto.Limits)
		if err != nil {
			return err
		}
		uncommittedProof, err = capability.ParseProof(wire, issuerConfig.Crypto.Limits)
		if err != nil {
			return err
		}
		parsedProof = true
		origin, originID, plan, err := issuer.ReadSSOBreakGlassOrigin(ctx, stores.pool, originalProof, otpTenant, string(f.organization), 7)
		if err != nil || originID != request.CommandID || origin.EnvelopeDigest() != grant.EnvelopeDigest() ||
			plan.ProofFingerprint != grant.EnvelopeDigest() || plan.CapabilityID != p.ID || plan.ExpiresAt != issued.ExpiresAt {
			return identity.UnavailableError{}
		}
		if _, _, _, err := issuer.ReadSSOBreakGlassOrigin(ctx, stores.pool, originalProof, otpTenant, string(f.organization), 8); err == nil {
			return identity.ForbiddenError{}
		}
		verified = grant
		return nil
	})
	if err != nil || calls != 1 || len(borrowed) == 0 || !bytes.Equal(borrowed, make([]byte, len(borrowed))) {
		t.Fatal("original native credential borrow was unavailable or retained plaintext", err)
	}
	if err := alias.Reveal(ctx, func(context.Context, []byte) error { calls++; return nil }); !errors.Is(err, sso.ErrConflict) || calls != 1 {
		t.Fatal("result alias renewed one-reveal custody", err)
	}
	payload := verified.Payload()
	var state, subject string
	var uses, maximum int
	var fingerprint []byte
	envelopeDigest := verified.EnvelopeDigest()
	if err := stores.pool.Raw().QueryRow(ctx, `SELECT state,subject_id,uses,max_uses,proof_fingerprint FROM public.capability_identity_one_use WHERE tenant_id=$1 AND capability_id=$2 AND origin_command_id=$3`, otpTenant, payload.ID, string(request.CommandID)).Scan(&state, &subject, &uses, &maximum, &fingerprint); err != nil || state != "issued" || subject != string(fixture.recipient) || uses != 0 || maximum != 1 || !bytes.Equal(fingerprint, envelopeDigest[:]) {
		t.Fatal("native issued metadata did not retain exact authenticated envelope", err)
	}
	repeated, err := service.BreakGlassIssue(ctx, request)
	if err == nil || repeated.AuditID != "" || !repeated.ExpiresAt.IsZero() {
		t.Fatal("same original command redelivered break-glass result", err)
	}
	if err := repeated.Reveal(ctx, func(context.Context, []byte) error { calls++; return nil }); err == nil || calls != 1 {
		t.Fatal("same original command renewed credential disclosure")
	}
	assertEffects(t, request.CommandID, 1)
	query := identity.RecoveryQuery{TenantID: otpTenant, CommandID: request.CommandID, UserID: fixture.recipient,
		ActorID: identity.ActorID(f.owner), ActorKind: authorization.SubjectUser, RecordID: string(f.organization), OperationID: "identity.sso.break-glass.issue"}
	caller := authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{Tenant: otpTenant,
		Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(f.owner)}, Action: "identity.sso.break-glass.issue",
		Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(fixture.recipient)}}}
	recovered, err := service.RecoverBreakGlassIssue(ctx, query, caller)
	if err != nil || recovered.Outcome != identity.CommitOutcomeCommitted || recovered.AuditEventID != issued.AuditID || recovered.Feature == nil ||
		recovered.Feature.BeforeVersion != 7 || recovered.Feature.AfterVersion != 7 {
		t.Fatal("original break-glass receipt could not be recovered without disclosure", err)
	}
	f.proveBreakGlassRedemption(t, ctx, stores, issuer, originalProof, []capability.Proof{unknownProof, uncommittedProof}, verified)
	policy.mu.Lock()
	defer policy.mu.Unlock()
	if len(policy.observations) == 0 {
		t.Fatal("native break-glass issue skipped authorization owner")
	}
	for _, dc := range policy.observations {
		r := dc.Request
		if dc.PolicyRevision != 9 || r.Tenant != otpTenant || r.Subject.Kind != authorization.SubjectUser ||
			r.Subject.ID != authorization.SubjectID(f.owner) || r.Action != "org:sso-break-glass" ||
			r.Resource.Type != "organization" || r.Resource.ID != authorization.ResourceID(f.organization) || r.Environment.Time.IsZero() {
			t.Fatal("native break-glass authorization lost original actor, organization or exact action")
		}
	}
}

// proveBoundedBreakGlassExpiry proves the v1 bounded expiry through the real
// native owners: out-of-bound and past expiries commit nothing, a shortened
// grant commits and its disclosed expiry equals the signed payload. The keyed
// rows run over HTTPS in the keyed graph, which installs request-key expiry.
func (f *referenceEnforcementAdminFixture) proveBoundedBreakGlassExpiry(t *testing.T, ctx context.Context, stores liveStores,
	service *ssopg.BreakGlassIssueService, base ssopg.BreakGlassIssueRequest, issuerConfig capabilitypg.IssuerConfig, now time.Time,
	assertEffects func(*testing.T, identity.CommandID, int),
) {
	t.Helper()
	whole := now.UTC().Truncate(time.Second)
	for name, at := range map[string]time.Time{
		"above the bound": whole.Add(16 * time.Minute),
		"in the past":     whole.Add(-time.Minute),
	} {
		t.Run("direct expiry "+name, func(t *testing.T) {
			r := base
			r.CommandID, r.ExpiresAt = commandIDForReference(t), at
			if got, err := service.BreakGlassIssue(ctx, r); !errors.Is(err, sso.ErrInvalidInput) || got.AuditID != "" {
				t.Fatal("out-of-bound expiry was not refused before any effect", err)
			}
			assertEffects(t, r.CommandID, 0)
		})
	}
	shortened := base
	shortened.CommandID, shortened.ExpiresAt = commandIDForReference(t), whole.Add(10*time.Minute)
	issued, err := service.BreakGlassIssue(ctx, shortened)
	if err != nil || issued.AuditID == "" || !issued.ExpiresAt.Equal(shortened.ExpiresAt) {
		t.Fatal("shortened break-glass grant did not commit with its requested expiry", err)
	}
	assertEffects(t, shortened.CommandID, 1)
	if err := issued.Reveal(ctx, func(ctx context.Context, proof []byte) error {
		grant, err := capability.Verify(ctx, string(proof), issuerConfig.Crypto.Resolver,
			capability.VerifyOptions{Issuer: issuerConfig.Crypto.Issuer, Now: time.Now().UTC(), Limits: issuerConfig.Crypto.Limits})
		if err != nil {
			return err
		}
		if p := grant.Payload(); !p.ExpiresAt.Equal(issued.ExpiresAt) || !p.ExpiresAt.After(p.IssuedAt) || p.ExpiresAt.Sub(p.IssuedAt) > 15*time.Minute {
			return identity.ForbiddenError{}
		}
		return nil
	}); err != nil {
		t.Fatal("signed payload expiry differs from the disclosed shortened expiry", err)
	}

}
