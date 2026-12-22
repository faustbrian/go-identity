//go:build integration

package reference_test

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"testing"
	"time"

	bearer "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	primitive "github.com/faustbrian/go-password/v2"
)

func TestReferencePostgresNativeAdminPasswordSet(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, adminPasswordSet: true}, true)
}

type referenceAdminPasswordSetPolicy struct {
	actor, target identity.UserID
	keyed         bool
	// outage fails the owner's target decision: "error" with a Decide error,
	// "stale" with a decision from another policy revision.
	outage string
}

func (p *referenceAdminPasswordSetPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if c.Request.Action != "identity.admin.user-password-set" {
		return (referenceRegistrationPolicy{}).Decide(ctx, c)
	}
	if ctx.Err() != nil {
		return authorization.Decision{}, ctx.Err()
	}
	target := c.Request.Resource.Type == "identity.user" && c.Request.Resource.ID == authorization.ResourceID(p.target)
	if target && p.outage == "error" {
		return authorization.Decision{}, authorization.ErrDecisionUnavailable
	}
	if target && p.outage == "stale" {
		return authorization.Decision{Outcome: authorization.Allow, Revision: c.PolicyRevision + 1}, nil
	}
	admission := p.keyed && c.Request.Resource.Type == "identity.request-admission" && c.Request.Resource.ID == "identity.admin.user-password-set"
	allowed := c.PolicyRevision == 9 && c.Request.Tenant == otpTenant && c.Request.Subject.Kind == authorization.SubjectUser && p.actor != "" && c.Request.Subject.ID == authorization.SubjectID(p.actor) && (target || admission)
	if allowed {
		return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
	}
	return authorization.Decision{Outcome: authorization.Deny, Revision: 9}, nil
}

func proveReferenceAdminPasswordSetNative(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, c reference.StoreConfiguration, policy *referenceAdminPasswordSetPolicy, client *http.Client, base, origin string, messages <-chan string) {
	t.Helper()
	transport := *client
	transport.Jar = nil
	actorCookies, actorCSRF := referenceImpersonationAdmin(t, ctx, &transport, base, origin, features, workers, messages, "password-administrator")
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	actor := organizationHumanFromSession(t, ctx, sessions, actorCookies, actorCSRF)
	otherCookies, otherCSRF := referenceImpersonationAdmin(t, ctx, &transport, base, origin, features, workers, messages, "password-unauthorized-administrator")
	other := organizationHumanFromSession(t, ctx, sessions, otherCookies, otherCSRF)
	target := registerReferenceOrganizationHuman(t, ctx, &transport, base, origin, features, workers, messages, "password-admin-target")
	policy.actor, policy.target = actor.user, target.user

	// Select the native operation with the same real HIBP adapter and synthetic
	// outbound-provider IO used by registration, never a fake password authority.
	policyConfig := registrationRiskPolicyConfig(9, true)
	policyConfig.HIBP.Operations = append(policyConfig.HIBP.Operations, "identity.admin.user-password-set")
	riskPolicy, err := risk.NewPolicy(policyConfig)
	if err != nil {
		t.Fatal(err)
	}
	screening := c.PasswordSignup.Native.Screening
	screening.Policy, screening.Now = riskPolicy, time.Now
	collector, screens := registrationScreening(t, riskPolicy, "identity.admin.user-password-set")
	screening.Collect = collector
	counterConfig := c.PasswordSignup.Counters
	counterPolicy := *counterConfig.CommandCounters
	counterPolicy.Policy = riskPolicy
	counterConfig.CommandCounters = &counterPolicy
	counters, err := riskpg.NewRepository(counterConfig)
	if err != nil {
		t.Fatal(err)
	}
	p := c.PasswordSignin.Native
	verifier := p.Verifier
	verifier.Now = time.Now
	validation := c.Session.Native.Validation
	validation.Clock = c.Session.Native.Execution.Clock
	config := passwordpg.AdminPasswordSetConfig{Repository: p.Repository, Coordinator: p.Coordinator, Session: sessionpg.SessionServiceConfig{Repository: p.Session, Profile: p.Profile, Validation: validation}, CSRF: p.CSRFKey, Screening: screening, Verifier: verifier, Counters: counters, PolicyID: "reference-admin-password-set", Origin: origin, RevokeAllSessions: true, MaximumSessions: 100}
	owner, err := passwordpg.NewAdminPasswordSetService(f.pool, config)
	if err != nil {
		t.Fatal("native admin password configuration", err)
	}

	// Apply only the new native suffix SQL to this task-owned database; existing
	// setup already installed the immutable predecessor histories. No authority
	// row, verifier, session or factor is fabricated by these installation steps.
	for _, source := range []migrations.Source{
		kernel.AdminPasswordSetMigrationSource{Base: f.stores.MigrationSource(), Version: 10000},
		passwordpg.AdminPasswordSetMigrationSource{Base: passwordpg.MigrationSource{}, Version: 10000},
		sessionpg.AdminPasswordSetMigrationSource{Schema: p.Session.Schema, Version: 10000},
	} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal("admin password migration source", err)
		}
		tx, err := f.pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(ctx, history[len(history)-1].UpSQL()); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal("admin password suffix installation", err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	var targetCredential string
	readTarget := func() (uint64, uint64, uint64) {
		t.Helper()
		var u, a, v string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT u.version::text,u.credential_version::text,c.version::text,c.credential_id FROM identity.users u JOIN identity.credential_references c USING(tenant_id,user_id) WHERE u.tenant_id=$1 AND u.user_id=$2 AND c.kind=1`, otpTenant, string(target.user)).Scan(&u, &a, &v, &targetCredential); err != nil {
			t.Fatal(err)
		}
		parse := func(s string) uint64 {
			n, err := strconv.ParseUint(s, 10, 64)
			if err != nil {
				t.Fatal(err)
			}
			return n
		}
		return parse(u), parse(a), parse(v)
	}
	u, a, v := readTarget()
	csrf, err := session.ParseCSRFToken(actorCSRF)
	if err != nil {
		t.Fatal(err)
	}
	otherSynchronizer, err := session.ParseCSRFToken(otherCSRF)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := identity.NewCommandID()
	caller := authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{Tenant: otpTenant, Subject: authorization.Subject{ID: authorization.SubjectID(actor.user), Kind: authorization.SubjectUser}, Action: "identity.admin.user-password-set", Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(target.user)}, Environment: authorization.Environment{Time: time.Now().UTC()}}}
	secret, err := primitive.NewSecret([]byte("synthetic-administrator-set-password"))
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Destroy()
	request := passwordpg.AdminPasswordSetRequest{TenantID: otpTenant, UserID: target.user, CommandID: id, Session: bearer.NewBearerCredential(actorCookies[0].Value), CSRFToken: csrf, Password: secret, ExpectedUserVersion: u, ExpectedAuthorityVersion: a, ExpectedCredentialVersion: v, Caller: caller, Origin: origin, Network: "127.0.0.1"}
	for _, mode := range []string{"forced-change", "csrf", "wrong-admin", "tenant", "stale-target"} {
		t.Run(mode, func(t *testing.T) {
			denied := request
			denied.CommandID, _ = identity.NewCommandID()
			switch mode {
			case "forced-change":
				denied.ForcedChange = true
			case "csrf":
				denied.CSRFToken = session.CSRFToken{}
			case "wrong-admin":
				denied.Session = bearer.NewBearerCredential(otherCookies[0].Value)
				denied.CSRFToken = otherSynchronizer
				denied.Caller = caller.Clone()
				denied.Caller.Request.Subject.ID = authorization.SubjectID(other.user)
			case "tenant":
				denied.TenantID = "foreign-tenant"
			case "stale-target":
				denied.ExpectedCredentialVersion++
			}
			out, err := owner.Set(ctx, denied)
			if err == nil || out.CredentialVersion != 0 || out.SessionsRevoked || out.Outcome == identity.CommitOutcomeCommitted {
				t.Fatal("invalid administrator request mutated target")
			}
			if nu, na, nv := readTarget(); nu != u || na != a || nv != v || screens.Load() != 0 {
				t.Fatal("denial changed target or reached HIBP")
			}
		})
	}
	// An authorization outage is a retryable unavailable result with no effects.
	for _, outage := range []string{"error", "stale"} {
		retry := request
		retry.CommandID, _ = identity.NewCommandID()
		policy.outage = outage
		out, err := owner.Set(ctx, retry)
		policy.outage = ""
		if !errors.As(err, new(identity.UnavailableError)) || errors.As(err, new(identity.ForbiddenError)) || out.CredentialVersion != 0 || out.SessionsRevoked || out.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal("authorization outage was not a retryable unavailable admin set", outage, err)
		}
		if nu, na, nv := readTarget(); nu != u || na != a || nv != v || screens.Load() != 0 {
			t.Fatal("authorization outage changed target or reached HIBP", outage)
		}
	}
	out, err := owner.Set(ctx, request)
	if err != nil || out.Outcome != identity.CommitOutcomeCommitted || out.CredentialVersion != v+1 || out.AuthorityVersion != a+1 || !out.SessionsRevoked {
		t.Fatal("native administrative password set failed", out.Outcome, err)
	}
	if nu, na, nv := readTarget(); nu != u+1 || na != a+1 || nv != v+1 || screens.Load() != 1 {
		t.Fatal("credential transition or HIBP was not exact")
	}
	query := identity.RecoveryQuery{CommandID: id, TenantID: otpTenant, UserID: target.user, ActorID: identity.ActorID(actor.user), ActorKind: authorization.SubjectUser, OperationID: "identity.admin.user-password-set", RecordID: targetCredential}
	recovered, err := owner.Recover(ctx, query, caller)
	if err != nil || recovered != out || screens.Load() != 1 {
		t.Fatal("metadata-only recovery changed original result", err)
	}
	var active int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM session_store.sessions WHERE tenant_id=$1 AND user_id=$2 AND state='active'`, otpTenant, string(target.user)).Scan(&active); err != nil || active != 0 {
		t.Fatal("target sessions not revoked", err)
	}
	if organizationHumanFromSession(t, ctx, sessions, actorCookies, actorCSRF).user != actor.user {
		t.Fatal("unrelated administrator session changed")
	}
	fresh, _ := referencePasswordLogin(t, ctx, f, &transport, base, origin, nil, p, "synthetic-administrator-set-password", "password-admin-target@example.invalid")
	if !fresh.SignedIn || fresh.SessionID == target.sessionID {
		t.Fatal("replacement password did not establish a fresh native session")
	}
}
