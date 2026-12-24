//go:build integration

package passwordpostgres

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"testing"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	bearerauth "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identifier "github.com/faustbrian/go-identifier/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/phone"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

// TestNativeActionPrimaryAcrossClocksIntegration signs in, reauthenticates and
// consumes the signed action proof inside a Work with the application clock
// ahead of and behind PostgreSQL. The application clock stamps the session
// and the reauthentication proof, and the consuming Work judges both on
// database time (EmailPrimaryAdmission.Consume and Check). Within
// identity.MaximumStampLead the action commits in both directions; a proof
// stamped further ahead is refused and stays unconsumed.
func TestNativeActionPrimaryAcrossClocksIntegration(t *testing.T) {
	for _, tc := range []struct {
		name      string
		signin    time.Duration
		action    time.Duration
		committed bool
	}{
		{"database 2s behind the application", 2 * time.Second, 2 * time.Second, true},
		{"database 100ms ahead of the application", -100 * time.Millisecond, -100 * time.Millisecond, true},
		{"proof beyond the maximum lead", 0, identity.MaximumStampLead + time.Second, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testNativeSigninPhaseIntegration(t, "organization lifecycle password owner", func(t *testing.T, ctx context.Context, pool *database.Pool, _ *SignupService, signup SignupConfig, keys *keyring.Provider, fresh func(string, byte) password.SignupRequest) {
				testNativePhoneEnrollment(t, ctx, pool, nil, signup, keys, fresh, session.CredentialBearer, "normal", func(c SigninConfig, _ *phone.NumberPolicy, registration password.SignupRequest, user identity.UserID) {
					testActionPrimaryAcrossClocks(t, ctx, pool, skewSigninConfig(t, c, tc.signin), skewSigninConfig(t, c, tc.action), registration, user, tc.committed)
				})
			})
		})
	}
}

// skewSigninConfig moves every application clock of c by offset.
func skewSigninConfig(t *testing.T, c SigninConfig, offset time.Duration) SigninConfig {
	t.Helper()
	clock := skewedClock{offset: offset}
	c.Issuance.Clock = clock
	c.Verifier.Now = clock.Now
	c.Risk = signinSkewedRisk(t, clock.Now)
	query := *c.Coordinator.QueryPolicy
	query.Clock = clock
	c.Coordinator.QueryPolicy, c.Coordinator.AdmissionPolicy = &query, &query
	return c
}

func testActionPrimaryAcrossClocks(t *testing.T, ctx context.Context, pool *database.Pool, signinConfig, actionConfig SigninConfig, registration password.SignupRequest, user identity.UserID, committed bool) {
	t.Helper()
	const action = "identity.organization.archive"
	signin, err := NewSigninService(pool, signinConfig)
	if err != nil {
		t.Fatal(err)
	}
	r, _, _, _ := nativeSigninFlow(t)
	r.TenantID = registration.TenantID
	r.Caller.Request.Tenant = authorization.TenantID(r.TenantID)
	r.Identifier = identifier.Input(registration.Email)
	r.Password = registration.Password
	r.Device = "clock-browser"
	r.PreAuthID, _ = identity.NewPreAuthTransactionID()
	at := signinConfig.Issuance.Clock.Now().Truncate(time.Microsecond)
	b := session.PreAuthBinding{ID: r.PreAuthID, Intent: session.PreAuthIntent{TenantID: r.TenantID, Action: "identity.password.signin", Origin: r.Origin, CallbackURL: r.CallbackURL, Nonce: [32]byte{231}, Remember: r.Remember, PolicyID: signinConfig.PolicyID, PolicyVersion: 3}, IssuedAt: at, ExpiresAt: at.Add(5 * time.Minute)}
	token, _ := session.ParseToken(r.Cookie.Token())
	digest, err := token.PreAuthDigest(signinConfig.FlowKeys[0], b)
	if err != nil {
		t.Fatal(err)
	}
	flow, err := session.NewPreAuthTransaction(session.PreAuthTransactionSpec{Binding: b, Cookie: digest, Version: 1})
	if err != nil || sessionpg.InsertPreAuth(ctx, signinTestTx{pool}, signinConfig.Session, flow) != nil {
		t.Fatal("browser flow fixture", err)
	}
	authenticated, err := signin.Signin(ctx, r)
	if err != nil || authenticated.State != auth.SignInStateAuthenticated {
		t.Fatal("session fixture", err)
	}
	wire, err := authenticated.Issuance.Token.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	signing, err := NewReauthenticationSigningKey("clock-action", ed25519.NewKeyFromSeed(bytes.Repeat([]byte{232}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	keyID, public := signing.public()
	suffix, err := nativeSelfActionProofHistory().Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range suffix {
		if step.Version() >= 120 {
			if _, err = pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("action proof history", err)
			}
		}
	}
	c := actionConfig
	target := ReauthenticationTarget{Purpose: "identity.password.verify", Action: action, Audience: "organization-lifecycle"}
	owner, err := NewReauthenticationService(pool, ReauthenticationConfig{Repository: c.Repository, Verifier: c.Verifier, Session: c.Session, Profile: c.Profile, LookupKeys: []session.DigestKey{c.Issuance.LookupKey}, Risk: c.Risk, Coordinator: c.Coordinator, SigningKey: signing, VerificationKeys: map[string]ed25519.PublicKey{keyID: public}, Issuer: c.Issuer, Environment: c.Environment, Targets: []ReauthenticationTarget{target}, TTL: time.Minute, IdentifierKey: bytes.Repeat([]byte{233}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	caller := authorization.DecisionContext{PolicyRevision: 3, Request: authorization.Request{Tenant: authorization.TenantID(r.TenantID), Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(user)}, Action: authorization.Action(action), Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(user)}}}
	proof, err := owner.Verify(ctx, ReauthenticationRequest{TenantID: r.TenantID, Session: bearerauth.NewBearerCredential(wire), Password: registration.Password, Target: target, Caller: caller, Network: "192.0.2.14", Device: "clock-browser"})
	if err != nil || proof.Outcome != identity.CommitOutcomeCommitted {
		if !committed {
			// The reauthentication commit judges its own proof on database
			// time and refuses it before any action can consume it.
			t.Log("proof beyond the maximum lead refused at reauthentication", err)
			return
		}
		t.Fatal("reauthentication proof", err)
	}
	primary, err := NewActionPrimarySource(owner, ActionPrimaryConfig{Action: action, Audience: target.Audience, MaximumAge: 15 * time.Minute, Transport: session.CredentialBearer})
	if err != nil {
		t.Fatal(err)
	}
	id, _ := identity.NewCommandID()
	request := ActionPrimaryRequest{TenantID: r.TenantID, CommandID: id, RecordID: "clock-organization", Session: bearerauth.NewBearerCredential(wire), Proof: proof.Proof, Caller: caller}
	a, err := primary.Prepare(ctx, request)
	if err != nil {
		t.Fatal("action preparation on the stamping clock", err)
	}
	op := actionPrimaryOperation(action)
	binding := identity.CommandBinding{CommandID: id, TenantID: r.TenantID, UserID: user, ActorID: identity.ActorID(user), ActorKind: authorization.SubjectUser, RecordID: request.RecordID, OperationID: action, SchemaID: op.SchemaID, SchemaVersion: 1, PolicyID: "lifecycle-test", PolicyVersion: 3, CorrelationID: string(id)}
	command, err := a.Command(binding, nil)
	if err != nil {
		t.Fatal(err)
	}
	p := &organizationPrimaryWorkFixture{primary: a, op: op, command: command}
	domain, err := kernel.NewRepository(pool, kernel.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	audit, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		t.Fatal(err)
	}
	outbox, err := lifecyclepg.NewContributor()
	if err != nil {
		t.Fatal(err)
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{domain, audit, outbox, p})
	if err != nil {
		t.Fatal(err)
	}
	coordinator, err := kernel.NewCoordinator(pool, registry, c.Coordinator)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := resetServiceAuditDeclaration(binding, op, registry.Descriptors(), "organization", 0, 1, c.Issuance.Clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	plan.Feature.Contributor = p.Descriptor()
	plan.Lifecycle.EventType = "organization.archived.v1"
	plan, err = coordinator.PrepareCommandPlan(binding, command, plan)
	if err != nil {
		t.Fatal(err)
	}
	reservation, result, err := coordinator.ReserveCommand(ctx, binding, command, plan)
	if err != nil || reservation == (kernel.Reservation{}) {
		t.Fatal("action reservation", err)
	}
	work, err := coordinator.Begin(ctx, reservation)
	if err != nil {
		t.Fatal(err)
	}
	result, err = coordinator.ApplyFeature(ctx, work, command)
	if err != nil {
		result, err = coordinator.Abort(work, err)
	} else {
		result, err = coordinator.Commit(work, result)
	}
	var consumed bool
	if e := pool.Raw().QueryRow(ctx, `SELECT consumed_command_id IS NOT NULL FROM identity_password.reauthentication_records WHERE proof_id=$1`, string(proof.Proof.Proof.ID)).Scan(&consumed); e != nil {
		t.Fatal(e)
	}
	t.Log("action consumption outcome", result.Outcome, err)
	if committed && (err != nil || result.Outcome != identity.CommitOutcomeCommitted || !consumed) {
		t.Fatal("action within the maximum stamp lead was refused", err)
	}
	if !committed && (result.Outcome == identity.CommitOutcomeCommitted || consumed) {
		t.Fatal("action proof beyond the maximum stamp lead was consumed")
	}
}
