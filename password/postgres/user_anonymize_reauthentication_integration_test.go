//go:build integration

package passwordpostgres

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"testing"
	"time"

	bearerauth "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	primitive "github.com/faustbrian/go-password/v2"
	database "github.com/faustbrian/go-postgres"
)

func TestUserAnonymizeReauthenticationIntegration(t *testing.T) {
	testNativeSigninPhaseIntegration(t, "user anonymize reauthentication")
}

type anonymizationReauthenticationPolicy struct {
	base                  authorization.Service
	tenant, actor, target string
	allowAnonymize        bool
}

func (p *anonymizationReauthenticationPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if c.Request.Action != identity.UserAnonymizeOperation {
		return p.base.Decide(ctx, c)
	}
	audience, _ := c.Request.Attributes["identity.authentication.target-audience"].String()
	decision := authorization.Decision{Outcome: authorization.Deny, Revision: c.PolicyRevision}
	if p.allowAnonymize && audience == "privacy-admin" && c.Request.Subject.Kind == authorization.SubjectUser &&
		string(c.Request.Subject.ID) == p.actor && string(c.Request.Tenant) == p.tenant &&
		c.Request.Resource.Type == "identity.user" && string(c.Request.Resource.ID) == p.target && !c.Request.Environment.Time.IsZero() {
		decision.Outcome = authorization.Allow
	}
	return decision, nil
}

func testNativeUserAnonymizeReauthentication(t *testing.T, ctx context.Context, pool *database.Pool, policy primitive.Policy, crypto *primitive.Service, hash primitive.EncodedHash, storage sessionpg.Config, profile sessionpg.IdentifierAdmissionConfig) {
	t.Helper()
	history, err := (kernel.PrivacyExportMigrationSource{
		Base:    kernel.StatusMigrationSource{Base: kernel.MigrationSource{}, Version: 10},
		Version: 150,
	}).Load(ctx)
	if err != nil {
		t.Fatal("load selected privacy fence history", err)
	}
	for _, migration := range history {
		if migration.Version() == 150 {
			if _, err := pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
				t.Fatal("install privacy fields after the fixture's status history", err)
			}
		}
	}
	signin, config := publicSigninFixture(t, pool, policy, crypto, hash, storage, profile)
	request, _, _, _ := nativeSigninFlow(t)
	request.TenantID = signinTestTenant
	request.Caller.Request.Tenant = authorization.TenantID(request.TenantID)
	request.Device = "privacy-admin-browser"
	request.PreAuthID, err = identity.NewPreAuthTransactionID()
	if err != nil {
		t.Fatal("allocate the original browser flow", err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	binding := session.PreAuthBinding{
		ID: request.PreAuthID,
		Intent: session.PreAuthIntent{
			TenantID: request.TenantID, Action: "identity.password.signin", Origin: request.Origin,
			CallbackURL: request.CallbackURL, Nonce: [32]byte{229}, Remember: request.Remember,
			PolicyID: config.PolicyID, PolicyVersion: 3,
		},
		IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute),
	}
	token, err := session.ParseToken(request.Cookie.Token())
	if err != nil {
		t.Fatal("parse original browser token", err)
	}
	cookie, err := token.PreAuthDigest(config.FlowKeys[0], binding)
	if err != nil {
		t.Fatal("bind original browser flow", err)
	}
	flow, err := session.NewPreAuthTransaction(session.PreAuthTransactionSpec{Binding: binding, Cookie: cookie, Version: 1})
	if err != nil {
		t.Fatal("construct original browser flow", err)
	}
	if err := sessionpg.InsertPreAuth(ctx, signinTestTx{pool}, storage, flow); err != nil {
		t.Fatal("store original browser flow", err)
	}
	authenticated, err := signin.Signin(ctx, request)
	if err != nil || authenticated.State != auth.SignInStateAuthenticated {
		t.Fatal("original password did not establish the cookie session", err)
	}
	original, err := authenticated.Issuance.Session.Bindings()
	if err != nil || original.UserID != signinTestUser {
		t.Fatal("password signin did not retain its administrator", err)
	}
	wire, err := authenticated.Issuance.Token.Reveal()
	if err != nil {
		t.Fatal("handoff original session token", err)
	}
	if err := authenticated.Issuance.Session.CSRFState().Check(session.CSRFBinding{
		TenantID: original.TenantID, SessionID: original.SessionID, SessionVersion: original.Version,
	}, authenticated.CSRFToken, config.CSRFKey); err != nil {
		t.Fatal("password signin did not issue the session's genuine synchronizer", err)
	}

	const targetUser = "anonymize-target"
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users
 (tenant_id,user_id,status,version,authority_version,privacy_epoch,legal_hold_version)
 VALUES($1,$2,'active',3,5,7,9)`, signinTestTenant, targetUser); err != nil {
		t.Fatal("create the distinct administrative target", err)
	}
	commandID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal("allocate anonymization intent", err)
	}
	command, err := identity.NewUserAnonymizeCommand(identity.UserAnonymizeCommandSpec{
		Binding: identity.CommandBinding{
			CommandID: commandID, TenantID: original.TenantID, UserID: targetUser,
			ActorID: identity.ActorID(original.UserID), ActorKind: authorization.SubjectUser,
			OperationID: identity.UserAnonymizeOperation, SchemaID: identity.UserAnonymizeSchema,
			SchemaVersion: 1, PolicyID: "privacy-policy", PolicyVersion: 3, CorrelationID: string(commandID),
		},
		ExpectedUserVersion: 3, ExpectedAuthorityVersion: 5, ExpectedPrivacyEpoch: 7,
		ExpectedLegalHoldVersion: 9, RetentionPolicyVersion: 11,
		Reason: "retention-expired", ConsumerManifestSHA256: [32]byte{1},
	})
	if err != nil {
		t.Fatal("freeze exact administrative intent", err)
	}
	target := ReauthenticationTarget{Purpose: "identity.password.verify", Action: identity.UserAnonymizeOperation, Audience: "privacy-admin"}
	signing, err := NewReauthenticationSigningKey("privacy-admin-password", ed25519.NewKeyFromSeed(bytes.Repeat([]byte{230}, 32)))
	if err != nil {
		t.Fatal("configure original proof signing", err)
	}
	keyID, public := signing.public()
	decision := &anonymizationReauthenticationPolicy{
		base: config.Coordinator.QueryPolicy.Authorization, tenant: string(original.TenantID), actor: string(original.UserID), target: targetUser,
	}
	query := *config.Coordinator.QueryPolicy
	query.Authorization = decision
	config.Coordinator.QueryPolicy = &query
	if config.Coordinator.AdmissionPolicy != nil {
		admission := *config.Coordinator.AdmissionPolicy
		admission.Authorization = decision
		config.Coordinator.AdmissionPolicy = &admission
	}
	owner, err := NewReauthenticationService(pool, ReauthenticationConfig{
		Repository: config.Repository, Verifier: config.Verifier, Session: storage, Profile: profile,
		LookupKeys: []session.DigestKey{config.Issuance.LookupKey}, Risk: config.Risk, Coordinator: config.Coordinator,
		SigningKey: signing, VerificationKeys: map[string]ed25519.PublicKey{keyID: public},
		Issuer: config.Issuer, Environment: config.Environment, Targets: []ReauthenticationTarget{target},
		TTL: time.Minute, IdentifierKey: bytes.Repeat([]byte{231}, 32),
	})
	if err != nil {
		t.Fatal("compose selected password reauthentication", err)
	}
	workflow, err := NewCookieVerificationWorkflow(owner, []session.CSRFKey{config.CSRFKey})
	if err != nil {
		t.Fatal("compose original cookie and CSRF verification", err)
	}
	// This decision context supplies trusted caller facts. The policy still
	// requires the exact distinct target and explicitly grants its own action.
	caller := authorization.DecisionContext{PolicyRevision: 3, Request: authorization.Request{
		Tenant:  authorization.TenantID(original.TenantID),
		Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(original.UserID)},
		Action:  identity.UserAnonymizeOperation, Resource: authorization.Resource{Type: "identity.user", ID: targetUser},
	}}
	input := password.CookieVerificationRequest{
		Request: password.VerificationRequest{
			TenantID: original.TenantID, Session: bearerauth.NewBearerCredential(wire), Password: request.Password,
			Target: password.VerificationTarget{Purpose: target.Purpose, Action: target.Action, Audience: target.Audience},
			Caller: caller, Network: request.Network, Device: request.Device,
		},
		CSRFToken: authenticated.CSRFToken,
	}
	assertProofCount := func(want int) {
		t.Helper()
		var count int
		if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity_password.reauthentication_records
 WHERE tenant_id=$1 AND user_id=$2`, string(original.TenantID), string(original.UserID)).Scan(&count); err != nil || count != want {
			t.Fatalf("retained proof count=%d; want %d: %v", count, want, err)
		}
	}
	if denied, err := workflow.Verify(ctx, input); err == nil || denied.Proof != (auth.ReauthenticationProof{}) || denied.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("ordinary verification issued an unbound administrative proof", err)
	}
	assertProofCount(0)
	if denied, err := workflow.VerifyUserAnonymize(ctx, input, command); err == nil || denied.Proof != (auth.ReauthenticationProof{}) || denied.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("password verification alone authorized the target without the admin action grant", err)
	}
	assertProofCount(0)
	decision.allowAnonymize = true
	issued, err := workflow.VerifyUserAnonymize(ctx, input, command)
	if err != nil || issued.Outcome != identity.CommitOutcomeCommitted || issued.Proof.Proof.ID == "" {
		t.Fatal("genuine administrative password verification did not commit", err)
	}
	assertProofCount(1)
	repository, err := NewRepository(pool, config.Repository)
	if err != nil {
		t.Fatal("compose original signed-record reader", err)
	}
	record, err := repository.Reauthentication(ctx, issued.Proof.Proof.ID)
	if err != nil {
		t.Fatal("read original committed password proof", err)
	}
	frame, err := record.SigningBytes()
	if err != nil || record.KeyID != keyID || !ed25519.Verify(public, frame, record.Signature) || record.Proof != issued.Proof {
		t.Fatal("delivered proof is not the original committed signed record", err)
	}
	digest, err := kernel.UserAnonymizeProofDigest(command)
	if err != nil {
		t.Fatal("derive exact intent scope", err)
	}
	wantAudience := target.Audience + "." + base64.RawURLEncoding.EncodeToString(digest[:])
	proof := issued.Proof
	if proof.Proof.Tenant != string(original.TenantID) || proof.Proof.Subject != string(original.UserID) ||
		proof.Proof.Purpose != target.Purpose || proof.Action != target.Action || proof.Proof.Audience != wantAudience ||
		proof.SessionID != original.SessionID || proof.SessionVersion != original.Version {
		t.Fatal("signed proof lost original administrator, session or exact target-intent audience")
	}
	primaryConfig := UserAnonymizePrimaryConfig{Audience: target.Audience, MaximumAge: time.Minute, CSRFKeys: []session.CSRFKey{config.CSRFKey}}
	primaryRequest := UserAnonymizePrimaryRequest{Session: input.Request.Session, Proof: issued.Proof, Caller: caller, CSRFToken: input.CSRFToken}
	testUserAnonymizePrimaryAdmission(t, ctx, owner, primaryConfig, command, primaryRequest)
	var unused bool
	if err := pool.Raw().QueryRow(ctx, `SELECT consumed_command_id IS NULL FROM identity_password.reauthentication_records WHERE proof_id=$1`,
		string(proof.Proof.ID)).Scan(&unused); err != nil || !unused {
		t.Fatal("preparation consumed the original proof outside the native command", err)
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET version=version+1
 WHERE tenant_id=$1 AND user_id=$2`, signinTestTenant, targetUser); err != nil {
		t.Fatal("advance the target after its original intent was frozen", err)
	}
	if stale, err := workflow.VerifyUserAnonymize(ctx, input, command); err == nil || stale.Proof != (auth.ReauthenticationProof{}) || stale.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("stale target intent issued administrative proof", err)
	}
	assertProofCount(1)
}
