//go:build integration

package passwordpostgres

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	issuerpg "github.com/faustbrian/go-capability/postgres/identity"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	primitive "github.com/faustbrian/go-password/v2"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
	webauthn "github.com/faustbrian/go-webauthn"
)

const securityKeyCompletionTestOrigin = "https://identity.test"

// testSecurityKeyCompletionRefusals proves the native owner's refusals and
// recovery against a real database without a WebAuthn ceremony: a refused
// request writes no command and delivers no credential. The committed,
// replayed and unknown outcomes are proven end to end by the Reference
// security-key journeys.
func testSecurityKeyCompletionRefusals(t *testing.T, ctx context.Context, pool *database.Pool, policy primitive.Policy, crypto *primitive.Service, hash primitive.EncodedHash, storage sessionpg.Config, profile sessionpg.IdentifierAdmissionConfig) {
	t.Helper()
	primary, c := publicSigninFixture(t, pool, policy, crypto, hash, storage, profile)
	signing := bytes.Repeat([]byte{0xa1}, 32)
	signer, _ := capability.NewHMACSHA256Signer("security-key-signing", signing)
	verifier, _ := capability.NewHMACSHA256Verifier(signing)
	resolver, _ := capability.NewKeySet([]capability.Key{{Issuer: securityKeyCompletionTestOrigin, ID: "security-key-signing", Verifier: verifier}})
	issuer := issuerpg.IssuerConfig{Crypto: capability.ServiceConfig{Issuer: securityKeyCompletionTestOrigin, Signer: signer, Resolver: resolver, Clock: time.Now, Limits: capability.DefaultLimits()}, Audience: profile.Audience, CurrentReplayKeyVersion: 1, RetainedReplayKeys: map[uint32][32]byte{1: {0xa2}}, PreparationTimeout: time.Second}
	probe, err := session.ParseToken(strings.Repeat("A", 43))
	if err != nil {
		t.Fatal(err)
	}
	digest, err := probe.Digest(c.FlowKeys[0], "security-key-completion-test")
	if err != nil {
		t.Fatal(err)
	}
	lane := SecurityKeyContinuationLane{Action: "identity.password.signin", Primary: primary, IssuerURL: securityKeyCompletionTestOrigin, Issuer: issuer, Effect: SecurityKeyPasswordEffect}
	continuationsConfig := SecurityKeyContinuationsConfig{Session: c.Session, Profile: c.Profile, CookieKeys: map[uint32]session.DigestKey{digest.KeyVersion: c.FlowKeys[0]}, Admission: c.Coordinator.AdmissionPolicy, MaximumDuration: 3 * time.Second, Lanes: []SecurityKeyContinuationLane{lane}}
	otherAdmission := *c.Coordinator.AdmissionPolicy
	otherAdmission.PolicyVersion++
	otherKey, _ := session.NewDigestKey(digest.KeyVersion, bytes.Repeat([]byte{0xa8}, 32))
	otherProfile := c.Profile
	otherProfile.PolicyNamespace = "other-namespace"
	lastLoginPolicy := func(methods ...session.LoginMethodID) *session.LastLoginMethodPolicy {
		t.Helper()
		out, err := session.NewLastLoginMethodPolicy(session.LastLoginMethodPolicyConfig{Namespace: "application", NoticeVersion: "explicit-v1", Methods: methods, Retention: time.Hour})
		if err != nil {
			t.Fatal(err)
		}
		return &out
	}
	for name, mutate := range map[string]func(*SecurityKeyContinuationsConfig){
		"two lanes for one action": func(x *SecurityKeyContinuationsConfig) { x.Lanes = []SecurityKeyContinuationLane{lane, lane} },
		"unknown lane effect": func(x *SecurityKeyContinuationsConfig) {
			unknown := lane
			unknown.Effect = 0
			x.Lanes = []SecurityKeyContinuationLane{unknown}
		},
		"another admission policy":   func(x *SecurityKeyContinuationsConfig) { x.Admission = &otherAdmission },
		"another identifier profile": func(x *SecurityKeyContinuationsConfig) { x.Profile = otherProfile },
		"another flow key": func(x *SecurityKeyContinuationsConfig) {
			x.CookieKeys = map[uint32]session.DigestKey{digest.KeyVersion: otherKey}
		},
		"an extra flow key": func(x *SecurityKeyContinuationsConfig) {
			x.CookieKeys = map[uint32]session.DigestKey{digest.KeyVersion: c.FlowKeys[0], digest.KeyVersion + 1: otherKey}
		},
		// Only the email/password lane records last login, and only under a
		// policy that allows security-key.
		"last login on a phone lane": func(x *SecurityKeyContinuationsConfig) {
			phone := lane
			phone.Action, phone.Effect, phone.LastLoginMethod = "identity.phone.password-signin", SecurityKeyPhonePasswordEffect, lastLoginPolicy("password", "security-key")
			x.Lanes = []SecurityKeyContinuationLane{phone}
		},
		"last login without security-key": func(x *SecurityKeyContinuationsConfig) {
			recorded := lane
			recorded.LastLoginMethod = lastLoginPolicy("password", "totp")
			x.Lanes = []SecurityKeyContinuationLane{recorded}
		},
	} {
		candidate := continuationsConfig
		mutate(&candidate)
		if got, err := NewSecurityKeyContinuations(pool, candidate); got != nil || err == nil {
			t.Fatal("continuations composed with", name)
		}
	}
	recorded := continuationsConfig
	recordedLane := lane
	recordedLane.LastLoginMethod = lastLoginPolicy("password", "security-key")
	recorded.Lanes = []SecurityKeyContinuationLane{recordedLane}
	if got, err := NewSecurityKeyContinuations(pool, recorded); got == nil || err != nil {
		t.Fatal("an email/password lane refused a policy that allows security-key", err)
	}
	continuations, err := NewSecurityKeyContinuations(pool, continuationsConfig)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := keyring.New(map[string][]byte{"security-key-envelope": bytes.Repeat([]byte{0xa3}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	challenge, err := webauthn.NewChallengeDigestKey(bytes.Repeat([]byte{0xa4}, 32))
	if err != nil {
		t.Fatal(err)
	}
	evidence, _ := risk.NewEvidenceKey(1, bytes.Repeat([]byte{0xa5}, 32), bytes.Repeat([]byte{0xa6}, 32))
	completionConfig := SecurityKeyCompletionConfig{
		ConfigurationID: "AAAAAAAAAAAAAAAAAAAAoA", PolicyID: "security-key-completion", ActiveEnvelopeKeyID: "security-key-envelope", RiskKeys: []risk.EvidenceKey{evidence}, MaximumDuration: 3 * time.Second,
		Signin:              c,
		Protocol:            webauthn.Config{TenantID: signinTestTenant, RelyingParty: webauthn.RelyingParty{ID: "identity.test", Name: "Example", Origins: []string{securityKeyCompletionTestOrigin}, Version: 1}, ChallengeKey: challenge, MaximumDuration: 3 * time.Second},
		SecurityKeyPolicyID: "security-key", SecurityKeyPolicyVersion: c.Coordinator.QueryPolicy.PolicyVersion,
		Evaluation: c.Risk.Evaluation, Continuations: continuations,
	}
	if got, err := NewSecurityKeyCompletionService(pool, completionConfig, nil); got != nil || err == nil {
		t.Fatal("completion composed without envelope keys")
	}
	for name, mutate := range map[string]func(*SecurityKeyCompletionConfig){
		"an unknown transport":                      func(x *SecurityKeyCompletionConfig) { x.Signin.Transport = 99 },
		"continuations of another admission policy": func(x *SecurityKeyCompletionConfig) { x.Signin.Coordinator.AdmissionPolicy = &otherAdmission },
		"continuations of another profile":          func(x *SecurityKeyCompletionConfig) { x.Signin.Profile = otherProfile },
	} {
		candidate := completionConfig
		mutate(&candidate)
		if got, err := NewSecurityKeyCompletionService(pool, candidate, keys); got != nil || err == nil {
			t.Fatal("completion composed with", name)
		}
	}
	service, err := NewSecurityKeyCompletionService(pool, completionConfig, keys)
	if err != nil {
		t.Fatal("native security-key completion composition", err)
	}
	commands := func() int {
		t.Helper()
		var n int
		if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.commands`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	request := func(t *testing.T) mfa.SecurityKeyAssertVerifyRequest {
		t.Helper()
		command, _ := identity.NewCommandID()
		continuation, _ := identity.NewCommandID()
		ceremony, _ := identity.NewCommandID()
		flow, _ := identity.NewPreAuthTransactionID()
		browser, _, _, _ := nativeSigninFlow(t)
		// A signed continuation proof that no issuance row backs: it passes
		// structural validation, and any authentication of it refuses.
		stamp := time.Now().UTC().Truncate(time.Second)
		wire, err := capability.Issue(context.Background(), capability.Payload{Version: 1, Issuer: securityKeyCompletionTestOrigin, Audiences: []string{profile.Audience}, Subject: "user", Tenant: signinTestTenant, Resource: "identity.mfa/continuation", Operation: "identity.mfa.complete", ID: string(continuation), IssuedAt: stamp, NotBefore: stamp, ExpiresAt: stamp.Add(time.Minute), MaxUses: 1}, signer, capability.DefaultLimits())
		if err != nil {
			t.Fatal("test proof", err)
		}
		proof, err := capability.ParseProof(wire, capability.DefaultLimits())
		if err != nil {
			t.Fatal("test proof", err)
		}
		caller := authorization.DecisionContext{PolicyRevision: authorization.Revision(c.Coordinator.AdmissionPolicy.PolicyVersion), Request: authorization.Request{Tenant: signinTestTenant, Subject: authorization.Subject{ID: signinTestActor, Kind: authorization.SubjectServiceAccount}, Action: "identity.mfa.security-key-assert-verify", Resource: authorization.Resource{Type: "identity.mfa-continuation", ID: authorization.ResourceID(continuation)}, Environment: authorization.Environment{Time: time.Now().UTC()}}}
		return mfa.SecurityKeyAssertVerifyRequest{TenantID: signinTestTenant, CommandID: command, ContinuationID: mfa.ContinuationID(continuation), CeremonyID: string(ceremony), ExpectedVersion: 1, Response: []byte(`{}`),
			Proof: proof, PreAuthID: flow, Cookie: browser.Cookie, Caller: caller, Origin: securityKeyCompletionTestOrigin, Callback: c.CallbackURLs[0], Network: "127.0.0.1", Device: "security-key-device"}
	}
	refused := func(t *testing.T, name string, r mfa.SecurityKeyAssertVerifyRequest) {
		t.Helper()
		if r.Validate() != nil {
			t.Fatal("refusal row request is not structurally valid", name)
		}
		before := commands()
		out, err := service.AssertVerify(ctx, r)
		if !errors.As(err, new(identity.ForbiddenError)) || out.Outcome == identity.CommitOutcomeCommitted || out.Session.Token != (session.Token{}) || out.CSRFToken != (session.CSRFToken{}) {
			t.Fatalf("%s was not a credential-free Forbidden: outcome=%v err=%v", name, out.Outcome, err)
		}
		if commands() != before {
			t.Fatal(name, "wrote a command")
		}
	}
	t.Run("wrong origin", func(t *testing.T) {
		r := request(t)
		r.Origin = "https://other.test"
		refused(t, "wrong origin", r)
	})
	t.Run("wrong tenant", func(t *testing.T) {
		r := request(t)
		r.TenantID, r.Caller.Request.Tenant = "AAAAAAAAAAAAAAAAAAAAoQ", "AAAAAAAAAAAAAAAAAAAAoQ"
		refused(t, "wrong tenant", r)
	})
	t.Run("user caller", func(t *testing.T) {
		r := request(t)
		r.Caller.Request.Subject.Kind = authorization.SubjectUser
		refused(t, "user caller", r)
	})
	t.Run("absent flow", func(t *testing.T) {
		refused(t, "absent flow", request(t))
	})
	t.Run("flow of another lane", func(t *testing.T) {
		r := request(t)
		signin, _, _, _ := nativeSigninFlow(t)
		now := time.Now().UTC().Truncate(time.Microsecond)
		binding := session.PreAuthBinding{ID: r.PreAuthID, Intent: session.PreAuthIntent{TenantID: signinTestTenant, Action: "identity.username.signin", Origin: r.Origin, CallbackURL: r.Callback, Nonce: [32]byte{0xa7}, Remember: signin.Remember, PolicyID: c.PolicyID, PolicyVersion: 3}, IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute)}
		token, err := session.ParseToken(r.Cookie.Token())
		if err != nil {
			t.Fatal(err)
		}
		cookie, err := token.PreAuthDigest(c.FlowKeys[0], binding)
		if err != nil {
			t.Fatal(err)
		}
		flow, err := session.NewPreAuthTransaction(session.PreAuthTransactionSpec{Binding: binding, Cookie: cookie, Version: 1})
		if err != nil || sessionpg.InsertPreAuth(ctx, signinTestTx{pool}, c.Session, flow) != nil {
			t.Fatal("seed a username sign-in flow", err)
		}
		refused(t, "flow of another lane", r)
	})
	t.Run("recover absent command", func(t *testing.T) {
		r := request(t)
		before := commands()
		out, err := service.RecoverAssertVerify(ctx, identity.RecoveryQuery{CommandID: r.CommandID, TenantID: signinTestTenant, AnonymousFlowID: string(r.PreAuthID), ActorID: signinTestActor, ActorKind: authorization.SubjectServiceAccount, OperationID: "identity.mfa.security-key-assert-verify"}, r.Caller)
		if err == nil || out.Outcome == identity.CommitOutcomeCommitted || out.Session.Token != (session.Token{}) || out.CSRFToken != (session.CSRFToken{}) || commands() != before {
			t.Fatalf("recovery of an absent command claimed an outcome or delivered a credential: outcome=%v err=%v", out.Outcome, err)
		}
	})
}
