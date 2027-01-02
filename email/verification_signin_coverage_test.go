package email_test

import (
	"errors"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/email"
	"github.com/faustbrian/go-identity/session"
)

// passwordSession is a genuine, fully bound session whose primary proof is a
// password, not a magic link.
func passwordSession(t *testing.T, tenant identity.TenantID, user identity.UserID) session.Session {
	t.Helper()
	now := time.Date(2026, 10, 15, 0, 0, 0, 0, time.UTC)
	key, err := session.NewDigestKey(1, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := token.Digest(key, string(tenant))
	if err != nil {
		t.Fatal(err)
	}
	binding := func(scope string) session.AuthorityBinding {
		return session.AuthorityBinding{ScopeKey: scope, Version: 1}
	}
	authority, err := session.NewAuthoritySnapshot(session.AuthoritySnapshotSpec{Global: binding("global"), Tenant: binding("tenant"), User: binding("user"), Identifier: binding("identifier"), Credential: binding("credential"), SessionFamily: binding("family"), Session: binding("session"), Authorization: binding("authorization")})
	if err != nil {
		t.Fatal(err)
	}
	remember, err := session.ResolveRememberPolicy(session.BrowserSession, session.LifetimeConfig{Default: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute, RefreshAfter: time.Minute, FreshFor: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	proof := auth.Proof{ID: "abcdefghijklmnopqrstuv", Tenant: string(tenant), Subject: string(user), Method: "password", Assurance: auth.AssuranceSingleFactor, Purpose: "session-issue", Audience: "identity-service", IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Minute)}
	record, err := session.NewSession(session.SessionSpec{SessionID: "session-a", FamilyID: "family-a", TenantID: tenant, UserID: user, Audience: "identity-service", Version: 1, FamilyVersion: 1, Remember: remember, Authority: authority, Lookup: digest, IssuedAt: now.Add(-time.Minute), LastActivityAt: now.Add(-time.Minute), Authentication: session.AuthenticationMetadata{Kind: session.AuthenticationVerified, Proof: proof, ProofVersion: 1, CredentialID: "password-a", CredentialVersion: 1}})
	if err != nil {
		t.Fatal(err)
	}
	return record
}

func TestVerificationSigninResultWithoutLoginAndSessionBinding(t *testing.T) {
	t.Parallel()
	q := verificationRecoveryQuery(t)
	recovery, err := email.NewVerificationRecovery(q)
	if err != nil {
		t.Fatal(err)
	}
	verified := email.VerificationConfirmResult{Outcome: identity.CommitOutcomeCommitted, Recovery: recovery, Address: verifiedProjection(t, q)}
	// No login attempted: the verification stands alone, with no browser
	// custody, recovery or challenge beside it.
	alone := email.VerificationSigninResult{Verification: verified}
	if err := alone.Validate(); err != nil {
		t.Fatal("a verification without a login was refused", err)
	}
	csrf, _ := session.NewCSRFToken()
	for name, change := range map[string]func(*email.VerificationSigninResult){
		"browser custody": func(r *email.VerificationSigninResult) { r.CSRFToken = csrf },
		"recovery":        func(r *email.VerificationSigninResult) { r.Recovery = identity.RecoveryQuery{CommandID: q.CommandID} },
		"challenge":       func(r *email.VerificationSigninResult) { r.Challenge = &email.VerificationMFAChallenge{} },
	} {
		bad := alone
		change(&bad)
		if err := bad.Validate(); !errors.Is(err, email.ErrInvalidVerification) {
			t.Errorf("%s without a login admitted: %v", name, err)
		}
	}
	id, _ := identity.NewCommandID()
	login := email.VerificationSigninResult{
		Verification: verified,
		Issuance:     session.IssueResult{CommandID: id, CommitOutcome: identity.CommitOutcomeUnknown},
		Recovery:     identity.RecoveryQuery{CommandID: id, TenantID: q.TenantID, UserID: q.UserID, ActorID: q.ActorID, ActorKind: q.ActorKind, RecordID: string(q.CommandID), OperationID: "identity.email.verification-signin"},
	}
	malformed := login
	malformed.Issuance.CommandID, malformed.Recovery.CommandID = "bad id", "bad id"
	if err := malformed.Validate(); !errors.Is(err, email.ErrInvalidVerification) {
		t.Error("a malformed login command was admitted", err)
	}
	// A committed login whose session is bound by a password rather than
	// this verification's magic link is not this sign-in's session.
	foreign := login
	foreign.Issuance.CommitOutcome = identity.CommitOutcomeCommitted
	foreign.Issuance.Session = passwordSession(t, q.TenantID, q.UserID)
	if err := foreign.Validate(); !errors.Is(err, email.ErrInvalidVerification) {
		t.Error("a session not bound by the verification's magic link was admitted", err)
	}
}
