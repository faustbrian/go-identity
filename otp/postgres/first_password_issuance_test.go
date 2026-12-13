package postgres

import (
	"bytes"
	"context"
	"reflect"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	authorization "github.com/faustbrian/go-authorization/v3"
	authoritypg "github.com/faustbrian/go-authorization/v3/postgres"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

func TestFirstPasswordSendCustodyRetainsSelectedOrigin(t *testing.T) {
	c := nativeFirstPasswordContinuationFixture(t)
	b, _ := c.Bindings()
	original, action, _ := b.Authorization.OTPFirstPasswordSession()
	d, identifier, u, err := sessionpg.OriginalOTPSessionAdmission(sessionpg.OTPAdmissionConfig{GlobalAuthorityID: "deployment", PolicyNamespace: "users", Audience: "identity"}, original, identity.CommandBinding{TenantID: "tenant", UserID: "user", ActorID: action.ActorID, ActorKind: action.ActorKind})
	if err != nil {
		t.Fatal(err)
	}
	profile, err := otp.NewCodeProfile(otp.CodeProfileSpec{Purpose: otp.PurposeStepUp, Alphabet: "0123456789", Length: 6, TTL: time.Minute, ResendInterval: 30 * time.Second, MaximumSends: 3, Attempts: 3, Replacement: otp.ReplacePrevious})
	if err != nil {
		t.Fatal("first-password code profile fixture", err)
	}
	policy, err := otp.NewAttemptPolicy(profile, otp.CheckPolicySpec{LockoutAfter: time.Minute})
	if err != nil {
		t.Fatal("first-password consuming policy fixture", err)
	}
	binding := identity.CommandBinding{CommandID: "BAQEBAQEBAQEBAQEBAQEBA", TenantID: "tenant", UserID: "user", ActorID: action.ActorID, ActorKind: action.ActorKind, OperationID: "identity.otp.send", PolicyID: action.PolicyID, PolicyVersion: action.PolicyVersion, SchemaID: "identity-otp-send", SchemaVersion: 1, CorrelationID: "first-password", RecordID: "first-password-challenge"}
	authority := AttemptAuthority{Directory: d, UserAuthorization: u, UserAuthorityVersion: identifier.User.UserAuthorityVersion, IdentifierAuthorityVersion: identifier.User.IdentifierAuthorityVersion, CredentialAuthorityVersion: identifier.User.CredentialAuthorityVersion}
	r := sendRequestRecord{continuation: c, policy: policy, authority: authority, issuedAt: action.IssuedAt, expiresAt: action.ExpiresAt}
	// This initial record intentionally has no native recipient. The selected
	// issuer must refuse it rather than deliver to an unverified declaration.
	if _, err := encodeSendRequestRecord(r, binding); err == nil {
		t.Fatal("first-password request without exact verified recipient admitted")
	}
	i, _ := original.OTPAuthentication().Bindings()
	recipient := kernel.RecipientRecord{Query: kernel.RecipientQuery{TenantID: "tenant", UserID: "user", Kind: identity.IdentifierEmail, CanonicalValue: b.Scope.Destination.Value(), Eligibility: kernel.RecipientVerified}, User: identity.User{TenantID: "tenant", ID: "user", Status: identity.StatusActive, Version: 1}, Identifier: identity.Identifier{ID: i.IdentifierID, UserID: "user", Kind: identity.IdentifierEmail, CanonicalValue: b.Scope.Destination.Value(), Verified: true, Version: i.IdentifierVersion}, Verification: identity.Verification{IdentifierID: i.IdentifierID, State: identity.VerificationVerified, VerifiedAt: action.IssuedAt, Version: i.VerificationVersion}, UserAuthorityVersion: authority.UserAuthorityVersion, IdentifierAuthorityVersion: authority.IdentifierAuthorityVersion, CredentialAuthorityVersion: authority.CredentialAuthorityVersion, ObservedAt: action.IssuedAt}
	r.recipient = &recipient
	requestWire, err := encodeSendRequestRecord(r, binding)
	if err != nil {
		t.Fatal("exact native recipient rejected", err)
	}
	restoredRequest, err := decodeSendRequestRecord(requestWire, binding)
	if err != nil || !reflect.DeepEqual(restoredRequest.recipient, &recipient) {
		t.Fatal("source recipient changed", err)
	}
	for _, change := range []func(*kernel.RecipientRecord){
		func(r *kernel.RecipientRecord) { r.Identifier.ID = "other"; r.Verification.IdentifierID = "other" },
		func(r *kernel.RecipientRecord) { r.Verification.Version-- },
		func(r *kernel.RecipientRecord) { r.Identifier.Version-- },
		func(r *kernel.RecipientRecord) { r.User.ID = "another-user" },
		func(r *kernel.RecipientRecord) { r.Query.Kind = identity.IdentifierPhone },
	} {
		other := recipient
		change(&other)
		r.recipient = &other
		if _, err := encodeSendRequestRecord(r, binding); err == nil {
			t.Fatal("changed native recipient admitted")
		}
	}
	challenge, err := otp.NewChallenge(otp.ChallengeSpec{Continuation: c, Policy: policy, Digest: otp.StoredCodeDigest{KeyVersion: 3, Value: [32]byte{1}}, IssuedAt: action.IssuedAt, ExpiresAt: action.ExpiresAt, State: otp.ChallengeIssued, Version: 1})
	if err != nil {
		t.Fatal(err)
	}
	wire := encodeIssuanceRecord(challenge)
	restored, err := decodeIssuanceRecord(wire)
	if err != nil {
		t.Fatal("selected initial challenge did not restore", err)
	}
	got, _ := restored.Bindings()
	if !bytes.Equal(encodeIssuanceRecord(restored), wire) || got.Continuation == (otp.Continuation{}) {
		t.Fatal("first-password challenge custody changed")
	}
	scope, _ := got.Continuation.Bindings()
	beforeFields, _ := sessionpg.OriginalSessionFields(original)
	after, gotAction, selected := scope.Authorization.OTPFirstPasswordSession()
	afterFields, _ := sessionpg.OriginalSessionFields(after)
	if !selected || gotAction != action || len(beforeFields) != len(afterFields) || scope.RememberPolicy != (session.RememberPolicy{}) {
		t.Fatal("selected source or bounds lost")
	}
	if !reflect.DeepEqual(beforeFields, afterFields) {
		t.Fatal("full source changed")
	}
	codec, _ := NewAttemptCodec(codecConfig())
	spec := identity.FeatureCommandSpec{Binding: binding, Operation: issuanceOperation(identity.FeatureSubjectUser)}
	bearer := auth.NewBearerCredential("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	if _, err := codec.MapIssuanceSession(t.Context(), challenge, spec, bearer, authority); err == nil {
		t.Fatal("generic password/MFA session codec silently upgraded OTP source")
	}
	command, err := codec.mapFirstPasswordIssuance(t.Context(), challenge, spec, bearer, authority, recipient)
	if err != nil {
		t.Fatal("selected native encrypted mapping", err)
	}
	commandSpec, _ := command.Feature()
	custody, err := codec.restoreIssuanceContext(t.Context(), commandSpec)
	if err != nil || custody.recipient == nil || custody.challenge == (otp.Challenge{}) {
		t.Fatal("exact encrypted issuance restoration", err)
	}
}

func nativeFirstPasswordContinuationFixture(t testing.TB) otp.Continuation {
	t.Helper()
	c := firstPasswordRecordFixture(t, true)
	b, _ := c.Bindings()
	original, action, _ := b.Authorization.OTPFirstPasswordSession()
	s, _ := original.Bindings()
	a, _ := s.Authority.Bindings()
	keys, err := kernel.KernelAuthorityKeys(kernel.DirectoryAuthorityQuery{GlobalAuthorityID: "deployment", TenantID: s.TenantID}, s.UserID)
	if err != nil {
		t.Fatal(err)
	}
	sk, err := sessionpg.SessionAuthorityKeys(s.TenantID, s.UserID, s.FamilyID, s.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := (authoritypg.AuthorityScope{TenantID: authorization.TenantID(s.TenantID), SubjectID: authorization.SubjectID(s.UserID), PolicyNamespace: "users"}).Key()
	if err != nil {
		t.Fatal(err)
	}
	a.Global.ScopeKey, a.Tenant.ScopeKey, a.User.ScopeKey = keys.Global, keys.Tenant, keys.User
	a.Identifier.ScopeKey, a.Credential.ScopeKey = keys.Identifier, keys.Credential
	a.SessionFamily.ScopeKey, a.Session.ScopeKey, a.Authorization.ScopeKey = sk.Family, sk.Session, pk
	s.Authority, err = session.NewAuthoritySnapshot(a)
	if err != nil {
		t.Fatal(err)
	}
	original, err = session.NewSessionWithOTPAndCSRF(s, original.OTPAuthentication(), original.CSRFState())
	if err != nil {
		t.Fatal(err)
	}
	flow, err := otp.NewOTPFirstPasswordAuthorization(original, action)
	if err != nil {
		t.Fatal(err)
	}
	b.Scope.AuthorizationBinding = [32]byte{}
	c, err = otp.NewContinuation(b.Scope, flow, session.RememberPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

type firstPasswordActionPolicy struct {
	calls    int
	outcome  authorization.Outcome
	revision authorization.Revision
	seen     authorization.DecisionContext
}

func (p *firstPasswordActionPolicy) Decide(_ context.Context, dc authorization.DecisionContext) (authorization.Decision, error) {
	p.calls++
	p.seen = dc.Clone()
	return authorization.Decision{Outcome: p.outcome, Revision: p.revision}, nil
}

func TestFirstPasswordRequiresIndependentExactActionDecision(t *testing.T) {
	policy := &firstPasswordActionPolicy{outcome: authorization.Allow, revision: 7}
	p := &firstPasswordProfile{action: kernel.CommandQueryPolicy{Authorization: policy, Clock: clock.System{}, PolicyVersion: 7}}
	flow, err := otp.NewSessionSendFlow("original-session", auth.NewBearerCredential("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"))
	if err != nil {
		t.Fatal(err)
	}
	r := otp.SendRequest{TenantID: "tenant", UserID: "user", Purpose: otp.PurposeStepUp, Channel: otp.ChannelEmail, TargetID: "target", Flow: flow, Caller: authorization.DecisionContext{PolicyRevision: 99, Request: authorization.Request{Tenant: "tenant", Subject: authorization.Subject{ID: "user", Kind: authorization.SubjectUser}, Action: "identity.otp.send", Resource: authorization.Resource{Type: "identity.request-admission", ID: "identity.otp.send"}}}}
	if err := p.authorize(t.Context(), r); err != nil {
		t.Fatal(err)
	}
	if policy.calls != 1 || policy.seen.Request.Action != "identity.password.set" || policy.seen.Request.Resource.Type != "identity.user" || policy.seen.Request.Resource.ID != "user" || policy.seen.PolicyRevision != 7 || policy.seen.Request.Environment.Time.IsZero() {
		t.Fatal("OTP send decision substituted for independent current action decision")
	}
	if r.Caller.PolicyRevision != 99 || r.Caller.Request.Action != "identity.otp.send" {
		t.Fatal("caller mutated")
	}
	policy.outcome = authorization.Deny
	if err := p.authorize(t.Context(), r); err == nil {
		t.Fatal("denied first-password action admitted")
	}
	policy.outcome, policy.revision = authorization.Allow, 6
	if err := p.authorize(t.Context(), r); err == nil {
		t.Fatal("stale installed action policy accepted")
	}
	for _, change := range []func(*otp.SendRequest){
		func(r *otp.SendRequest) { r.Caller.Request.Subject.Kind = authorization.SubjectAPIKey },
		func(r *otp.SendRequest) { r.Caller.Request.Subject.ID = "other-user" },
		func(r *otp.SendRequest) { r.Purpose = otp.PurposeMFA },
		func(r *otp.SendRequest) { r.Channel = otp.ChannelSMS },
		func(r *otp.SendRequest) { r.TargetID = "" },
	} {
		bad := r
		bad.Caller = r.Caller.Clone()
		change(&bad)
		before := policy.calls
		if err := p.authorize(t.Context(), bad); err == nil || policy.calls != before {
			t.Fatal("alien first-password profile reached policy")
		}
	}
}

func TestFirstPasswordSourceDeadlineCannotRenewOriginalFreshness(t *testing.T) {
	c := nativeFirstPasswordContinuationFixture(t)
	original, action, _ := firstPasswordAuthorization(c)
	provenance, _ := original.OTPAuthentication().Bindings()
	p := &Contributor{firstPassword: &firstPasswordProfile{freshness: 15 * time.Minute}}
	if err := p.firstPasswordTime(original, action, action.IssuedAt); err != nil {
		t.Fatal("fresh original denied", err)
	}
	for _, now := range []time.Time{action.IssuedAt.Add(-time.Microsecond), action.ExpiresAt, action.ExpiresAt.Add(time.Microsecond), provenance.AuthenticatedAt.Add(15 * time.Minute)} {
		if err := p.firstPasswordTime(original, action, now); err == nil {
			t.Fatal("original deadline or freshness renewed")
		}
	}
	p.firstPassword.freshness = action.IssuedAt.Sub(provenance.AuthenticatedAt)
	if err := p.firstPasswordTime(original, action, action.IssuedAt); err == nil {
		t.Fatal("freshness equality admitted")
	}
}
