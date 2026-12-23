package session_test

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// fixtureClockBehind sets how far the shared issuer fixtures start their
// application clock behind the session's stamp, as a host clock trailing the
// database clock that stamped it. Session tests do not run in parallel.
var fixtureClockBehind time.Duration

// fixtureIssueClock is the issuer clock the shared fixtures prepare on.
func fixtureIssueClock(stamp time.Time) *mutableIssueClock {
	return &mutableIssueClock{now: stamp.Add(-fixtureClockBehind)}
}

// withFixtureClockBehind starts the next fixtures' clocks behind the stamp.
func withFixtureClockBehind(t *testing.T, behind time.Duration) {
	t.Helper()
	fixtureClockBehind = behind
	t.Cleanup(func() { fixtureClockBehind = 0 })
}

// clockIssuance is one bound issuance whose executor commits its original
// session, and the clock the issuer judges that session on.
type clockIssuance struct {
	issuer   *session.SessionIssuer
	bound    session.PreparedIssuance
	executor *issueExecutor
	clock    *mutableIssueClock
}

// magicLinkClockIssuance binds a magic-link issuance whose executor commits
// the original session unchanged.
func magicLinkClockIssuance(t *testing.T) clockIssuance {
	t.Helper()
	spec, meta := magicLinkSession(t)
	spec.Lookup, spec.Version = session.TokenDigest{}, 1
	vector, _ := spec.Authority.Bindings()
	vector.Session.Version = 1
	spec.Authority, _ = session.NewAuthoritySnapshot(vector)
	b := issueBinding(spec)
	b.CommandID, b.UserID, b.AnonymousFlowID, b.RecordID = meta.CommandID, "", "original-browser", ""
	b.OperationID, b.SchemaID, b.ActorID, b.ActorKind = "identity.magic-link.consume", "magic-link-consume", "ingress", authorization.SubjectServiceAccount
	op := identity.FeatureOperation{Owner: "identity/magiclink", OperationID: b.OperationID, SchemaID: b.SchemaID, SchemaVersion: 1, RecordRequirement: identity.FeatureRecordOmitted, SubjectRequirement: identity.FeatureSubjectAnonymousFlow}
	clock := fixtureIssueClock(spec.IssuedAt)
	executor := &issueExecutor{execute: func(_ context.Context, r session.IssueRequest) (session.IssueExecution, error) {
		command, record, ok := r.MagicLinkCommand()
		if !ok {
			t.Fatal("native magic-link command missing")
		}
		f, _ := command.Feature()
		return session.IssueExecution{Receipt: identity.CommandResult{Binding: f.Binding, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "audit", Feature: &identity.FeatureReceipt{Operation: op}}, Session: record}, nil
	}}
	lookup, _ := session.NewDigestKey(1, make([]byte, 32))
	cookie, _ := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-session", SameSite: http.SameSiteStrictMode})
	csrf, _ := session.NewCSRFKey(1, make([]byte, 32))
	issuer, err := session.NewMagicLinkSessionIssuerWithCSRF(executor, session.IssuerConfig{Clock: clock, MaximumDuration: time.Second, LookupKey: lookup, TokenSize: 32, Cookie: cookie}, csrf)
	if err != nil {
		t.Fatal(err)
	}
	metadata, err := session.NewMagicLinkAuthentication(meta)
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := issuer.PrepareMagicLink(b, spec, metadata)
	if err != nil {
		t.Fatal(err)
	}
	command, err := identity.NewFeaturePreAuthCommand(identity.FeatureCommandSpec{Binding: b, Operation: op}, auth.NewBearerCredential(base64.RawURLEncoding.EncodeToString(make([]byte, 32))))
	if err != nil {
		t.Fatal(err)
	}
	bound, err := issuer.BindMagicLink(prepared, command)
	if err != nil {
		t.Fatal(err)
	}
	return clockIssuance{issuer: issuer, bound: bound, executor: executor, clock: clock}
}

// emailVerificationClockIssuance binds an email-verification sign-in, which
// stamps its session on the issuer's application clock.
func emailVerificationClockIssuance(t *testing.T) clockIssuance {
	t.Helper()
	spec, provenance := magicLinkSession(t)
	spec.Lookup, spec.Version = session.TokenDigest{}, 1
	vector, _ := spec.Authority.Bindings()
	vector.Session.Version = 1
	spec.Authority, _ = session.NewAuthoritySnapshot(vector)
	binding := issueBinding(spec)
	binding.CommandID = provenance.CommandID
	binding.OperationID, binding.SchemaID = "identity.email.verification-signin", "email-verification-signin"
	parent, _ := identity.NewCommandID()
	binding.RecordID = string(parent)
	binding.ActorID, binding.ActorKind = "confirmation-ingress", authorization.SubjectServiceAccount
	operation := identity.FeatureOperation{Owner: "identity/email", OperationID: binding.OperationID, SchemaID: binding.SchemaID, SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	clock := &mutableIssueClock{now: spec.IssuedAt}
	executor := &issueExecutor{execute: func(_ context.Context, request session.IssueRequest) (session.IssueExecution, error) {
		_, record, ok := request.EmailVerificationCommand()
		if !ok {
			t.Fatal("original verification signin custody missing")
		}
		return session.IssueExecution{Receipt: identity.CommandResult{Binding: binding, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "protected-audit", Feature: &identity.FeatureReceipt{Operation: operation, AfterVersion: 1}}, Session: record}, nil
	}}
	lookup, _ := session.NewDigestKey(1, make([]byte, 32))
	csrf, _ := session.NewCSRFKey(1, make([]byte, 32))
	cookie, _ := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-session", SameSite: http.SameSiteStrictMode})
	issuer, err := session.NewEmailVerificationSessionIssuerWithCSRF(executor, session.IssuerConfig{Clock: clock, MaximumDuration: time.Second, LookupKey: lookup, TokenSize: 32, Cookie: cookie}, csrf)
	if err != nil {
		t.Fatal(err)
	}
	metadata, err := session.NewMagicLinkAuthentication(provenance)
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := issuer.PrepareEmailVerification(binding, spec, metadata)
	if err != nil {
		t.Fatal(err)
	}
	command, err := identity.NewFeaturePreAuthCommand(identity.FeatureCommandSpec{Binding: binding, Operation: operation}, auth.NewBearerCredential(base64.RawURLEncoding.EncodeToString(make([]byte, 32))))
	if err != nil {
		t.Fatal(err)
	}
	bound, err := issuer.BindEmailVerification(prepared, command)
	if err != nil {
		t.Fatal(err)
	}
	return clockIssuance{issuer: issuer, bound: bound, executor: executor, clock: clock}
}

func anonymousClockIssuance(t *testing.T) clockIssuance {
	t.Helper()
	issuer, prepared, command, executor, clock := anonymousIssuerFixture(t)
	bound, err := issuer.BindAnonymous(prepared, command)
	if err != nil {
		t.Fatal(err)
	}
	return clockIssuance{issuer: issuer, bound: bound, executor: executor, clock: clock}
}

func oauthClockIssuance(t *testing.T) clockIssuance {
	t.Helper()
	issuer, prepared, command, executor, clock := oauthIssuerFixture(t, false)
	bound, err := issuer.BindOAuth(prepared, command)
	if err != nil {
		t.Fatal(err)
	}
	return clockIssuance{issuer: issuer, bound: bound, executor: executor, clock: clock}
}

func oneTapClockIssuance(t *testing.T) clockIssuance {
	t.Helper()
	issuer, prepared, command, executor, clock := oneTapIssuerFixture(t, false)
	bound, err := issuer.BindOneTap(prepared, command)
	if err != nil {
		t.Fatal(err)
	}
	return clockIssuance{issuer: issuer, bound: bound, executor: executor, clock: clock}
}

func passkeyClockIssuance(t *testing.T) clockIssuance {
	t.Helper()
	issuer, prepared, command, executor, clock := passkeyIssuerFixture(t)
	bound, err := issuer.BindPasskey(prepared, command)
	if err != nil {
		t.Fatal(err)
	}
	return clockIssuance{issuer: issuer, bound: bound, executor: executor, clock: clock}
}

func enterpriseSSOClockIssuance(t *testing.T) clockIssuance {
	t.Helper()
	issuer, prepared, command, executor, clock := ssoOIDCIssuerFixture(t, false)
	bound, err := issuer.BindSSOOIDC(prepared, command)
	if err != nil {
		t.Fatal(err)
	}
	return clockIssuance{issuer: issuer, bound: bound, executor: executor, clock: clock}
}

func passwordClockIssuance(t *testing.T) clockIssuance {
	t.Helper()
	issuer, prepared, command, executor, clock, _ := passwordIssuerFixture(t, false)
	bound, err := issuer.BindPassword(prepared, command)
	if err != nil {
		t.Fatal(err)
	}
	return clockIssuance{issuer: issuer, bound: bound, executor: executor, clock: clock}
}

// issueWithClockBehindStamp commits the original session and then sets the
// issuer's clock behind its IssuedAt, as a host clock trailing the stamp.
func issueWithClockBehindStamp(t *testing.T, c clockIssuance, behind time.Duration) (session.IssueResult, error) {
	t.Helper()
	execute := c.executor.execute
	c.executor.execute = func(ctx context.Context, r session.IssueRequest) (session.IssueExecution, error) {
		e, err := execute(ctx, r)
		if err == nil {
			spec, bindErr := e.Session.Bindings()
			if bindErr != nil {
				t.Fatal(bindErr)
			}
			c.clock.now = spec.IssuedAt.Add(-behind)
		}
		return e, err
	}
	return c.issuer.Issue(context.Background(), c.bound)
}

// otpClockIssuance binds an OTP sign-in issuance whose executor commits the
// original session.
func otpClockIssuance(t *testing.T) clockIssuance {
	t.Helper()
	issuer, prepared, command, executor, clock := otpIssuerFixture(t, true, true)
	bound, err := issuer.BindOTP(prepared, command)
	if err != nil {
		t.Fatal(err)
	}
	return clockIssuance{issuer: issuer, bound: bound, executor: executor, clock: clock}
}

// OTP, magic-link, anonymous and OAuth code-flow services stamp the session
// on database time before Prepare, which may lead the issuer's application
// clock. Prepared and issued within identity.MaximumStampLead behind the
// stamp, the session is delivered; beyond that lead issuance refuses before
// anything commits.
func TestDatabaseStampedIssuersJudgeTheStampThroughTheBoundedLead(t *testing.T) {
	for _, method := range []struct {
		name  string
		build func(*testing.T) clockIssuance
	}{
		{"OTP", otpClockIssuance},
		{"magic-link", magicLinkClockIssuance},
		{"anonymous", anonymousClockIssuance},
		{"OAuth code", oauthClockIssuance},
	} {
		t.Run(method.name+"/prepared and issued 100ms behind", func(t *testing.T) {
			withFixtureClockBehind(t, 100*time.Millisecond)
			c := method.build(t)
			got, err := c.issuer.Issue(context.Background(), c.bound)
			if err != nil || got.CommitOutcome != identity.CommitOutcomeCommitted {
				t.Fatal("session stamped 100ms ahead of the issuer clock was not delivered", got.CommitOutcome, err)
			}
			if token, err := got.Token.Reveal(); err != nil || token == "" {
				t.Fatal("committed session delivered no token", err)
			}
		})
		t.Run(method.name+"/issued beyond the lead", func(t *testing.T) {
			c := method.build(t)
			executed := false
			execute := c.executor.execute
			c.executor.execute = func(ctx context.Context, r session.IssueRequest) (session.IssueExecution, error) {
				executed = true
				return execute(ctx, r)
			}
			spec, ok := c.bound.Session()
			if !ok {
				t.Fatal("bound session unavailable")
			}
			stamped, err := spec.Bindings()
			if err != nil {
				t.Fatal(err)
			}
			c.clock.now = stamped.IssuedAt.Add(-identity.MaximumStampLead - time.Nanosecond)
			got, err := c.issuer.Issue(context.Background(), c.bound)
			if !errors.Is(err, session.ErrInvalidIssuance) || executed || got.CommitOutcome == identity.CommitOutcomeCommitted {
				t.Fatal("stamp beyond the maximum lead reached execution", got.CommitOutcome, executed, err)
			}
			requireNoIssuedToken(t, got)
		})
	}
}

// Password, passkey, enterprise SSO, One Tap and email-verification issuance
// stamp the session on the issuer's own clock, so a clock behind the stamp is
// a clock that went backwards: it keeps the exact not-before check and
// withholds delivery. Each fixture delivers when the clock does not move, so a
// refusal here comes from the clock alone.
func TestSameClockIssuersKeepTheExactNotBeforeCheck(t *testing.T) {
	for _, method := range []struct {
		name  string
		build func(*testing.T) clockIssuance
	}{
		{"password", passwordClockIssuance},
		{"passkey", passkeyClockIssuance},
		{"enterprise SSO", enterpriseSSOClockIssuance},
		{"One Tap", oneTapClockIssuance},
		{"email verification", emailVerificationClockIssuance},
	} {
		t.Run(method.name+"/clock unchanged", func(t *testing.T) {
			got, err := issueWithClockBehindStamp(t, method.build(t), 0)
			if err != nil || got.CommitOutcome != identity.CommitOutcomeCommitted {
				t.Fatal("same-clock session withheld with the clock at its stamp", got.CommitOutcome, err)
			}
			if token, err := got.Token.Reveal(); err != nil || token == "" {
				t.Fatal("committed session delivered no token", err)
			}
		})
		t.Run(method.name+"/clock behind the stamp", func(t *testing.T) {
			got, err := issueWithClockBehindStamp(t, method.build(t), 100*time.Millisecond)
			if err == nil || got.CommitOutcome != identity.CommitOutcomeCommitted {
				t.Fatal("same-clock session delivered behind its stamp", got.CommitOutcome, err)
			}
			requireNoIssuedToken(t, got)
		})
	}
}
