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
	clock := &mutableIssueClock{now: spec.IssuedAt}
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

// Magic-link, anonymous and OAuth commits stamp the session on database
// time, which may lead the issuer's application clock. Within
// identity.MaximumStampLead the committed session is delivered; beyond it
// delivery is withheld.
func TestDatabaseStampedIssuersJudgeTheStampThroughTheBoundedLead(t *testing.T) {
	for _, method := range []struct {
		name  string
		build func(*testing.T) clockIssuance
	}{
		{"magic-link", magicLinkClockIssuance},
		{"anonymous", anonymousClockIssuance},
		{"OAuth", oauthClockIssuance},
	} {
		t.Run(method.name+"/within the lead", func(t *testing.T) {
			got, err := issueWithClockBehindStamp(t, method.build(t), 100*time.Millisecond)
			if err != nil || got.CommitOutcome != identity.CommitOutcomeCommitted {
				t.Fatal("committed session withheld 100ms behind its database stamp", got.CommitOutcome, err)
			}
			if token, err := got.Token.Reveal(); err != nil || token == "" {
				t.Fatal("committed session delivered no token", err)
			}
		})
		t.Run(method.name+"/beyond the lead", func(t *testing.T) {
			got, err := issueWithClockBehindStamp(t, method.build(t), identity.MaximumStampLead+time.Nanosecond)
			if !errors.Is(err, session.ErrInvalidIssuance) || got.CommitOutcome != identity.CommitOutcomeCommitted {
				t.Fatal("stamp beyond the maximum lead was not refused after commit", got.CommitOutcome, err)
			}
			requireNoIssuedToken(t, got)
		})
	}
}

// Password and One Tap issuance stamp the session on the issuer's own clock,
// so a clock behind the stamp is a clock that went backwards: it keeps the
// exact not-before check and withholds delivery.
func TestSameClockIssuersKeepTheExactNotBeforeCheck(t *testing.T) {
	for _, method := range []struct {
		name  string
		build func(*testing.T) clockIssuance
	}{
		{"password", passwordClockIssuance},
		{"One Tap", oneTapClockIssuance},
	} {
		t.Run(method.name, func(t *testing.T) {
			got, err := issueWithClockBehindStamp(t, method.build(t), 100*time.Millisecond)
			if err == nil || got.CommitOutcome != identity.CommitOutcomeCommitted {
				t.Fatal("same-clock session delivered behind its stamp", got.CommitOutcome, err)
			}
			requireNoIssuedToken(t, got)
		})
	}
}
