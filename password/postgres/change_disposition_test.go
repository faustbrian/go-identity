package passwordpostgres

import (
	"context"
	"errors"
	"testing"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

// The request selects its disposition; trusted startup policy is only a
// minimum. A weaker selection is a policy denial, never a silent upgrade.
func TestPasswordChangeRequestedDispositionHonorsStartupMinimum(t *testing.T) {
	preserve, other, all := sessionpg.PasswordChangePreserveSessions, sessionpg.PasswordChangeRevokeOtherSessions, sessionpg.PasswordChangeRevokeAllSessions
	for _, c := range []struct {
		minimum, requested sessionpg.PasswordChangeSessionDisposition
		allowed            bool
	}{
		{preserve, preserve, true}, {preserve, other, true}, {preserve, all, true},
		{other, preserve, false}, {other, other, true}, {other, all, true},
		{all, preserve, false}, {all, other, false}, {all, all, true},
	} {
		got, err := passwordChangeRequestedDisposition(c.minimum, c.requested)
		if c.allowed && (err != nil || got != c.requested) {
			t.Fatal("permitted disposition changed or denied", c.minimum, c.requested, err)
		}
		var denied identity.ForbiddenError
		if !c.allowed && !errors.As(err, &denied) {
			t.Fatal("weaker disposition admitted or misclassified", c.minimum, c.requested, err)
		}
	}
	for _, invalid := range []sessionpg.PasswordChangeSessionDisposition{0, 4, 255} {
		if _, err := passwordChangeRequestedDisposition(preserve, invalid); err == nil {
			t.Fatal("unknown disposition admitted", invalid)
		}
	}
}

func TestPasswordChangePortableRevokePolicyMapsExactly(t *testing.T) {
	for policy, want := range map[session.RevokePolicy]sessionpg.PasswordChangeSessionDisposition{
		session.NewPreserveSessionsPolicy(): sessionpg.PasswordChangePreserveSessions,
		session.NewRevokeOtherPolicy():      sessionpg.PasswordChangeRevokeOtherSessions,
		session.NewRevokeAllPolicy():        sessionpg.PasswordChangeRevokeAllSessions,
	} {
		if got, err := passwordChangeDisposition(policy); err != nil || got != want {
			t.Fatal("portable policy mapping changed", want, got, err)
		}
	}
	if _, err := passwordChangeDisposition(session.RevokePolicy{}); err == nil {
		t.Fatal("zero portable policy mapped to a disposition")
	}
}

// The portable result carries the catalog's revocation observation and the
// applied disposition only for an error-free known commit.
func TestPortableChangeResultProjectsOriginalRevocation(t *testing.T) {
	const id = identity.CommandID("AQEBAQEBAQEBAQEBAQEBAQ")
	committed := PasswordChangeResult{CommandID: id, Outcome: identity.CommitOutcomeCommitted, CredentialVersion: 3, AuthorityInvalidated: true, AuthorityVersion: 7, SessionDisposition: sessionpg.PasswordChangeRevokeOtherSessions}
	out, err := portableChangeResult(committed, nil)
	spec, specErr := out.SessionRevocation.Bindings()
	if err != nil || specErr != nil || spec != (session.RevocationResultSpec{CommandID: id, Outcome: identity.CommitOutcomeCommitted, Status: identity.RevocationCompleted, AuthorityVersion: 7}) || out.SessionDisposition != session.NewRevokeOtherPolicy() || out.CredentialVersion != 3 {
		t.Fatal("committed revocation observation lost", err, specErr, spec)
	}
	for _, broken := range []func(*PasswordChangeResult){
		func(r *PasswordChangeResult) { r.AuthorityVersion = 0 },
		func(r *PasswordChangeResult) { r.SessionDisposition = 0 },
	} {
		r := committed
		broken(&r)
		if out, err := portableChangeResult(r, nil); err == nil || out.CredentialVersion != 0 || out.SessionDisposition != (session.RevokePolicy{}) {
			t.Fatal("incomplete commit reported as usable success")
		}
	}
	unknown, err := portableChangeResult(PasswordChangeResult{CommandID: id, Outcome: identity.CommitOutcomeUnknown}, nil)
	if spec, e := unknown.SessionRevocation.Bindings(); err != nil || e != nil || spec.Status != identity.RevocationUnknown || spec.AuthorityVersion != 0 || unknown.SessionDisposition != (session.RevokePolicy{}) {
		t.Fatal("unknown outcome lost its unknown revocation observation")
	}
	errored, err := portableChangeResult(PasswordChangeResult{CommandID: id, Outcome: identity.CommitOutcomeNotCommitted}, identity.UnavailableError{})
	if _, e := errored.SessionRevocation.Bindings(); err == nil || e == nil || errored.CommandID != id {
		t.Fatal("errored observation carried a revocation or lost its command")
	}
	denied, err := portableChangeResult(PasswordChangeResult{}, identity.ForbiddenError{})
	if _, e := denied.SessionRevocation.Bindings(); err == nil || e == nil {
		t.Fatal("pre-command denial fabricated a revocation observation")
	}
}

func TestPasswordProofDenialKeepsOnlyStableProofFailures(t *testing.T) {
	for _, err := range []error{auth.ErrInvalidProof, auth.ErrExpiredProof, auth.ErrProofAudienceMismatch, auth.ErrProofPurposeMismatch} {
		if !passwordProofDenial(err) {
			t.Fatal("stable proof failure not a denial", err)
		}
	}
	for _, err := range []error{auth.NewFailure(auth.FailureUnavailable), auth.ErrInvalidConfiguration, context.DeadlineExceeded, context.Canceled, errors.New("private")} {
		if passwordProofDenial(err) {
			t.Fatal("dependency failure reported as proof denial", err)
		}
	}
}

func TestPortableChangeResultReportsInvalidRevocation(t *testing.T) {
	// A non-canonical command cannot form the revocation observation.
	out, err := portableChangeResult(PasswordChangeResult{CommandID: "not-canonical", Outcome: identity.CommitOutcomeCommitted, CredentialVersion: 3, AuthorityInvalidated: true, AuthorityVersion: 7, SessionDisposition: sessionpg.PasswordChangeRevokeAllSessions}, nil)
	if err == nil || out.CredentialVersion != 0 || out.AuthorityInvalidated || out.SessionDisposition != (session.RevokePolicy{}) {
		t.Fatal("commit without its revocation observation returned as success")
	}
}

type decideFunc func(context.Context, authorization.DecisionContext) (authorization.Decision, error)

func (f decideFunc) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	return f(ctx, c)
}

// A failure to decide is not a policy Deny: only an explicit Deny or a foreign
// actor is a denial; outages and stale revisions are unavailable, in both the
// keyed decision and the shared authorize wrapper every other caller uses.
func TestDecideProofMethodSeparatesDenyFromOutage(t *testing.T) {
	const revision = 7
	b := identity.CommandBinding{TenantID: "tenant", UserID: "user", ActorID: "user", OperationID: "identity.password.change"}
	caller := authorization.DecisionContext{PolicyRevision: 1, Request: authorization.Request{Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: "user"}}}
	service := func(f decideFunc) *ReauthenticationService {
		s := &ReauthenticationService{}
		s.c.Coordinator.AdmissionPolicy = &kernel.CommandQueryPolicy{Authorization: f, PolicyVersion: revision}
		return s
	}
	target := ReauthenticationTarget{Purpose: "identity.password.verify", Action: "identity.password.change", Audience: "audience"}
	for name, c := range map[string]struct {
		decide  decideFunc
		allowed bool
		failed  bool
	}{
		"allow": {func(context.Context, authorization.DecisionContext) (authorization.Decision, error) {
			return authorization.Decision{Outcome: authorization.Allow, Revision: revision}, nil
		}, true, false},
		"deny": {func(context.Context, authorization.DecisionContext) (authorization.Decision, error) {
			return authorization.Decision{Outcome: authorization.Deny, Revision: revision}, nil
		}, false, false},
		"outage": {func(context.Context, authorization.DecisionContext) (authorization.Decision, error) {
			return authorization.Decision{}, authorization.ErrDecisionUnavailable
		}, false, true},
		"conflict": {func(context.Context, authorization.DecisionContext) (authorization.Decision, error) {
			return authorization.Decision{}, authorization.ErrRevisionConflict
		}, false, true},
		"panic": {func(context.Context, authorization.DecisionContext) (authorization.Decision, error) {
			return authorization.Decision{}, authorization.ErrPolicyPanic
		}, false, true},
		"stale": {func(context.Context, authorization.DecisionContext) (authorization.Decision, error) {
			return authorization.Decision{Outcome: authorization.Allow, Revision: revision - 1}, nil
		}, false, true},
	} {
		allowed, err := service(c.decide).decideProofMethod(t.Context(), caller, b, target, "password", "single-factor", 1)
		if allowed != c.allowed || (err != nil) != c.failed || c.failed && !errors.As(err, new(identity.UnavailableError)) {
			t.Fatal("decision misclassified", name, allowed, err)
		}
		// The shared wrapper keeps Deny forbidden and reports outages unavailable.
		shared := service(c.decide).authorizeProofMethod(t.Context(), caller, b, target, "password", "single-factor", 1)
		if c.allowed != (shared == nil) || !c.allowed && !c.failed && !errors.As(shared, new(identity.ForbiddenError)) || c.failed && !errors.As(shared, new(identity.UnavailableError)) {
			t.Fatal("shared authorize wrapper misclassified", name, shared)
		}
	}
	foreign := caller
	foreign.Request.Subject.ID = "other"
	if allowed, err := service(nil).decideProofMethod(t.Context(), foreign, b, target, "password", "single-factor", 1); allowed || err != nil {
		t.Fatal("foreign actor was not a plain denial", err)
	}
}
