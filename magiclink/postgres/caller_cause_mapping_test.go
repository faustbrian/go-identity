package magiclinkpostgres

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/magiclink"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/session"
)

// pendingTimerContext has passed its deadline by the wall clock while its
// timer has not fired, so Err is still nil: the window in which the driver
// can already have cancelled a statement at the deadline.
type pendingTimerContext struct {
	context.Context
	deadline time.Time
}

func (c pendingTimerContext) Deadline() (time.Time, bool) { return c.deadline, true }
func (pendingTimerContext) Err() error                    { return nil }

func TestFailureMappingReportsAPassedDeadline(t *testing.T) {
	driver := errors.New("canceling statement due to user request")
	expired := pendingTimerContext{Context: context.Background(), deadline: time.Now().Add(-time.Millisecond)}
	alive := pendingTimerContext{Context: context.Background(), deadline: time.Now().Add(time.Minute)}
	if err := failureCause(expired, driver); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("failureCause(failed, expired) = %v, want the deadline", err)
	}
	if err := failureCause(alive, driver); err != nil {
		t.Fatalf("failureCause(failed, time left) = %v, want nil", err)
	}
	// A call that succeeded keeps its result while the context is live.
	if err := failureCause(expired, nil); err != nil {
		t.Fatalf("failureCause(succeeded, expired) = %v, want nil", err)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := failureCause(cancelled, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("failureCause(succeeded, cancelled) = %v, want the cancellation", err)
	}
}

// A committed request is final: a caller context that ended after the commit
// leaves it accepted with no error. An uncommitted one reports the cause.
func TestFinishRequestKeepsACommittedRequest(t *testing.T) {
	expired := pendingTimerContext{Context: context.Background(), deadline: time.Now().Add(-time.Millisecond)}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	committed := magiclink.RequestResult{Outcome: identity.CommitOutcomeCommitted, Accepted: true}
	for _, ctx := range []context.Context{expired, cancelled} {
		if got, err := finishRequest(ctx, committed, nil); err != nil || got != committed {
			t.Fatalf("finishRequest(committed) = %+v, %v; want the committed result", got, err)
		}
	}
	unknown := magiclink.RequestResult{Outcome: identity.CommitOutcomeUnknown}
	got, err := finishRequest(expired, unknown, errors.New("canceling statement due to user request"))
	if !errors.Is(err, context.DeadlineExceeded) || got.Accepted {
		t.Fatalf("finishRequest(unknown) = %+v, %v; want the deadline", got, err)
	}
}

// A committed consume past the deadline keeps its outcome and reports the
// cause, but its single-delivery credentials and MFA proof are withheld.
func TestFinishConsumeWithholdsLateCredentials(t *testing.T) {
	expired := pendingTimerContext{Context: context.Background(), deadline: time.Now().Add(-time.Millisecond)}
	csrf, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	committed := magiclink.ConsumeResult{Outcome: identity.CommitOutcomeCommitted, CSRFToken: csrf, Challenge: magiclink.MFAChallengeResult{Method: "totp"}}
	committed.Session.CommitOutcome = identity.CommitOutcomeCommitted
	committed.Session.Cookie = http.Cookie{Name: "session", Value: "secret"}
	if committed.Session.Token, err = session.NewToken(32); err != nil {
		t.Fatal(err)
	}
	got, err := finishConsume(expired, committed, nil)
	if !errors.Is(err, context.DeadlineExceeded) || got.Outcome != identity.CommitOutcomeCommitted || got.Session.CommitOutcome != identity.CommitOutcomeCommitted {
		t.Fatalf("finishConsume(committed, expired) = %v, %v; want committed with the deadline", got.Outcome, err)
	}
	if got.Session.Token != (session.Token{}) || got.Session.Cookie.Value != "" || got.CSRFToken != (session.CSRFToken{}) || got.Challenge != (magiclink.MFAChallengeResult{}) {
		t.Fatal("finishConsume delivered credentials after the deadline")
	}
	alive := pendingTimerContext{Context: context.Background(), deadline: time.Now().Add(time.Minute)}
	if got, err := finishConsume(alive, committed, nil); err != nil || got.CSRFToken != csrf || got.Session.Cookie.Value != "secret" || got.Session.Token != committed.Session.Token {
		t.Fatalf("finishConsume(committed, live) = %v; want the credentials", err)
	}
}

// A committed CAPTCHA issuance is carried into use even when the caller's
// context ended; a failed one past the deadline is an outage.
func TestCaptchaIssueOutageKeepsACommittedIssuance(t *testing.T) {
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if captchaIssueOutage(cancelled, risk.CaptchaEvidenceResult{Outcome: risk.EvidenceCommitted}, nil) {
		t.Fatal("committed issuance treated as an outage")
	}
	expired := pendingTimerContext{Context: context.Background(), deadline: time.Now().Add(-time.Millisecond)}
	if !captchaIssueOutage(expired, risk.CaptchaEvidenceResult{}, errors.New("canceling statement due to user request")) {
		t.Fatal("failed issuance past the deadline not an outage")
	}
}
