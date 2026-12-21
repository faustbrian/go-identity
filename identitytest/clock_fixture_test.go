package identitytest_test

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	authorization "github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock/clocktest"
	"github.com/faustbrian/go-clock/manual"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

func TestClockFixtureExactAdvancement(t *testing.T) {
	start := time.Date(2026, 12, 21, 12, 0, 0, 123, time.UTC)
	c, err := identitytest.NewClockFixture(t, start)
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Now(); !got.Equal(start) {
		t.Fatalf("initial time = %v, want %v", got, start)
	}
	timer, err := c.NewTimer(time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer timer.Stop()
	clocktest.Advance(t, c, time.Minute-time.Nanosecond)
	select {
	case <-timer.C():
		t.Fatal("timer fired before its exact deadline")
	default:
	}
	clocktest.Advance(t, c, time.Nanosecond)
	select {
	case got := <-timer.C():
		if want := start.Add(time.Minute); !got.Equal(want) || !c.Now().Equal(want) {
			t.Fatalf("deadline = %v, now = %v, want %v", got, c.Now(), want)
		}
	default:
		t.Fatal("timer did not fire at its deadline")
	}
}

func TestClockFixtureRejectsMissingOwner(t *testing.T) {
	var typedNil *testing.T
	for _, owner := range []testing.TB{nil, typedNil} {
		c, err := identitytest.NewClockFixture(owner, time.Time{})
		var invalid identity.InvalidInputError
		if c != nil || !errors.As(err, &invalid) || invalid.Field != "owner" {
			t.Fatalf("missing owner = %v, %v", c, err)
		}
	}
}

func TestClockFixtureCleanupAndCancellation(t *testing.T) {
	var owned *manual.Clock
	synctest.Test(t, func(t *testing.T) {
		var err error
		owned, err = identitytest.NewClockFixture(t, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- owned.Sleep(ctx, time.Hour) }()
		synctest.Wait()
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled sleep = %v", err)
		}
		if got := owned.Snapshot().Active; got != 0 {
			t.Fatalf("cancellation left %d active events", got)
		}
		if _, err := owned.NewTimer(time.Hour); err != nil {
			t.Fatal(err)
		}
	})
	if state := owned.Snapshot(); !state.Closed || state.Active != 0 {
		t.Fatalf("owner cleanup left state = %+v", state)
	}
	if _, err := owned.NewTimer(time.Second); !errors.Is(err, manual.ErrClosed) {
		t.Fatalf("timer after owner cleanup = %v", err)
	}
}

func TestClockFixtureParallelOwnership(t *testing.T) {
	for index := range 8 {
		t.Run(string(rune('a'+index)), func(t *testing.T) {
			t.Parallel()
			start := time.Date(2026, 12, 21, 12, 0, index, 0, time.UTC)
			first, err := identitytest.NewClockFixture(t, start)
			if err != nil {
				t.Fatal(err)
			}
			second, err := identitytest.NewClockFixture(t, start)
			if err != nil {
				t.Fatal(err)
			}
			clocktest.Advance(t, first, time.Duration(index+1)*time.Second)
			if !first.Now().Equal(start.Add(time.Duration(index+1)*time.Second)) || !second.Now().Equal(start) {
				t.Fatal("advancement crossed fixture ownership")
			}
			if err := first.Close(); err != nil {
				t.Fatal(err)
			}
			clocktest.Advance(t, second, time.Minute)
			if !second.Now().Equal(start.Add(time.Minute)) {
				t.Fatal("closing a fixture changed its independent peer")
			}
		})
	}
}

func TestClockFixtureIdentityQuerySamplesAdvancedTime(t *testing.T) {
	start := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	c, err := identitytest.NewClockFixture(t, start)
	if err != nil {
		t.Fatal(err)
	}
	policy := &clockFixturePolicy{expires: start.Add(time.Minute)}
	repository := &clockFixtureRepository{}
	service, err := identity.NewUserQueryService(repository, policy,
		func(_ context.Context, input identity.RedactionPolicyInput) (identity.RedactionPolicyDecision, error) {
			return identity.RedactionPolicyDecision{VisibleFields: input.Fields, PolicyID: "fixture-clock", PolicyVersion: 1, Reason: "visible"}, nil
		}, identity.UserQueryConfig{
			Clock: c, MaximumDuration: time.Second, PolicyID: "fixture-clock", PolicyVersion: 1,
			RedactionReasons:        []identity.PolicyReason{"visible"},
			ValidateCanonicalUserID: func(context.Context, identity.UserID) error { return nil },
		})
	if err != nil {
		t.Fatal(err)
	}
	request := identity.UserGetRequest{TenantID: "fixture-tenant", UserID: "fixture-user", Context: authorization.DecisionContext{
		PolicyRevision: 1,
		Request: authorization.Request{
			Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: "fixture-actor"},
			Action:  "identity.user.get", Tenant: "fixture-tenant",
			Resource: authorization.Resource{Type: "identity.user", ID: "fixture-user"},
		},
	}}
	for _, elapsed := range []time.Duration{0, time.Minute} {
		clocktest.Advance(t, c, elapsed)
		got, err := service.UserGet(t.Context(), request)
		if elapsed == 0 {
			if err != nil || got.User.ID != request.UserID || got.User.TenantID != request.TenantID || repository.reads != 1 {
				t.Fatalf("query before expiry = %+v, %v", got, err)
			}
		} else {
			var forbidden identity.ForbiddenError
			if !errors.As(err, &forbidden) || got != (identity.UserGetResult{}) || repository.reads != 1 {
				t.Fatalf("expired policy reached storage or changed denial: %v", err)
			}
		}
		if !policy.sample.Equal(start.Add(elapsed)) {
			t.Fatalf("policy sampled %v, want %v", policy.sample, start.Add(elapsed))
		}
	}
}

type clockFixturePolicy struct{ sample, expires time.Time }

func (p *clockFixturePolicy) Decide(_ context.Context, input authorization.DecisionContext) (authorization.Decision, error) {
	p.sample = input.Request.Environment.Time
	if p.sample.Before(p.expires) {
		return authorization.Decision{Outcome: authorization.Allow, Revision: 1}, nil
	}
	return authorization.Decision{Outcome: authorization.Deny, Revision: 1}, nil
}

type clockFixtureRepository struct{ reads int }

func (r *clockFixtureRepository) Get(_ context.Context, query identity.GetUserQuery) (identity.User, error) {
	r.reads++
	return identity.User{ID: query.UserID, TenantID: query.TenantID, Status: identity.StatusActive, Version: 1}, nil
}
