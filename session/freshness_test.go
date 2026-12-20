package session_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/session"
)

func TestRequireFreshPreservesAuthenticationBoundary(t *testing.T) {
	service, request, clock, observed, _, _ := validationFixture(t)
	spec, _ := observed.Session.Bindings()
	policy, err := session.NewFreshnessPolicy(2 * time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	deadline := spec.Authentication.Proof.IssuedAt.Add(2 * time.Minute)
	clock.now = deadline.Add(-time.Nanosecond)
	observed.ReadStartedAt, observed.ValidUntil = clock.now, clock.now.Add(20*time.Second)
	fresh, err := service.RequireFresh(context.Background(), request, policy)
	if err != nil || !fresh.Authenticated {
		t.Fatal("fresh original authentication denied", err)
	}
	if fresh.Session != observed.Session {
		t.Fatal("freshness changed original session")
	}
	clock.now = deadline
	observed.ReadStartedAt, observed.ValidUntil = clock.now, clock.now.Add(20*time.Second)
	denied, err := service.RequireFresh(context.Background(), request, policy)
	if !errors.Is(err, session.ErrFreshnessRequired) || denied.Authenticated || denied.Session != (session.Session{}) {
		t.Fatal("exact freshness deadline accepted", err)
	}
	ordinary, err := service.Get(context.Background(), request)
	if err != nil || !ordinary.Authenticated {
		t.Fatal("stale authentication lost ordinary session", err)
	}
}

func TestRequireFreshUsesPrimaryAndFailsClosed(t *testing.T) {
	service, request, _, observed, _, _ := validationFixture(t)
	policy, _ := session.NewFreshnessPolicy(2 * time.Minute)
	if _, err := service.RequireFresh(context.Background(), request, policy); err != nil {
		t.Fatal(err)
	}
	observed.Active = false
	if result, err := service.RequireFresh(context.Background(), request, policy); !errors.Is(err, session.ErrUnauthenticated) || result.Authenticated {
		t.Fatal("revoked primary accepted", err)
	}
	if result, err := service.RequireFresh(context.Background(), request, session.FreshnessPolicy{}); !errors.Is(err, session.ErrInvalidPolicy) || result.Authenticated {
		t.Fatal("zero policy accepted", err)
	}
	for _, duration := range []time.Duration{0, -time.Nanosecond, 24*time.Hour + time.Nanosecond} {
		if _, err := session.NewFreshnessPolicy(duration); !errors.Is(err, session.ErrInvalidPolicy) {
			t.Fatal("invalid freshness bound accepted", duration)
		}
	}
}

func TestRequireFreshCannotRelaxRememberPolicy(t *testing.T) {
	service, request, clock, observed, _, _ := validationFixture(t)
	spec, _ := observed.Session.Bindings()
	stored, _ := spec.Remember.Bindings()
	stored.FreshFor = 15 * time.Minute
	var err error
	spec.Remember, err = session.NewRememberPolicy(stored)
	if err != nil {
		t.Fatal(err)
	}
	observed.Session, err = session.NewSession(spec)
	if err != nil {
		t.Fatal(err)
	}
	clock.now = spec.Authentication.Proof.IssuedAt.Add(stored.FreshFor)
	observed.ReadStartedAt, observed.ValidUntil = clock.now, clock.now.Add(20*time.Second)
	policy, _ := session.NewFreshnessPolicy(24 * time.Hour)
	result, err := service.RequireFresh(context.Background(), request, policy)
	if !errors.Is(err, session.ErrFreshnessRequired) || result.Authenticated {
		t.Fatal("operation policy relaxed original freshness", err)
	}
}

func TestRequireFreshUnavailableAndCancellation(t *testing.T) {
	_, request, clock, observed, config, _ := validationFixture(t)
	policy, _ := session.NewFreshnessPolicy(2 * time.Minute)
	reader := observedSession(func(context.Context, session.SessionLookup) (session.SessionObservation, error) {
		return *observed, errors.New("private store unavailable")
	})
	service, err := session.NewSessionService(reader, config)
	if err != nil {
		t.Fatal(err)
	}
	result, err := service.RequireFresh(context.Background(), request, policy)
	if !errors.Is(err, session.ErrUnavailable) || result.Authenticated {
		t.Fatal("outage admitted freshness", err)
	}
	reader = observedSession(func(context.Context, session.SessionLookup) (session.SessionObservation, error) {
		return *observed, nil
	})
	calls := 0
	config.Clock = validationClock(func() time.Time {
		calls++
		if calls == 3 {
			return clock.now.Add(30 * time.Second)
		}
		return clock.now
	})
	service, err = session.NewSessionService(reader, config)
	if err != nil {
		t.Fatal(err)
	}
	result, err = service.RequireFresh(context.Background(), request, policy)
	if !errors.Is(err, session.ErrUnauthenticated) || result.Authenticated {
		t.Fatal("expired original admission gained fresh authority", err)
	}
}
