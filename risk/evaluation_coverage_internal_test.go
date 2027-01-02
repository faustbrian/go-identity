package risk

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
)

// jumpingClock reads base for its first calls reads, then base plus jump.
func jumpingClock(base time.Time, reads int, jump time.Duration) func() time.Time {
	calls := 0
	return func() time.Time {
		calls++
		if calls > reads {
			return base.Add(jump)
		}
		return base
	}
}

// retained reports the counter outcome a result kept, or -1 for none.
func retained(r EvaluateResult) int {
	if r.counter == nil {
		return -1
	}
	return int(r.counter.Outcome)
}

func committedCounterStore() CounterStore {
	return counterStoreFunc(func(_ context.Context, c CounterCommand) (CounterResult, error) {
		return NewCounterResult(c, CounterCommitted, snapshotFor(c, 1))
	})
}

// A source version outside the scope alphabet is refused at construction,
// and a nil evaluation error unwraps to nothing.
func TestEvaluatorConstructionAndNilErrorUnwrap(t *testing.T) {
	cfg := evaluatorConfig(t)
	cfg.Sources[0].Version = "bad version"
	if _, err := NewEvaluator(cfg); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatal("a source version with a space was accepted", err)
	}
	if (*EvaluateError)(nil).Unwrap() != nil {
		t.Fatal("a nil evaluation error unwrapped to a cause")
	}
}

// An evaluator without counters refuses a counted subject, and one without a
// decision audit refuses attribution.
func TestEvaluatorRefusesSubjectAndAttributionItCannotHonour(t *testing.T) {
	e, err := NewEvaluator(evaluatorConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	counted := EvaluateRequest{Context: testContext(), Phase: NonIssuing, Subject: counterSubject()}
	if got, err := e.Evaluate(context.Background(), counted); got.Decision != (Decision{}) || retained(got) != -1 || !errors.Is(err, ErrInvalidCounterCommand) {
		t.Fatal("a counted subject was evaluated without counters", err)
	}
	attributed := EvaluateRequest{Context: testContext(), Phase: NonIssuing, Attribution: &DecisionAttribution{}}
	if got, err := e.Evaluate(context.Background(), attributed); got.Decision != (Decision{}) || retained(got) != -1 || !errors.Is(err, ErrInvalidContext) {
		t.Fatal("attribution was evaluated without a decision audit", err)
	}
}

// Each stage re-checks the evaluation deadline against the clock: after the
// decision audit is prepared, after a counter mutation before credentials or
// before return, after the independent factor, and before the decision.
func TestEvaluatorRechecksTheDeadlineAfterEachStage(t *testing.T) {
	// A deadline after a counter mutation keeps its committed outcome; every
	// other stage retains none.
	rows := []struct {
		name    string
		counter int
		build   func(*testing.T, *time.Time) (EvaluatorConfig, EvaluateRequest, int)
	}{
		{"after decision audit", -1, func(t *testing.T, now *time.Time) (EvaluatorConfig, EvaluateRequest, int) {
			cfg := auditedConfig(t, now, decisionSink(func(_ context.Context, r audit.Record) (audit.AppendResult, error) {
				return audit.AppendResult{RecordID: r.ID(), Status: audit.AppendAccepted}, nil
			}))
			return cfg, auditRequest(t), 1
		}},
		{"after counter before credentials", int(CounterCommitted), func(t *testing.T, now *time.Time) (EvaluatorConfig, EvaluateRequest, int) {
			// Read 1 starts; read 2 follows the counter, before any source.
			return countedConfig(t, now, committedCounterStore()), countedRequest("identity.password.signin"), 1
		}},
		{"after counter before return", int(CounterCommitted), func(t *testing.T, now *time.Time) (EvaluatorConfig, EvaluateRequest, int) {
			// Read 1 starts and each source reads once; the next read follows
			// the counter, which runs after the sources for a read.
			cfg := countedConfig(t, now, committedCounterStore())
			return cfg, countedRequest("identity.profile.get"), 1 + len(cfg.Sources)
		}},
		{"after independent factor", -1, func(t *testing.T, now *time.Time) (EvaluatorConfig, EvaluateRequest, int) {
			cfg := evaluatorConfig(t)
			cfg.IndependentFactor = func(context.Context, Context) (bool, error) { return true, nil }
			c := testContext()
			c.Operation = "identity.profile.get"
			return cfg, EvaluateRequest{Context: c, Phase: NonIssuing}, 1
		}},
		{"before the decision", -1, func(t *testing.T, _ *time.Time) (EvaluatorConfig, EvaluateRequest, int) {
			return evaluatorConfig(t), EvaluateRequest{Context: testContext(), Phase: NonIssuing}, -1
		}},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			now := testContext().Now
			cfg, request, reads := row.build(t, &now)
			if reads < 0 {
				// The last read, after every source, is the one that jumps.
				reads = 1 + len(cfg.Sources)
			}
			cfg.Clock = jumpingClock(now, reads, cfg.Timeout)
			e, err := NewEvaluator(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := e.Evaluate(context.Background(), request); got.Decision != (Decision{}) || retained(got) != row.counter || !errors.Is(err, context.DeadlineExceeded) {
				t.Fatal("the stage did not re-check the deadline", retained(got), err)
			}
		})
	}
}

// Cancellation during a counter mutation, the independent factor or a source
// read is returned as the caller's cause, never as a decision.
func TestEvaluatorReturnsCancellationFromEachStage(t *testing.T) {
	// A counter cancelled mid-mutation keeps an unknown outcome; every other
	// stage retains none.
	rows := []struct {
		name    string
		counter int
		build   func(*testing.T, *time.Time, context.CancelFunc) (EvaluatorConfig, EvaluateRequest)
	}{
		{"counter before credentials", int(CounterUnknown), func(t *testing.T, now *time.Time, cancel context.CancelFunc) (EvaluatorConfig, EvaluateRequest) {
			return countedConfig(t, now, counterStoreFunc(func(ctx context.Context, c CounterCommand) (CounterResult, error) {
				cancel()
				return CounterResult{}, ctx.Err()
			})), countedRequest("identity.password.signin")
		}},
		{"counter before return", int(CounterUnknown), func(t *testing.T, now *time.Time, cancel context.CancelFunc) (EvaluatorConfig, EvaluateRequest) {
			return countedConfig(t, now, counterStoreFunc(func(ctx context.Context, c CounterCommand) (CounterResult, error) {
				cancel()
				return CounterResult{}, ctx.Err()
			})), countedRequest("identity.profile.get")
		}},
		{"independent factor", -1, func(t *testing.T, _ *time.Time, cancel context.CancelFunc) (EvaluatorConfig, EvaluateRequest) {
			cfg := evaluatorConfig(t)
			cfg.IndependentFactor = func(context.Context, Context) (bool, error) {
				cancel()
				return true, nil
			}
			c := testContext()
			c.Operation = "identity.profile.get"
			return cfg, EvaluateRequest{Context: c, Phase: NonIssuing}
		}},
		{"first source", -1, func(t *testing.T, _ *time.Time, cancel context.CancelFunc) (EvaluatorConfig, EvaluateRequest) {
			cfg := evaluatorConfig(t)
			read := cfg.Sources[0].Read
			cfg.Sources[0].Read = func(ctx context.Context, c Context) (Signal, error) {
				s, err := read(ctx, c)
				cancel()
				return s, err
			}
			return cfg, EvaluateRequest{Context: testContext(), Phase: NonIssuing}
		}},
		{"last source", -1, func(t *testing.T, _ *time.Time, cancel context.CancelFunc) (EvaluatorConfig, EvaluateRequest) {
			cfg := evaluatorConfig(t)
			last := len(cfg.Sources) - 1
			read := cfg.Sources[last].Read
			cfg.Sources[last].Read = func(ctx context.Context, c Context) (Signal, error) {
				s, err := read(ctx, c)
				cancel()
				return s, err
			}
			return cfg, EvaluateRequest{Context: testContext(), Phase: NonIssuing}
		}},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			now := testContext().Now
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			cfg, request := row.build(t, &now, cancel)
			e, err := NewEvaluator(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := e.Evaluate(ctx, request); got.Decision != (Decision{}) || retained(got) != row.counter || !errors.Is(err, context.Canceled) {
				t.Fatal("cancellation was not the returned cause", retained(got), err)
			}
		})
	}
}

// A counter whose clock passes the command's evidence lifetime between
// preparing and mutating refuses the mutation, before credentials and before
// return alike.
// The refused mutation leaves an empty counter evaluation, with no outcome.
func TestEvaluatorReturnsARefusedCounterMutation(t *testing.T) {
	for _, action := range []Action{"identity.password.signin", "identity.profile.get"} {
		t.Run(string(action), func(t *testing.T) {
			now := testContext().Now
			cfg := countedConfig(t, &now, committedCounterStore())
			key, err := NewCounterDigestKey(7, []byte("11111111111111111111111111111111"))
			if err != nil {
				t.Fatal(err)
			}
			late, err := NewCounterCoordinator(CounterCoordinatorConfig{Policy: cfg.Policy, Store: committedCounterStore(), Clock: jumpingClock(now, 1, time.Hour), Timeout: time.Second, Keys: []CounterDigestKey{key}})
			if err != nil {
				t.Fatal(err)
			}
			cfg.Counters = &late
			e, err := NewEvaluator(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := e.Evaluate(context.Background(), countedRequest(action)); got.Decision != (Decision{}) || retained(got) != 0 || !errors.Is(err, ErrInvalidCounterCommand) {
				t.Fatal("a mutation past the evidence lifetime was evaluated", err)
			}
		})
	}
}

// A preflight-only operation still honours cancellation that arrives before
// its assessment.
func TestEvaluatorPreflightReturnsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg := evaluatorConfig(t)
	now := testContext().Now
	cfg.Clock = func() time.Time {
		cancel()
		return now
	}
	e, err := NewEvaluator(cfg)
	if err != nil {
		t.Fatal(err)
	}
	c := testContext()
	c.Operation = ssoDiscoveryAction
	if got, err := e.Evaluate(ctx, EvaluateRequest{Context: c, Phase: NonIssuing}); got.Decision != (Decision{}) || retained(got) != -1 || !errors.Is(err, context.Canceled) {
		t.Fatal("a cancelled preflight assessment was decided", err)
	}
}
