package postgresfixture

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-postgres/v3/postgrestest"
)

func TestOpenRejectsInvalidOwnershipBeforeAcquiring(t *testing.T) {
	bounded, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	canceled, stop := context.WithCancel(bounded)
	stop()
	var typedNil *testing.T
	setup := func(context.Context, string) error { return nil }
	for _, test := range []struct {
		name  string
		owner testing.TB
		ctx   context.Context
		setup func(context.Context, string) error
		want  error
	}{
		{"missing owner", nil, bounded, setup, ErrOwner},
		{"typed nil owner", typedNil, bounded, setup, ErrOwner},
		{"missing context", t, nil, setup, ErrContext},
		{"unbounded context", t, context.Background(), setup, ErrContext},
		{"canceled context", t, canceled, setup, context.Canceled},
		{"missing migrations", t, bounded, nil, ErrSetup},
	} {
		t.Run(test.name, func(t *testing.T) {
			calls := 0
			got, err := open(test.owner, test.ctx, postgrestest.Config{Setup: test.setup}, func(context.Context, postgrestest.Config) (*postgrestest.Database, error) {
				calls++
				return nil, errors.New("must not acquire")
			})
			if got != nil || !errors.Is(err, test.want) || calls != 0 {
				t.Fatalf("invalid call admitted: result=%v, error=%v, acquisitions=%d", got, err, calls)
			}
			public, err := Open(test.owner, test.ctx, postgrestest.Config{Setup: test.setup})
			if public != nil || !errors.Is(err, test.want) {
				t.Fatalf("public entry point changed admission: %v", err)
			}
		})
	}
}

func TestOpenPreservesExplicitSetupAndSanitizesAcquisitionFailure(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	owner := &cleanupOwner{}
	setupCalls := 0
	_, err := open(owner, ctx, postgrestest.Config{Setup: func(context.Context, string) error {
		setupCalls++
		return nil
	}}, func(received context.Context, config postgrestest.Config) (*postgrestest.Database, error) {
		if received != ctx || config.CleanupTimeout != 30*time.Second {
			t.Fatal("changed startup context or missing owner cleanup bound")
		}
		if err := config.Setup(received, "synthetic private test connection"); err != nil {
			t.Fatal(err)
		}
		return nil, errors.New("native error containing private connection data")
	})
	if err != ErrOpen || setupCalls != 1 || len(owner.cleanups) != 0 {
		t.Fatalf("failed acquisition result=%v, setups=%d, cleanup registrations=%d", err, setupCalls, len(owner.cleanups))
	}
}

func TestCleanupUsesIndependentBoundAndReportsFailure(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	owner := &cleanupOwner{}
	calls := 0
	registerCleanup(owner, ctx, time.Second, func(cleanup context.Context) error {
		calls++
		if cleanup.Err() != nil {
			t.Fatal("owner cancellation prevented teardown")
		}
		deadline, ok := cleanup.Deadline()
		if !ok || time.Until(deadline) <= 0 || time.Until(deadline) > time.Second {
			t.Fatal("cleanup lacks its independent timeout")
		}
		return errors.New("private native teardown details")
	})
	cancel()
	if calls != 0 || len(owner.cleanups) != 1 {
		t.Fatal("cleanup ran before its owner completed")
	}
	owner.cleanups[0]()
	if calls != 1 || owner.failures != 1 {
		t.Fatalf("shutdown calls=%d, reported failures=%d", calls, owner.failures)
	}
}

func TestCleanupRunsWhenRealOwnerCompletes(t *testing.T) {
	calls := 0
	t.Run("fixture owner", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		registerCleanup(t, ctx, time.Second, func(cleanup context.Context) error {
			if cleanup.Err() != nil {
				t.Error("canceled owner prevented cleanup")
			}
			calls++
			return nil
		})
		cancel()
		if calls != 0 {
			t.Fatal("cleanup ran before test completion")
		}
	})
	if calls != 1 {
		t.Fatalf("test completion made %d shutdown calls, want 1", calls)
	}
}

type cleanupOwner struct {
	testing.TB
	cleanups []func()
	failures int
}

func (*cleanupOwner) Helper()            {}
func (o *cleanupOwner) Cleanup(f func()) { o.cleanups = append(o.cleanups, f) }
func (o *cleanupOwner) Errorf(format string, _ ...any) {
	if format != "postgresfixture: database cleanup failed" {
		panic("cleanup disclosed native error details")
	}
	o.failures++
}
