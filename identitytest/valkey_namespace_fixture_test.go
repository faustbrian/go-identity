package identitytest_test

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"testing"
	"testing/synctest"
	"time"

	"github.com/faustbrian/go-identity/identitytest"
)

type valkeyNamespaceTestOwner struct {
	testing.TB
	ctx      context.Context
	cleanups []func()
	failures []string
}

func (o *valkeyNamespaceTestOwner) Context() context.Context { return o.ctx }
func (o *valkeyNamespaceTestOwner) Cleanup(cleanup func()) {
	o.cleanups = append(o.cleanups, cleanup)
}
func (o *valkeyNamespaceTestOwner) Errorf(format string, args ...any) {
	o.failures = append(o.failures, fmt.Sprintf(format, args...))
}
func (o *valkeyNamespaceTestOwner) runCleanups() {
	for i := len(o.cleanups) - 1; i >= 0; i-- {
		o.cleanups[i]()
	}
	o.cleanups = nil
}

func TestValkeyNamespaceFixtureParallelOwnership(t *testing.T) {
	const subtests = 16
	names := make(chan string, subtests*2)
	cleaned := make(chan string, subtests*2)
	valid := regexp.MustCompile(`^identitytest-valkey-[a-f0-9]{32}$`)
	t.Run("parallel", func(t *testing.T) {
		for i := range subtests {
			t.Run(fmt.Sprintf("fixture-%d", i), func(t *testing.T) {
				t.Parallel()
				for range 2 {
					namespace, err := identitytest.NewValkeyNamespaceFixture(t, time.Second, func(ctx context.Context, namespace string) error {
						if err := ctx.Err(); err != nil {
							return err
						}
						cleaned <- namespace
						return nil
					})
					if err != nil || !valid.MatchString(namespace) {
						t.Fatal("invalid independent namespace", err)
					}
					names <- namespace
				}
			})
		}
	})
	close(names)
	close(cleaned)
	seen := make(map[string]bool)
	for namespace := range names {
		if seen[namespace] {
			t.Fatal("generated namespaces collided")
		}
		seen[namespace] = true
	}
	if len(seen) != subtests*2 {
		t.Fatal("parallel tests did not allocate the expected independent namespaces")
	}
	for namespace := range cleaned {
		if !seen[namespace] {
			t.Fatal("cleanup received an unknown or duplicate namespace")
		}
		delete(seen, namespace)
	}
	if len(seen) != 0 {
		t.Fatal("a namespace did not retain its owning test cleanup")
	}
}

func TestValkeyNamespaceFixtureRegistersCleanupBeforePartialSetup(t *testing.T) {
	owner := &valkeyNamespaceTestOwner{TB: t, ctx: t.Context()}
	keys := map[string]string{"other-fixture-key": "keep"}
	var tracked []string
	var allocated string
	called := 0
	namespace, err := identitytest.NewValkeyNamespaceFixture(owner, time.Second, func(ctx context.Context, namespace string) error {
		called++
		if ctx.Err() != nil || namespace != allocated {
			return errors.New("cleanup did not retain exact ownership")
		}
		for _, key := range tracked {
			delete(keys, key)
		}
		return nil
	})
	if err != nil || len(owner.cleanups) != 1 || called != 0 {
		t.Fatal("cleanup must be registered before caller setup and run only at cleanup", err)
	}
	allocated = namespace
	partialSetup := func() error {
		key := namespace + ":synthetic-tracked-key"
		tracked = append(tracked, key)
		keys[key] = "synthetic value"
		return errors.New("later fixture setup failed")
	}
	if err := partialSetup(); err == nil {
		t.Fatal("expected partial setup failure")
	}
	owner.runCleanups()
	if called != 1 || len(owner.failures) != 0 || len(keys) != 1 || keys["other-fixture-key"] != "keep" {
		t.Fatal("cleanup did not remove only tracked synthetic keys after partial setup")
	}
}

func TestValkeyNamespaceFixtureCleanupSurvivesOwnerCancellation(t *testing.T) {
	cleaned := false
	t.Run("owner", func(t *testing.T) {
		_, err := identitytest.NewValkeyNamespaceFixture(t, time.Second, func(ctx context.Context, _ string) error {
			if !errors.Is(t.Context().Err(), context.Canceled) {
				return errors.New("test owner was not canceled before cleanup")
			}
			deadline, bounded := ctx.Deadline()
			if ctx.Err() != nil || !bounded || time.Until(deadline) <= 0 || time.Until(deadline) > time.Second {
				return errors.New("cleanup did not receive an independent bounded context")
			}
			cleaned = true
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	})
	if !cleaned {
		t.Fatal("owner cancellation prevented namespace cleanup")
	}
}

func TestValkeyNamespaceFixtureCleanupFailureIsReportedWithoutDiagnostics(t *testing.T) {
	for _, callback := range []func(context.Context, string) error{
		func(context.Context, string) error { return errors.New("private adapter diagnostic") },
		func(context.Context, string) error { panic("private adapter diagnostic") },
	} {
		owner := &valkeyNamespaceTestOwner{TB: t, ctx: t.Context()}
		_, err := identitytest.NewValkeyNamespaceFixture(owner, time.Second, callback)
		if err != nil {
			t.Fatal(err)
		}
		owner.runCleanups()
		if len(owner.failures) != 1 || owner.failures[0] != "identitytest: Valkey namespace cleanup failed" {
			t.Fatal("cleanup failure was hidden or disclosed callback diagnostics")
		}
	}
}

func TestValkeyNamespaceFixtureCleanupDeadlineIsEnforcedCooperatively(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		owner := &valkeyNamespaceTestOwner{TB: t, ctx: t.Context()}
		start := time.Now()
		_, err := identitytest.NewValkeyNamespaceFixture(owner, time.Second, func(ctx context.Context, _ string) error {
			<-ctx.Done()
			if !errors.Is(ctx.Err(), context.DeadlineExceeded) {
				t.Error("cleanup context did not reach its deadline")
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		owner.runCleanups()
		if elapsed := time.Since(start); elapsed != time.Second || len(owner.failures) != 1 {
			t.Fatal("expired cleanup was not failed at the supplied budget")
		}
	})
}

func TestValkeyNamespaceFixtureCancelsCleanupContextOnReturn(t *testing.T) {
	owner := &valkeyNamespaceTestOwner{TB: t, ctx: t.Context()}
	var cleanupContext context.Context
	_, err := identitytest.NewValkeyNamespaceFixture(owner, time.Second, func(ctx context.Context, _ string) error {
		cleanupContext = ctx
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	owner.runCleanups()
	if cleanupContext == nil || !errors.Is(cleanupContext.Err(), context.Canceled) || len(owner.failures) != 0 {
		t.Fatal("completed cleanup retained its context or failed unexpectedly")
	}
}

func TestValkeyNamespaceFixtureRejectsInvalidInputs(t *testing.T) {
	callback := func(context.Context, string) error { return nil }
	var absent *testing.T
	for _, owner := range []testing.TB{nil, absent} {
		namespace, err := identitytest.NewValkeyNamespaceFixture(owner, time.Second, callback)
		if namespace != "" || !errors.Is(err, identitytest.ErrInvalidValkeyNamespaceFixture) {
			t.Fatal("namespace without a test owner was accepted", err)
		}
	}
	owner := &valkeyNamespaceTestOwner{TB: t, ctx: t.Context()}
	for _, timeout := range []time.Duration{0, -time.Nanosecond} {
		namespace, err := identitytest.NewValkeyNamespaceFixture(owner, timeout, callback)
		if namespace != "" || !errors.Is(err, identitytest.ErrInvalidValkeyNamespaceFixture) || len(owner.cleanups) != 0 {
			t.Fatal("invalid cleanup budget allocated a namespace", err)
		}
	}
	if namespace, err := identitytest.NewValkeyNamespaceFixture(owner, time.Second, nil); namespace != "" || !errors.Is(err, identitytest.ErrInvalidValkeyNamespaceFixture) || len(owner.cleanups) != 0 {
		t.Fatal("missing cleanup callback allocated a namespace", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	owner.ctx = ctx
	if namespace, err := identitytest.NewValkeyNamespaceFixture(owner, time.Second, callback); namespace != "" || !errors.Is(err, context.Canceled) || len(owner.cleanups) != 0 {
		t.Fatal("canceled owner acquired a namespace or cleanup", err)
	}
}
