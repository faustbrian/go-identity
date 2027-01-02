package postgres

import (
	"context"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
)

// Each clause of the recovery refusal is independently required: removing or
// inverting any one of them must admit a scope that is not the authority's
// original command.
var (
	yes = func() bool { return true }
	no  = func() bool { return false }
)

func TestVersionedRecoveryScopeRefusesEveryForeignScope(t *testing.T) {
	want, other := kernel.RiskPolicyChangeRegistration(), kernel.HIBPCacheResetRegistration()
	good := kernel.LifecyclePlan{BeforeVersion: 7, AfterVersion: 8}
	if !versionedRecoveryScope(context.Background(), nil, yes, want, want, good) {
		t.Fatal("the original scope was refused")
	}
	if !versionedRecoveryScope(context.Background(), nil, yes, want, want, kernel.LifecyclePlan{BeforeVersion: 1, AfterVersion: 2}) ||
		!versionedRecoveryScope(context.Background(), nil, yes, want, want, kernel.LifecyclePlan{BeforeVersion: ^uint64(0) - 1, AfterVersion: ^uint64(0)}) {
		t.Fatal("a boundary forward step was refused")
	}
	bindingAfterScopeError := func() bool { t.Fatal("the binding ran after a failed kernel scope"); return true }
	if versionedRecoveryScope(context.Background(), errors.New("scope"), bindingAfterScopeError, want, want, good) {
		t.Fatal("a failed kernel scope was admitted")
	}
	for name, refuse := range map[string]func() bool{
		"nil context": func() bool {
			//glippy:ignore nil-context -- this test proves a nil context is refused.
			return versionedRecoveryScope(nil, nil, yes, want, want, good)
		},
		"scope error": func() bool {
			return versionedRecoveryScope(context.Background(), errors.New("scope"), yes, want, want, good)
		},
		"foreign binding":    func() bool { return versionedRecoveryScope(context.Background(), nil, no, want, want, good) },
		"other registration": func() bool { return versionedRecoveryScope(context.Background(), nil, yes, other, want, good) },
		"zero before": func() bool {
			return versionedRecoveryScope(context.Background(), nil, yes, want, want, kernel.LifecyclePlan{BeforeVersion: 0, AfterVersion: 1})
		},
		"saturated before": func() bool {
			return versionedRecoveryScope(context.Background(), nil, yes, want, want, kernel.LifecyclePlan{BeforeVersion: ^uint64(0), AfterVersion: 0})
		},
		"skipped version": func() bool {
			return versionedRecoveryScope(context.Background(), nil, yes, want, want, kernel.LifecyclePlan{BeforeVersion: 7, AfterVersion: 9})
		},
		"unchanged version": func() bool {
			return versionedRecoveryScope(context.Background(), nil, yes, want, want, kernel.LifecyclePlan{BeforeVersion: 7, AfterVersion: 7})
		},
		"backward version": func() bool {
			return versionedRecoveryScope(context.Background(), nil, yes, want, want, kernel.LifecyclePlan{BeforeVersion: 7, AfterVersion: 6})
		},
	} {
		if refuse() {
			t.Fatal("a foreign recovery scope was admitted", name)
		}
	}
}

func TestRevisionRecoveryScopeRefusesEveryForeignScope(t *testing.T) {
	want, other := kernel.CaptchaSiteDisableRegistration(), kernel.CaptchaSiteSecretRotateRegistration()
	good := kernel.LifecyclePlan{BeforeVersion: 3, AfterVersion: 4}
	if !revisionRecoveryScope(context.Background(), nil, yes, want, want, good, 3) {
		t.Fatal("the original scope was refused")
	}
	for name, refuse := range map[string]func() bool{
		"nil context": func() bool {
			//glippy:ignore nil-context -- this test proves a nil context is refused.
			return revisionRecoveryScope(nil, nil, yes, want, want, good, 3)
		},
		"scope error": func() bool {
			return revisionRecoveryScope(context.Background(), errors.New("scope"), yes, want, want, good, 3)
		},
		"foreign binding":    func() bool { return revisionRecoveryScope(context.Background(), nil, no, want, want, good, 3) },
		"other registration": func() bool { return revisionRecoveryScope(context.Background(), nil, yes, other, want, good, 3) },
		"other before": func() bool {
			return revisionRecoveryScope(context.Background(), nil, yes, want, want, kernel.LifecyclePlan{BeforeVersion: 2, AfterVersion: 4}, 3)
		},
		"other after": func() bool {
			return revisionRecoveryScope(context.Background(), nil, yes, want, want, kernel.LifecyclePlan{BeforeVersion: 3, AfterVersion: 5}, 3)
		},
		"unchanged revision": func() bool {
			return revisionRecoveryScope(context.Background(), nil, yes, want, want, kernel.LifecyclePlan{BeforeVersion: 3, AfterVersion: 3}, 3)
		},
	} {
		if refuse() {
			t.Fatal("a foreign recovery scope was admitted", name)
		}
	}
}

// Recovery through an unconfigured executor is refused before any command
// lookup: neither a nil executor nor an empty one reaches the inner owner.
func TestCaptchaSiteSecretRotateExecutorRecoverRefusesUnconfigured(t *testing.T) {
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	for name, e := range map[string]*CaptchaSiteSecretRotateExecutor{"nil": nil, "empty": {}} {
		if result, err := e.Recover(context.Background(), id); !errors.Is(err, risk.ErrInvalidEvidenceExecution) || result != (identity.CommandResult{}) {
			t.Fatal("an unconfigured executor recovered", name, err)
		}
	}
}
