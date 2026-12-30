package postgres

import (
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/risk"
)

// counterOnlyRepository builds a repository whose counter policy reserves
// with the command and requires only the velocity signal for the
// credential-mutation and privileged classes.
func counterOnlyRepository(t *testing.T) *Repository {
	t.Helper()
	config := protectedConfig(t)
	var profiles []risk.Profile
	for _, action := range []risk.Action{"identity.password.signin", "identity.password.change", "identity.admin.user-ban", "identity.health"} {
		admission, err := config.CommandCounters.Policy.Admit(action)
		if err != nil {
			t.Fatal(err)
		}
		profile := admission.Profile
		if profile.Class == risk.Privileged || profile.Class == risk.CredentialMutation {
			profile.RequiredSignals = []string{"velocity"}
		}
		profiles = append(profiles, profile)
	}
	policy, err := risk.NewPolicy(risk.PolicyConfig{Version: 3, Profiles: profiles, Limits: risk.VelocityLimits{MaxDimensions: 4, MaxCounters: 16, MaxWindow: time.Hour, MaxLimit: 120, KeyBytes: 64, RetryAfterMax: time.Hour}})
	if err != nil {
		t.Fatal(err)
	}
	config.CommandCounters.Policy = policy
	repository, err := NewRepository(config)
	if err != nil {
		t.Fatal(err)
	}
	return repository
}

// A credential-mutation operation is counter-only like a privileged one,
// and a repository whose policy version differs from its counter policy's
// refuses every operation.
func TestCounterOnlyOperationClassesAndPolicyVersion(t *testing.T) {
	repository := counterOnlyRepository(t)
	for _, action := range []risk.Action{"identity.password.change", "identity.organization.create"} {
		admission, err := repository.counters.Policy.Admit(action)
		if err != nil || admission.Profile.Phase != risk.ReserveWithCommand {
			t.Fatal("the fixture does not reserve with the command", action, err)
		}
		if err := repository.ValidateCounterOnlyOperation(action); err != nil {
			t.Fatal("a counter-only operation was refused", action, err)
		}
	}
	stale := *repository
	stale.policy++
	for _, action := range []risk.Action{"identity.password.change", "identity.organization.create"} {
		if err := stale.ValidateCounterOnlyOperation(action); !errors.Is(err, risk.ErrInvalidPolicy) {
			t.Fatal("another policy version was accepted", action, err)
		}
	}
}
