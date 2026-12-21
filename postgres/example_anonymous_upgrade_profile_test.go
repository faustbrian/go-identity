package postgres_test

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/postgres"
)

func ExampleAnonymousUpgradeProfileDomain() {
	prepare := func(ctx context.Context, repository *postgres.Repository, config postgres.AnonymousUpgradeProfileConfig, binding identity.CommandBinding) (*postgres.AnonymousUpgradeProfileDomain, postgres.AnonymousUpgradeProfileIntent, []identity.FeatureField, error) {
		domain, err := postgres.NewAnonymousUpgradeProfileDomain(repository, config)
		if err != nil {
			return nil, postgres.AnonymousUpgradeProfileIntent{}, nil, err
		}
		intent, err := domain.Read(ctx, binding)
		if err != nil {
			return nil, postgres.AnonymousUpgradeProfileIntent{}, nil, err
		}
		fields, err := postgres.AnonymousUpgradeProfileFields(intent)
		return domain, intent, fields, err
	}
	// The native participant retains this exact intent with its typed KeepSource
	// decision and original command. Inside its protected ApplyFeature, it calls
	// domain.Apply before the existing guest-disposal owner, never a new command.
	_ = prepare
}
