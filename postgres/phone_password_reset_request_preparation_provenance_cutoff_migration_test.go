package postgres

import (
	"context"
	"errors"
	"math"
	"slices"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

type phoneProvenanceCutoffTestSource func(context.Context) ([]migrations.Migration, error)

func (s phoneProvenanceCutoffTestSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	return s(ctx)
}

func TestPhonePasswordResetRequestPreparationProvenanceCutoffMigration(t *testing.T) {
	base := PhonePasswordResetRequestPreparationProvenanceMigrationSource{Version: 16, ValidationVersion: 17}
	before, err := base.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	source := PhonePasswordResetRequestPreparationProvenanceCutoffMigrationSource{Base: base, Version: 18}
	after, err := source.Load(t.Context())
	if err != nil || len(after) != len(before)+1 || !slices.Equal(after[:len(before)], before) {
		t.Fatal("cutoff changed existing provenance history", err)
	}
	cutoff := after[len(before)]
	if cutoff.Version() != 18 || cutoff.TransactionMode() != migrations.TransactionModeDefault || cutoff.DownSQL() != "" {
		t.Fatal("cutoff is not a separately allocated forward-only transaction")
	}
	for _, invalid := range []PhonePasswordResetRequestPreparationProvenanceCutoffMigrationSource{
		{}, {Base: base}, {Base: base, Version: 17},
		{Base: base, Version: migrations.Version(math.MaxUint64)},
	} {
		if got, err := invalid.Load(t.Context()); err == nil || got != nil {
			t.Fatal("invalid cutoff allocation returned executable history")
		}
	}
	if got, err := source.Load(nil); err == nil || got != nil {
		t.Fatal("nil context returned executable history")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := source.Load(ctx); !errors.Is(err, context.Canceled) || got != nil {
		t.Fatal("cancelled cutoff returned executable history", err)
	}
	dependencyFailure := errors.New("test source unavailable")
	source.Base = phoneProvenanceCutoffTestSource(func(context.Context) ([]migrations.Migration, error) { return nil, dependencyFailure })
	if got, err := source.Load(t.Context()); !errors.Is(err, dependencyFailure) || got != nil {
		t.Fatal("cutoff hid dependency failure", err)
	}
	for name, changed := range map[string][]migrations.Migration{
		"absent":      nil,
		"unvalidated": before[:1],
		"reversed":    {before[1], before[0]},
		"duplicate":   {before[0], before[0], before[1]},
	} {
		t.Run(name, func(t *testing.T) {
			source.Base = phoneProvenanceCutoffTestSource(func(context.Context) ([]migrations.Migration, error) { return changed, nil })
			if got, err := source.Load(t.Context()); err == nil || got != nil {
				t.Fatal("incomplete or unordered provenance history accepted")
			}
		})
	}
	changed := slices.Clone(before)
	changed[0], err = migrations.NewMigration(16, before[0].Name(), migrations.TransactionModeDefault, "SELECT 1;", "")
	if err != nil {
		t.Fatal(err)
	}
	source.Base = phoneProvenanceCutoffTestSource(func(context.Context) ([]migrations.Migration, error) { return changed, nil })
	if got, err := source.Load(t.Context()); err == nil || got != nil {
		t.Fatal("substituted provenance history accepted")
	}
}
