package postgres

import (
	"context"
	"errors"
	"math"
	"strings"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestIdentifierNormalizationOnlineMigrationSource(t *testing.T) {
	base := MigrationSource{}
	installed, err := base.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	source := IdentifierNormalizationOnlineMigrationSource{Base: base, Version: 10, ValidationVersion: 11}
	history, err := source.Load(t.Context())
	if err != nil || len(history) != len(installed)+2 {
		t.Fatal("normalization requires separate expansion and validation", err)
	}
	for index, old := range installed {
		if history[index] != old {
			t.Fatal("online normalization changed installed base history")
		}
	}
	expand, validate := history[len(installed)], history[len(installed)+1]
	for index, step := range []migrations.Migration{expand, validate} {
		if step.Version() != migrations.Version(10+index) || step.TransactionMode() != migrations.TransactionModeDefault || step.DownSQL() != "" {
			t.Fatal("normalization steps must be independently versioned, transactional and forward-only")
		}
	}
	const lockBound = "SET LOCAL lock_timeout='5s';\n"
	legacy, err := (IdentifierNormalizationMigrationSource{Base: base, Version: 10}).Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if sql := expand.UpSQL(); !strings.HasPrefix(sql, lockBound) || strings.Count(sql, " NOT VALID") != 1 || strings.Replace(strings.TrimPrefix(sql, lockBound), " NOT VALID", "", 1) != legacy[len(installed)].UpSQL() {
		t.Fatal("online normalization changed the published constant defaults or binding predicate")
	}
	if validate.UpSQL() != lockBound+"ALTER TABLE identity.identifiers VALIDATE CONSTRAINT identity_identifier_normalization_binding;\n" {
		t.Fatal("normalization validation must have its own lock-bounded transaction")
	}
	var nilBase identifierNormalizationOnlineTestSource
	emptyBase := identifierNormalizationOnlineTestSource(func(context.Context) ([]migrations.Migration, error) { return nil, nil })
	for _, invalid := range []IdentifierNormalizationOnlineMigrationSource{
		{}, {Version: 10, ValidationVersion: 11}, {Base: nilBase, Version: 10, ValidationVersion: 11},
		{Base: emptyBase, Version: 10, ValidationVersion: 11}, {Base: base, ValidationVersion: 11},
		{Base: base, Version: 9, ValidationVersion: 10}, {Base: base, Version: 10},
		{Base: base, Version: 10, ValidationVersion: 10}, {Base: base, Version: 11, ValidationVersion: 10},
		{Base: base, Version: migrations.Version(math.MaxInt64) + 1, ValidationVersion: migrations.Version(math.MaxInt64) + 2},
		{Base: base, Version: 10, ValidationVersion: migrations.Version(math.MaxInt64) + 1},
	} {
		if history, err := invalid.Load(t.Context()); err == nil || len(history) != 0 {
			t.Fatal("unsafe normalization composition emitted executable history")
		}
	}
	if history, err := source.Load(nil); err == nil || len(history) != 0 {
		t.Fatal("nil context admitted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if history, err := source.Load(ctx); !errors.Is(err, context.Canceled) || len(history) != 0 {
		t.Fatal("normalization cancellation lost", err)
	}
	baseFailure := errors.New("base source failed")
	source.Base = identifierNormalizationOnlineTestSource(func(context.Context) ([]migrations.Migration, error) { return nil, baseFailure })
	if history, err := source.Load(t.Context()); !errors.Is(err, baseFailure) || len(history) != 0 {
		t.Fatal("normalization lost its base failure or returned partial history", err)
	}
	source.Base = identifierNormalizationOnlineTestSource(func(context.Context) ([]migrations.Migration, error) { return installed, nil })
	source.Version, source.ValidationVersion = migrations.Version(math.MaxInt64)-1, migrations.Version(math.MaxInt64)
	history, err = source.Load(t.Context())
	if err != nil {
		t.Fatal("maximum supported versions rejected", err)
	}
	history[0] = expand
	if installed[0].Version() != 1 {
		t.Fatal("online history aliases the base source")
	}
}

type identifierNormalizationOnlineTestSource func(context.Context) ([]migrations.Migration, error)

func (s identifierNormalizationOnlineTestSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	return s(ctx)
}
