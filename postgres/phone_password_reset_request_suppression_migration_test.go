package postgres

import (
	"context"
	"errors"
	"math"
	"slices"
	"strings"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func phoneSuppressionBase() migrations.Source {
	provenance := PhonePasswordResetRequestPreparationProvenanceMigrationSource{Version: 16, ValidationVersion: 17}
	return PhonePasswordResetRequestPreparationProvenanceCutoffMigrationSource{Base: provenance, Version: 18}
}

func TestPhonePasswordResetRequestSuppressionMigration(t *testing.T) {
	base := phoneSuppressionBase()
	before, err := base.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	source := PhonePasswordResetRequestSuppressionMigrationSource{Base: base, Version: 19, ValidationVersion: 20, IndexVersion: 21}
	after, err := source.Load(t.Context())
	if err != nil || len(after) != len(before)+3 || !slices.Equal(after[:len(before)], before) {
		t.Fatal("suppression changed existing history", err)
	}
	steps := after[len(before):]
	want := []struct {
		version migrations.Version
		name    string
		mode    migrations.TransactionMode
		sql     string
	}{
		{19, phoneResetRequestSuppressionMigrationName, migrations.TransactionModeDefault, phoneResetRequestSuppressionSQL},
		{20, phoneResetRequestSuppressionValidationMigrationName, migrations.TransactionModeDefault, phoneResetRequestSuppressionValidateSQL},
		{21, phoneResetRequestSuppressionIndexMigrationName, migrations.TransactionModeNone, historicalPhoneResetInputSuppressedIndexSQL},
	}
	for i, w := range want {
		s := steps[i]
		if s.Version() != w.version || s.Name() != w.name || s.TransactionMode() != w.mode || s.UpSQL() != w.sql || s.DownSQL() != "" {
			t.Fatal("unexpected suppression step", i, s.Name())
		}
	}
	// Each transactional step bounds its lock wait; the concurrent index is
	// one statement, since CONCURRENTLY cannot share a transaction block.
	for _, sql := range []string{phoneResetRequestSuppressionSQL, phoneResetRequestSuppressionValidateSQL} {
		if !strings.HasPrefix(sql, "SET LOCAL lock_timeout='2s';\n") {
			t.Fatal("transactional suppression step without a lock timeout")
		}
	}
	if strings.Count(historicalPhoneResetInputSuppressedIndexSQL, ";") != 1 || !strings.HasPrefix(historicalPhoneResetInputSuppressedIndexSQL, "CREATE INDEX CONCURRENTLY ") {
		t.Fatal("index step must be exactly one concurrent statement")
	}
	// The expansion installs exactly the cutoff body the historical readers
	// accept, and its checksum does not depend on co-selected sources.
	if !strings.Contains(phoneResetRequestSuppressionSQL, "AS $$"+phoneResetRequestSuppressedCutoffBody+"$$;") {
		t.Fatal("expansion cutoff body differs from the accepted body")
	}
	wider := phoneProvenanceCutoffTestSource(func(ctx context.Context) ([]migrations.Migration, error) {
		history, err := base.Load(ctx)
		if err != nil {
			return nil, err
		}
		unrelated, err := migrations.NewMigration(15, "unrelated_step", migrations.TransactionModeDefault, "SELECT 1;", "")
		return append([]migrations.Migration{unrelated}, history...), err
	})
	if got, err := (PhonePasswordResetRequestSuppressionMigrationSource{Base: wider, Version: 19, ValidationVersion: 20, IndexVersion: 21}).Load(t.Context()); err != nil || got[len(got)-3].Checksum() != steps[0].Checksum() || got[len(got)-1].Checksum() != steps[2].Checksum() {
		t.Fatal("suppression checksums depend on the base source", err)
	}

	for _, invalid := range []PhonePasswordResetRequestSuppressionMigrationSource{
		{}, {Base: base}, {Base: base, Version: 19}, {Base: base, Version: 19, ValidationVersion: 20},
		{Base: base, Version: 19, ValidationVersion: 19, IndexVersion: 21},
		{Base: base, Version: 19, ValidationVersion: 21, IndexVersion: 21},
		{Base: base, Version: 18, ValidationVersion: 20, IndexVersion: 21},
		{Base: base, Version: 19, ValidationVersion: 20, IndexVersion: migrations.Version(math.MaxUint64)},
	} {
		if got, err := invalid.Load(t.Context()); err == nil || got != nil {
			t.Fatal("invalid suppression allocation returned executable history", invalid.Version, invalid.ValidationVersion, invalid.IndexVersion)
		}
	}
	//glippy:ignore nil-context -- this row proves Load refuses a nil context.
	if got, err := source.Load(nil); err == nil || got != nil {
		t.Fatal("nil context returned executable history")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := source.Load(ctx); !errors.Is(err, context.Canceled) || got != nil {
		t.Fatal("cancelled suppression returned executable history", err)
	}
	failure := errors.New("test source unavailable")
	broken := source
	broken.Base = phoneProvenanceCutoffTestSource(func(context.Context) ([]migrations.Migration, error) { return nil, failure })
	if got, err := broken.Load(t.Context()); !errors.Is(err, failure) || got != nil {
		t.Fatal("suppression hid dependency failure", err)
	}
	changedCutoff, err := migrations.NewMigration(18, before[2].Name(), migrations.TransactionModeDefault, before[2].UpSQL()+"\n", "")
	if err != nil {
		t.Fatal(err)
	}
	ownStep, err := migrations.NewMigration(18, phoneResetRequestSuppressionMigrationName, migrations.TransactionModeDefault, "SELECT 1;", "")
	if err != nil {
		t.Fatal(err)
	}
	for name, changed := range map[string][]migrations.Migration{
		"absent":         nil,
		"no cutoff":      before[:2],
		"no validation":  {before[0], before[2]},
		"reversed":       {before[1], before[0], before[2]},
		"duplicate":      {before[0], before[0], before[1], before[2]},
		"changed cutoff": {before[0], before[1], changedCutoff},
		"own step":       {before[0], before[1], ownStep},
	} {
		broken := source
		broken.Base = phoneProvenanceCutoffTestSource(func(context.Context) ([]migrations.Migration, error) { return changed, nil })
		if got, err := broken.Load(t.Context()); err == nil || got != nil {
			t.Fatal("suppression accepted a wrong base:", name)
		}
	}
}
