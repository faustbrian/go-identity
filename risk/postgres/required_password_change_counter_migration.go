package postgres

import (
	"context"
	"fmt"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// RequiredPasswordChangeCounterMigrationSource appends two independently
// allocated forward metadata steps after protected counter history. Each table
// gets one short-lock NOT VALID CHECK expansion without scanning populated rows;
// every existing expression, window, charge, key and timestamp is preserved.
// Apply both before enabling the selected native profile. Snapshot rows have no
// operation column and use the existing shared capability dimension; windows
// restrict this new action exactly, and native admission remains closed to the
// authenticated required-change profile. No default session policy changes.
type RequiredPasswordChangeCounterMigrationSource struct {
	Schema                           string
	WindowsVersion, SnapshotsVersion migrations.Version
}

func (s RequiredPasswordChangeCounterMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !validSchema(s.Schema) || s.WindowsVersion == 0 || s.SnapshotsVersion <= s.WindowsVersion || s.SnapshotsVersion > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "risk_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	tables := []struct {
		name, clause string
		version      migrations.Version
	}{
		{"counter_windows", "(dimension='capability' AND operation='identity.password.change')", s.WindowsVersion},
		{"counter_snapshots", "dimension='capability'", s.SnapshotsVersion},
	}
	steps := make([]migrations.Migration, 0, len(tables))
	for _, table := range tables {
		qualified := pgx.Identifier{s.Schema, table.name}.Sanitize()
		constraint := table.name + "_dimension_check"
		ddl := "ALTER TABLE " + qualified + " DROP CONSTRAINT " + pgx.Identifier{constraint}.Sanitize() + ", ADD CONSTRAINT " + pgx.Identifier{constraint}.Sanitize() + " CHECK ((%s) OR " + table.clause + ") NOT VALID"
		sql := fmt.Sprintf("SET LOCAL lock_timeout='1s';\nDO $migration$\nDECLARE original text;\nBEGIN\n SELECT pg_get_expr(conbin,conrelid) INTO STRICT original FROM pg_constraint WHERE conrelid='%s'::regclass AND conname='%s' AND contype='c';\n EXECUTE format('%s',original);\nEND\n$migration$;\n", strings.ReplaceAll(qualified, "'", "''"), constraint, strings.ReplaceAll(ddl, "'", "''"))
		step, err := migrations.NewMigration(table.version, "identity_risk_required_password_change_"+table.name, migrations.TransactionModeDefault, sql, "")
		if err != nil {
			return nil, identity.UnavailableError{}
		}
		steps = append(steps, step)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return steps, nil
}
