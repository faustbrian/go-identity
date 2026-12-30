package reference

import (
	"context"
	"errors"
	"github.com/jackc/pgx/v5"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// TriggerGuardViolationsForTest checks the composed catalog's guard schemas
// against reference/trigger-guard-allowlist: every non-internal trigger is
// guarded or listed, and no guarded trigger is still listed.
func (s StoreSet) TriggerGuardViolationsForTest(ctx context.Context) ([]string, error) {
	file, err := os.Open("trigger-guard-allowlist")
	if err != nil {
		return nil, err
	}
	defer file.Close()
	list, err := readTriggerGuardAllowlist(file)
	if err != nil {
		return nil, err
	}
	unguarded, guarded, err := s.triggerCoverage(ctx)
	if err != nil {
		return nil, err
	}
	var violations []string
	for _, name := range unguarded {
		if !list.contains(name) {
			violations = append(violations, "unguarded trigger "+name+": guard it, or list it under [reviewed] with a reason")
		}
	}
	for _, name := range guarded {
		if list.contains(name) {
			violations = append(violations, "guarded trigger still listed in trigger-guard-allowlist: "+name)
		}
	}
	return violations, nil
}

// UnguardedTriggersForTest lists every non-internal trigger in the schemas
// the composed migration catalog guards that no guard names, as
// schema.table.trigger, sorted.
func (s StoreSet) UnguardedTriggersForTest(ctx context.Context) ([]string, error) {
	unguarded, _, err := s.triggerCoverage(ctx)
	return unguarded, err
}

func (s StoreSet) triggerCoverage(ctx context.Context) (unguarded, guardedNames []string, err error) {
	catalog, err := s.migrationCatalog(ctx)
	if err != nil {
		return nil, nil, err
	}
	// Empty, never nil: pgx sends a nil slice as NULL, and NOT (x = ANY(NULL))
	// is NULL, which would hide every trigger.
	schemas, guarded := []string{}, []string{}
	for _, history := range catalog {
		for _, guard := range readinessCatalogGuards(s.state, history) {
			if guard.schema != "" && !slices.Contains(schemas, guard.schema) {
				schemas = append(schemas, guard.schema)
			}
			for _, trigger := range guard.triggers {
				guarded = append(guarded, guard.schema+"."+trigger.table+"."+trigger.name)
			}
		}
	}
	if len(schemas) == 0 {
		return nil, nil, errors.New("no guarded schemas in the composed catalog")
	}
	rows, err := s.state.pool.Raw().Query(ctx, `SELECT n.nspname::text||'.'||c.relname::text||'.'||t.tgname::text FROM pg_catalog.pg_trigger t
 JOIN pg_catalog.pg_class c ON c.oid=t.tgrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
 WHERE NOT t.tgisinternal AND n.nspname=ANY($1::text[]) AND NOT (n.nspname::text||'.'||c.relname::text||'.'||t.tgname::text)=ANY($2::text[])
 ORDER BY 1`, schemas, guarded)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, nil, err
		}
		unguarded = append(unguarded, name)
	}
	return unguarded, guarded, rows.Err()
}

// TriggerGuardProposalsForTest proposes, for each unguarded trigger, the
// history namespace and step version whose SQL creates it and the exact
// migrationTrigger literal read from the live catalog. Tooling only.
func (s StoreSet) TriggerGuardProposalsForTest(ctx context.Context) ([]string, error) {
	unguarded, err := s.UnguardedTriggersForTest(ctx)
	if err != nil {
		return nil, err
	}
	catalog, err := s.migrationCatalog(ctx)
	if err != nil {
		return nil, err
	}
	creates := regexp.MustCompile(`(?is)CREATE\s+(?:OR\s+REPLACE\s+)?(?:CONSTRAINT\s+)?TRIGGER\s+"?(\w+)"?\s.*?\sON\s+(?:ONLY\s+)?"?(\w+)"?\."?(\w+)"?`)
	var out []string
	for _, name := range unguarded {
		parts := strings.SplitN(name, ".", 3)
		schema, table, trigger := parts[0], parts[1], parts[2]
		var function string
		var kind int
		var columns []string
		var when string
		var arguments int
		tx, err := s.state.pool.Raw().BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
		if err != nil {
			return nil, err
		}
		// Deparse WHEN as readiness does, with every name qualified.
		if _, err := tx.Exec(ctx, "SET LOCAL search_path = pg_catalog"); err != nil {
			_ = tx.Rollback(ctx)
			return nil, err
		}
		row := tx.QueryRow(ctx, `SELECT pn.nspname::text||'.'||p.proname::text,t.tgtype::int,CASE WHEN t.tgqual IS NULL THEN '' ELSE substring(pg_catalog.pg_get_triggerdef(t.oid) from ' WHEN \((.*)\) EXECUTE FUNCTION ') END,t.tgnargs::int,
 COALESCE((SELECT array_agg(a.attname::text ORDER BY a.attname::text COLLATE "C") FROM unnest(t.tgattr::int2[]) k JOIN pg_catalog.pg_attribute a ON a.attrelid=t.tgrelid AND a.attnum=k),'{}')
 FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_class c ON c.oid=t.tgrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
 JOIN pg_catalog.pg_proc p ON p.oid=t.tgfoid JOIN pg_catalog.pg_namespace pn ON pn.oid=p.pronamespace
 WHERE NOT t.tgisinternal AND n.nspname=$1 AND c.relname=$2 AND t.tgname=$3`, schema, table, trigger)
		err = row.Scan(&function, &kind, &when, &arguments, &columns)
		_ = tx.Rollback(ctx)
		if err != nil {
			return nil, err
		}
		origin := "UNKNOWN"
		for _, history := range catalog {
			for _, step := range history.history {
				for _, m := range creates.FindAllStringSubmatch(step.UpSQL(), -1) {
					if m[1] == trigger && m[3] == table {
						origin = history.namespace + "@" + strconv.FormatInt(int64(step.Version()), 10)
					}
				}
			}
		}
		fn := strings.TrimPrefix(function, schema+".")
		literal := "{table: \"" + table + "\", name: \"" + trigger + "\", function: \"" + fn + "\""
		for _, bit := range []struct {
			v    int
			name string
		}{{triggerTypeBefore, "before"}, {triggerTypeRow, "row"}, {triggerTypeInsert, "insert"}, {triggerTypeUpdate, "update"}, {triggerTypeDelete, "del"}, {triggerTypeTruncate, "truncate"}} {
			if kind&bit.v != 0 {
				literal += ", " + bit.name + ": true"
			}
		}
		if kind&^(triggerTypeBefore|triggerTypeRow|triggerTypeInsert|triggerTypeUpdate|triggerTypeDelete|triggerTypeTruncate) != 0 {
			literal += ", /* tgtype " + strconv.Itoa(kind) + " has unmodelled bits */"
		}
		if len(columns) != 0 {
			literal += ", columns: []string{\"" + strings.Join(columns, "\", \"") + "\"}"
		}
		if when != "" {
			literal += ", when: " + strconv.Quote(when)
		}
		// Readiness refuses a guard trigger with arguments.
		if arguments != 0 {
			literal += ", /* has " + strconv.Itoa(arguments) + " arguments readiness refuses */"
		}
		literal += "}"
		out = append(out, origin+" "+schema+" "+literal)
	}
	return out, nil
}
