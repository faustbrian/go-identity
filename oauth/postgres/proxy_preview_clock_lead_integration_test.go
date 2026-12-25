//go:build integration

package postgres

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"strconv"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const proxyPreviewLeadInsert = `INSERT INTO oauth_rp.proxy_preview_bindings
 (tenant_id,flow_id,origin_command_id,callback_command_id,issued_at,expires_at,
 binding_ciphertext,proof_ciphertext,version,settled_at)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`

// proxyPreviewLeadRow is an open preview binding issued at issued.
func proxyPreviewLeadRow(mark byte, issued time.Time) []any {
	return []any{"tenant-a", "preview-" + strconv.Itoa(int(mark)), bytes.Repeat([]byte{mark}, 16),
		bytes.Repeat([]byte{mark + 1}, 16), issued, issued.Add(5 * time.Minute),
		[]byte("binding-fixture"), []byte("proof-fixture"), 1, nil}
}

func proxyPreviewApply(t *testing.T, ctx context.Context, db *pgx.Conn, history []migrations.Migration) {
	t.Helper()
	for _, m := range history {
		tx, err := db.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, m.UpSQL()); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal("apply "+m.Name(), err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
}

func proxyPreviewChecks(t *testing.T, ctx context.Context, db *pgx.Conn) map[string]string {
	t.Helper()
	rows, err := db.Query(ctx, `SELECT conname, pg_get_constraintdef(oid), convalidated FROM pg_constraint
 WHERE conrelid='oauth_rp.proxy_preview_bindings'::regclass AND contype='c' ORDER BY conname`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var name, def string
		var valid bool
		if err := rows.Scan(&name, &def, &valid); err != nil {
			t.Fatal(err)
		}
		out[name] = strconv.FormatBool(valid) + " " + def
	}
	return out
}

func proxyPreviewRefused(err error) bool {
	var check *pgconn.PgError
	return errors.As(err, &check) && check.Code == "23514"
}

// TestProxyPreviewClockLeadMigration replaces the preview shape check of a
// populated table, for the base and the retirement histories, in three
// rerunnable stages. Afterwards a settlement or retirement on the preview
// database up to identity.MaximumStampLead before the production issue time
// is admitted, one further before is refused, and no installed row changes.
func TestProxyPreviewClockLeadMigration(t *testing.T) {
	issued := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	for _, retirement := range []bool{false, true} {
		t.Run(map[bool]string{false: "base", true: "retirement"}[retirement], func(t *testing.T) {
			ctx, db := rpMigrationDatabase(t)
			var installed []migrations.Migration
			sources := []migrations.Source{MigrationSource{Schema: "oauth_rp", Version: 100}, ProxyPreviewBindingMigrationSource{Schema: "oauth_rp", Version: 101}}
			if retirement {
				sources = append(sources, ProxyRetirementMigrationSource{Schema: "oauth_rp", Version: 102, Kind: kernel.OAuthProxyRetirePreview})
			}
			for _, source := range sources {
				history, err := source.Load(ctx)
				if err != nil {
					t.Fatal(err)
				}
				if _, ok := source.(MigrationSource); ok {
					history = history[:1]
				}
				installed = append(installed, history...)
			}
			proxyPreviewApply(t, ctx, db, installed)
			// Populate open, settled and (for the retirement history) retired rows.
			for _, mark := range []byte{10, 20, 30} {
				if _, err := db.Exec(ctx, proxyPreviewLeadInsert, proxyPreviewLeadRow(mark, issued)...); err != nil {
					t.Fatal("populate", err)
				}
			}
			if _, err := db.Exec(ctx, `UPDATE oauth_rp.proxy_preview_bindings SET version=2,proof_ciphertext=NULL,settled_at=$2 WHERE flow_id=$1`, "preview-20", issued.Add(time.Second)); err != nil {
				t.Fatal("populate settlement", err)
			}
			if retirement {
				if _, err := db.Exec(ctx, `UPDATE oauth_rp.proxy_preview_bindings SET version=3,proof_ciphertext=NULL,retirement_source_command_id=$2,retirement_source_version=1,retired_at=$3 WHERE flow_id=$1`, "preview-30", bytes.Repeat([]byte{9}, 16), issued.Add(time.Minute)); err != nil {
					t.Fatal("populate retirement", err)
				}
			}
			var before string
			if err := db.QueryRow(ctx, `SELECT jsonb_agg(to_jsonb(t) ORDER BY flow_id)::text FROM oauth_rp.proxy_preview_bindings t`).Scan(&before); err != nil {
				t.Fatal(err)
			}
			checksBefore := proxyPreviewChecks(t, ctx, db)
			original := map[bool]string{false: proxyPreviewBaseShape, true: proxyPreviewRetirementShape}[retirement]
			t.Log("checks before:", checksBefore)
			if !strings.HasPrefix(checksBefore[original], "true ") || !strings.Contains(checksBefore[original], "settled_at >= issued_at") {
				t.Fatal("deployed shape check is not the expected original", checksBefore)
			}
			// Before the migration the original check refuses a settlement that
			// trails the production issue time.
			settleLead := `UPDATE oauth_rp.proxy_preview_bindings SET version=2,proof_ciphertext=NULL,settled_at=$2 WHERE flow_id=$1`
			if _, err := db.Exec(ctx, settleLead, "preview-10", issued.Add(-2*time.Second)); !proxyPreviewRefused(err) {
				t.Fatal("original check admitted a settlement before the issue time", err)
			}

			history, err := (ProxyPreviewClockLeadMigrationSource{Schema: "oauth_rp", Version: 110}).Load(ctx)
			if err != nil || len(history) != 3 {
				t.Fatal("load clock lead migration", err)
			}
			for i, m := range history {
				if m.Version() != migrations.Version(110+i) || m.DownSQL() != "" {
					t.Fatal("clock lead stage lost its allocation", m.Name())
				}
				// Each stage applies and then reapplies, as a recovering runner may.
				proxyPreviewApply(t, ctx, db, []migrations.Migration{m, m})
				checks := proxyPreviewChecks(t, ctx, db)
				t.Logf("after %s: %v", m.Name(), checks)
				switch i {
				case 0:
					if !strings.HasPrefix(checks[proxyPreviewClockLeadShape], "false ") || checks[original] != checksBefore[original] {
						t.Fatal("expand did not add the replacement NOT VALID beside the original", checks)
					}
				case 1:
					if !strings.HasPrefix(checks[proxyPreviewClockLeadShape], "true ") || checks[original] != checksBefore[original] {
						t.Fatal("validate did not validate the replacement beside the original", checks)
					}
				case 2:
					if _, still := checks[original]; still || !strings.HasPrefix(checks[proxyPreviewClockLeadShape], "true ") {
						t.Fatal("cutover did not leave only the validated replacement", checks)
					}
				}
			}
			// Expand reruns after cutover as a no-op.
			proxyPreviewApply(t, ctx, db, history[:1])
			after := proxyPreviewChecks(t, ctx, db)
			lead := after[proxyPreviewClockLeadShape]
			if !strings.Contains(lead, "settled_at + '00:00:05'::interval) >= issued_at") || retirement != strings.Contains(lead, "retired_at + '00:00:05'::interval) >= issued_at") {
				t.Fatal("replacement does not carry the lead on exactly the cross-database orderings", lead)
			}
			if retirement != strings.Contains(lead, "settled_at <= retired_at") {
				t.Fatal("replacement changed the same-clock settled/retired order", lead)
			}
			var rows string
			if err := db.QueryRow(ctx, `SELECT jsonb_agg(to_jsonb(t) ORDER BY flow_id)::text FROM oauth_rp.proxy_preview_bindings t`).Scan(&rows); err != nil || rows != before {
				t.Fatal("migration rewrote installed rows", err)
			}
			// The lead is admitted, and one second past it is refused.
			if _, err := db.Exec(ctx, settleLead, "preview-10", issued.Add(-identity.MaximumStampLead-3*time.Second)); !proxyPreviewRefused(err) {
				t.Fatal("settlement beyond the lead admitted", err)
			}
			if _, err := db.Exec(ctx, settleLead, "preview-10", issued.Add(-2*time.Second)); err != nil {
				t.Fatal("settlement within the lead refused", err)
			}
			if retirement {
				retire := `UPDATE oauth_rp.proxy_preview_bindings SET version=3,proof_ciphertext=NULL,settled_at=NULL,retirement_source_command_id=$2,retirement_source_version=1,retired_at=$3 WHERE flow_id=$1`
				if _, err := db.Exec(ctx, proxyPreviewLeadInsert, proxyPreviewLeadRow(40, issued)...); err != nil {
					t.Fatal(err)
				}
				if _, err := db.Exec(ctx, retire, "preview-40", bytes.Repeat([]byte{9}, 16), issued.Add(-identity.MaximumStampLead-3*time.Second)); !proxyPreviewRefused(err) {
					t.Fatal("retirement beyond the lead admitted", err)
				}
				if _, err := db.Exec(ctx, retire, "preview-40", bytes.Repeat([]byte{9}, 16), issued.Add(-2*time.Second)); err != nil {
					t.Fatal("retirement within the lead refused", err)
				}
			}
		})
	}
}

// TestProxyPreviewStoreSettlesAcrossDatabases settles a binding the
// production database issued ahead of the preview database, through the
// store's own statements, on the migrated table.
func TestProxyPreviewStoreSettlesAcrossDatabases(t *testing.T) {
	ctx, db := rpMigrationDatabase(t)
	var installed []migrations.Migration
	for _, source := range []migrations.Source{MigrationSource{Schema: "oauth_rp", Version: 100}, ProxyPreviewBindingMigrationSource{Schema: "oauth_rp", Version: 101}, ProxyPreviewClockLeadMigrationSource{Schema: "oauth_rp", Version: 102}} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := source.(MigrationSource); ok {
			history = history[:1]
		}
		installed = append(installed, history...)
	}
	proxyPreviewApply(t, ctx, db, installed)
	var now time.Time
	if err := db.QueryRow(ctx, `SELECT statement_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		lead    time.Duration
		settled bool
	}{
		{"production leads the preview database by 2s", 3 * time.Second, true},
		{"production trails the preview database", -2 * time.Second, true},
		{"production leads beyond the maximum stamp lead", identity.MaximumStampLead + 3*time.Second, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Whole-second issue times: a 3s offset leads by more than 2s.
			issued := now.Add(tc.lead).UTC().Truncate(time.Second)
			mark := byte(50 + int(tc.lead/time.Second))
			row := proxyPreviewLeadRow(mark, issued)
			if _, err := db.Exec(ctx, proxyPreviewLeadInsert, row...); err != nil {
				t.Fatal(err)
			}
			args := []any{row[0], row[1], row[2], row[3], row[4], row[5], row[6], row[7]}
			tag, err := db.Exec(ctx, settleProxyPreviewSQL("oauth_rp"), args...)
			if err != nil {
				t.Fatal("settle", err)
			}
			if got := tag.RowsAffected() == 1; got != tc.settled {
				t.Fatalf("settled=%v, want %v", got, tc.settled)
			}
			if !tc.settled {
				return
			}
			var version string
			if err := db.QueryRow(ctx, requireProxyPreviewSQL("oauth_rp", true), args[:7]...).Scan(&version); err != nil || version != "2" {
				t.Fatal("settled binding not readable across databases", version, err)
			}
		})
	}
}

// TestProxyPreviewRetirementAfterClockLeadFailsLoudly installs the clock lead
// on a populated base preview table and then attempts the preview retirement
// stages, which the plain retirement source does not support after the lead
// (ProxyPreviewLeadRetirementMigrationSource does). Its expand fails, and
// the installed constraints and rows are unchanged afterwards.
func TestProxyPreviewRetirementAfterClockLeadFailsLoudly(t *testing.T) {
	issued := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	ctx, db := rpMigrationDatabase(t)
	var installed []migrations.Migration
	for _, source := range []migrations.Source{MigrationSource{Schema: "oauth_rp", Version: 100}, ProxyPreviewBindingMigrationSource{Schema: "oauth_rp", Version: 101}} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := source.(MigrationSource); ok {
			history = history[:1]
		}
		installed = append(installed, history...)
	}
	proxyPreviewApply(t, ctx, db, installed)
	for _, mark := range []byte{10, 20} {
		if _, err := db.Exec(ctx, proxyPreviewLeadInsert, proxyPreviewLeadRow(mark, issued)...); err != nil {
			t.Fatal("populate", err)
		}
	}
	if _, err := db.Exec(ctx, `UPDATE oauth_rp.proxy_preview_bindings SET version=2,proof_ciphertext=NULL,settled_at=$2 WHERE flow_id=$1`, "preview-20", issued.Add(-2*time.Second)); !proxyPreviewRefused(err) {
		t.Fatal("base check admitted a settlement before the issue time", err)
	}
	lead, err := (ProxyPreviewClockLeadMigrationSource{Schema: "oauth_rp", Version: 102}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	proxyPreviewApply(t, ctx, db, lead)
	// A settlement within the lead, which only the clock lead admits.
	if _, err := db.Exec(ctx, `UPDATE oauth_rp.proxy_preview_bindings SET version=2,proof_ciphertext=NULL,settled_at=$2 WHERE flow_id=$1`, "preview-20", issued.Add(-2*time.Second)); err != nil {
		t.Fatal("settlement within the lead refused", err)
	}
	snapshot := func() (string, map[string]string, string) {
		var rows, columns string
		if err := db.QueryRow(ctx, `SELECT jsonb_agg(to_jsonb(t) ORDER BY flow_id)::text FROM oauth_rp.proxy_preview_bindings t`).Scan(&rows); err != nil {
			t.Fatal(err)
		}
		if err := db.QueryRow(ctx, `SELECT string_agg(attname, ',' ORDER BY attnum) FROM pg_attribute WHERE attrelid='oauth_rp.proxy_preview_bindings'::regclass AND attnum>0 AND NOT attisdropped`).Scan(&columns); err != nil {
			t.Fatal(err)
		}
		return rows, proxyPreviewChecks(t, ctx, db), columns
	}
	rowsBefore, checksBefore, columnsBefore := snapshot()
	if _, ok := checksBefore[proxyPreviewClockLeadShape]; !ok {
		t.Fatal("clock lead not installed", checksBefore)
	}
	retirement, err := (ProxyRetirementMigrationSource{Schema: "oauth_rp", Version: 105, Kind: kernel.OAuthProxyRetirePreview}).Load(ctx)
	if err != nil || len(retirement) != 2 {
		t.Fatal("load preview retirement", err)
	}
	tx, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, expandErr := tx.Exec(ctx, retirement[0].UpSQL())
	_ = tx.Rollback(ctx)
	var pg *pgconn.PgError
	if !errors.As(expandErr, &pg) || pg.Code != "42704" || !strings.Contains(pg.Message, proxyPreviewBaseShape) {
		t.Fatal("retirement after the clock lead did not fail loudly on the missing base check", expandErr)
	}
	t.Log("retirement expand after the clock lead:", pg.Code, pg.Message)
	// The validation stage has nothing to validate without its expand.
	tx, err = db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, validateErr := tx.Exec(ctx, retirement[1].UpSQL())
	_ = tx.Rollback(ctx)
	if validateErr == nil {
		t.Fatal("retirement validation succeeded without its expand")
	}
	rowsAfter, checksAfter, columnsAfter := snapshot()
	if rowsAfter != rowsBefore || columnsAfter != columnsBefore || len(checksAfter) != len(checksBefore) {
		t.Fatal("failed retirement changed the installed table", checksAfter)
	}
	for name, def := range checksBefore {
		if checksAfter[name] != def {
			t.Fatal("failed retirement changed constraint", name, checksAfter[name])
		}
	}
}

// TestProxyPreviewClockLeadRefusesAForeignCheck installs a same-named check
// that this migration did not add. Every stage refuses it with SQLSTATE 55000
// and changes nothing, so the original shape check is never dropped. A genuine
// history still reruns every stage.
func TestProxyPreviewClockLeadRefusesAForeignCheck(t *testing.T) {
	issued := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	install := func(t *testing.T) (context.Context, *pgx.Conn, []migrations.Migration) {
		t.Helper()
		ctx, db := rpMigrationDatabase(t)
		var installed []migrations.Migration
		for _, source := range []migrations.Source{MigrationSource{Schema: "oauth_rp", Version: 100}, ProxyPreviewBindingMigrationSource{Schema: "oauth_rp", Version: 101}} {
			history, err := source.Load(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := source.(MigrationSource); ok {
				history = history[:1]
			}
			installed = append(installed, history...)
		}
		proxyPreviewApply(t, ctx, db, installed)
		if _, err := db.Exec(ctx, proxyPreviewLeadInsert, proxyPreviewLeadRow(10, issued)...); err != nil {
			t.Fatal("populate", err)
		}
		lead, err := (ProxyPreviewClockLeadMigrationSource{Schema: "oauth_rp", Version: 103}).Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return ctx, db, lead
	}
	t.Run("foreign check", func(t *testing.T) {
		ctx, db, lead := install(t)
		if _, err := db.Exec(ctx, `ALTER TABLE oauth_rp.proxy_preview_bindings ADD CONSTRAINT proxy_preview_bindings_clock_lead_shape CHECK (true)`); err != nil {
			t.Fatal(err)
		}
		before := proxyPreviewChecks(t, ctx, db)
		for _, stage := range lead {
			tx, err := db.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			_, err = tx.Exec(ctx, stage.UpSQL())
			_ = tx.Rollback(ctx)
			var refused *pgconn.PgError
			if !errors.As(err, &refused) || refused.Code != "55000" || !strings.Contains(refused.Message, "is not the check this migration installed") {
				t.Fatal("stage adopted a foreign replacement check", stage.Name(), err)
			}
			t.Logf("%s refused: %v", stage.Name(), err)
		}
		if after := proxyPreviewChecks(t, ctx, db); !maps.Equal(before, after) {
			t.Fatal("refused stages changed the installed checks", before, after)
		}
	})
	t.Run("genuine rerun", func(t *testing.T) {
		ctx, db, lead := install(t)
		for _, stage := range lead {
			proxyPreviewApply(t, ctx, db, []migrations.Migration{stage, stage})
		}
		checks := proxyPreviewChecks(t, ctx, db)
		if !strings.HasPrefix(checks[proxyPreviewClockLeadShape], "true ") || checks[proxyPreviewBaseShape] != "" {
			t.Fatal("genuine history did not finish", checks)
		}
	})
}
