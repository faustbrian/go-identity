//go:build integration

package postgres

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// proxyPreviewLeadRetirementBase installs the base preview table and
// populates an open and a settled binding.
func proxyPreviewLeadRetirementBase(t *testing.T, issued time.Time) (context.Context, *pgx.Conn) {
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
	for _, mark := range []byte{10, 20} {
		if _, err := db.Exec(ctx, proxyPreviewLeadInsert, proxyPreviewLeadRow(mark, issued)...); err != nil {
			t.Fatal("populate", err)
		}
	}
	if _, err := db.Exec(ctx, `UPDATE oauth_rp.proxy_preview_bindings SET version=2,proof_ciphertext=NULL,settled_at=$2 WHERE flow_id=$1`, "preview-20", issued.Add(time.Second)); err != nil {
		t.Fatal("populate settlement", err)
	}
	return ctx, db
}

func proxyPreviewLoad(t *testing.T, ctx context.Context, source migrations.Source) []migrations.Migration {
	t.Helper()
	history, err := source.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return history
}

func proxyPreviewRows(t *testing.T, ctx context.Context, db *pgx.Conn) string {
	t.Helper()
	var rows string
	if err := db.QueryRow(ctx, `SELECT jsonb_agg(to_jsonb(t) - 'retirement_source_command_id' - 'retirement_source_version' - 'retired_at' ORDER BY flow_id)::text FROM oauth_rp.proxy_preview_bindings t`).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	return rows
}

// proxyPreviewAssertLeadRetirement requires the final lead retirement shape:
// a settlement or retirement up to identity.MaximumStampLead before issued_at
// is admitted, and one 3s beyond the lead is refused.
func proxyPreviewAssertLeadRetirement(t *testing.T, ctx context.Context, db *pgx.Conn, issued time.Time) {
	t.Helper()
	checks := proxyPreviewChecks(t, ctx, db)
	lead := checks[proxyPreviewClockLeadShape]
	if !strings.HasPrefix(lead, "true ") || !strings.Contains(lead, "((settled_at + '00:00:05'::interval) >= issued_at)") || !strings.Contains(lead, "((retired_at + '00:00:05'::interval) >= issued_at)") || !strings.Contains(lead, "settled_at <= retired_at") {
		t.Fatal("final check is not the validated retirement shape with the lead", checks)
	}
	for _, gone := range []string{proxyPreviewBaseShape, proxyPreviewRetirementShape, proxyPreviewLeadRetirementShape} {
		if _, ok := checks[gone]; ok {
			t.Fatal("superseded shape check left behind", gone, checks)
		}
	}
	settle := `UPDATE oauth_rp.proxy_preview_bindings SET version=2,proof_ciphertext=NULL,settled_at=$2 WHERE flow_id=$1`
	retire := `UPDATE oauth_rp.proxy_preview_bindings SET version=3,proof_ciphertext=NULL,settled_at=NULL,retirement_source_command_id=$2,retirement_source_version=1,retired_at=$3 WHERE flow_id=$1`
	for _, mark := range []byte{30, 40} {
		if _, err := db.Exec(ctx, proxyPreviewLeadInsert, proxyPreviewLeadRow(mark, issued)...); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(ctx, settle, "preview-30", issued.Add(-identity.MaximumStampLead-3*time.Second)); !proxyPreviewRefused(err) {
		t.Fatal("settlement beyond the lead admitted", err)
	}
	if _, err := db.Exec(ctx, settle, "preview-30", issued.Add(-2*time.Second)); err != nil {
		t.Fatal("settlement within the lead refused", err)
	}
	if _, err := db.Exec(ctx, retire, "preview-40", bytes.Repeat([]byte{9}, 16), issued.Add(-identity.MaximumStampLead-3*time.Second)); !proxyPreviewRefused(err) {
		t.Fatal("retirement beyond the lead admitted", err)
	}
	if _, err := db.Exec(ctx, retire, "preview-40", bytes.Repeat([]byte{9}, 16), issued.Add(-2*time.Second)); err != nil {
		t.Fatal("retirement within the lead refused", err)
	}
}

// TestProxyPreviewLeadRetirementAfterClockLead enables retirement on a
// populated table that already has the clock lead. Every stage applies and
// reapplies; afterwards the table has the retirement shape with the lead, its
// rows are unchanged, and the clock-lead history reruns without changes.
func TestProxyPreviewLeadRetirementAfterClockLead(t *testing.T) {
	issued := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	ctx, db := proxyPreviewLeadRetirementBase(t, issued)
	lead := proxyPreviewLoad(t, ctx, ProxyPreviewClockLeadMigrationSource{Schema: "oauth_rp", Version: 102})
	proxyPreviewApply(t, ctx, db, lead)
	before, checksBefore := proxyPreviewRows(t, ctx, db), proxyPreviewChecks(t, ctx, db)
	t.Log("checks before:", checksBefore)
	retirement := proxyPreviewLoad(t, ctx, ProxyPreviewLeadRetirementMigrationSource{Schema: "oauth_rp", Version: 105})
	if len(retirement) != 3 {
		t.Fatal("lead retirement is not three stages")
	}
	for i, m := range retirement {
		if m.Version() != migrations.Version(105+i) || m.DownSQL() != "" {
			t.Fatal("stage lost its allocation", m.Name())
		}
		proxyPreviewApply(t, ctx, db, []migrations.Migration{m, m})
		checks := proxyPreviewChecks(t, ctx, db)
		t.Logf("after %s: %v", m.Name(), checks)
		switch i {
		case 0:
			if !strings.HasPrefix(checks[proxyPreviewLeadRetirementShape], "false ") || checks[proxyPreviewClockLeadShape] != checksBefore[proxyPreviewClockLeadShape] {
				t.Fatal("expand did not add the replacement NOT VALID beside the clock lead", checks)
			}
		case 1:
			if !strings.HasPrefix(checks[proxyPreviewLeadRetirementShape], "true ") || checks[proxyPreviewClockLeadShape] != checksBefore[proxyPreviewClockLeadShape] {
				t.Fatal("validate did not validate the replacement beside the clock lead", checks)
			}
		}
	}
	proxyPreviewApply(t, ctx, db, retirement)
	if rows := proxyPreviewRows(t, ctx, db); rows != before {
		t.Fatal("lead retirement rewrote installed rows")
	}
	final := proxyPreviewChecks(t, ctx, db)
	proxyPreviewApply(t, ctx, db, lead)
	if after := proxyPreviewChecks(t, ctx, db); !maps.Equal(final, after) {
		t.Fatal("the clock-lead history changed the lead retirement shape", final, after)
	}
	proxyPreviewAssertLeadRetirement(t, ctx, db, issued)
}

// TestProxyPreviewRetirementThenClockLead covers enabling retirement before
// the lead in both supported ways: the plain preview retirement followed by
// the clock lead, and the lead retirement on the base check followed by the
// clock lead, which then changes nothing.
func TestProxyPreviewRetirementThenClockLead(t *testing.T) {
	issued := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	t.Run("plain retirement then clock lead", func(t *testing.T) {
		ctx, db := proxyPreviewLeadRetirementBase(t, issued)
		proxyPreviewApply(t, ctx, db, proxyPreviewLoad(t, ctx, ProxyRetirementMigrationSource{Schema: "oauth_rp", Version: 102, Kind: kernel.OAuthProxyRetirePreview}))
		proxyPreviewApply(t, ctx, db, proxyPreviewLoad(t, ctx, ProxyPreviewClockLeadMigrationSource{Schema: "oauth_rp", Version: 104}))
		proxyPreviewAssertLeadRetirement(t, ctx, db, issued)
	})
	t.Run("lead retirement on the base check then clock lead", func(t *testing.T) {
		ctx, db := proxyPreviewLeadRetirementBase(t, issued)
		before := proxyPreviewRows(t, ctx, db)
		retirement := proxyPreviewLoad(t, ctx, ProxyPreviewLeadRetirementMigrationSource{Schema: "oauth_rp", Version: 102})
		for _, m := range retirement {
			proxyPreviewApply(t, ctx, db, []migrations.Migration{m, m})
		}
		if rows := proxyPreviewRows(t, ctx, db); rows != before {
			t.Fatal("lead retirement rewrote installed rows")
		}
		final := proxyPreviewChecks(t, ctx, db)
		t.Log("after lead retirement on the base check:", final)
		proxyPreviewApply(t, ctx, db, proxyPreviewLoad(t, ctx, ProxyPreviewClockLeadMigrationSource{Schema: "oauth_rp", Version: 105}))
		if after := proxyPreviewChecks(t, ctx, db); !maps.Equal(final, after) {
			t.Fatal("the clock lead after lead retirement changed the checks", final, after)
		}
		proxyPreviewAssertLeadRetirement(t, ctx, db, issued)
	})
}

// TestProxyPreviewLeadRetirementRefusesForeignAndPlainShapes refuses a
// same-named temporary check it did not add (SQLSTATE 55000), and a table that
// already has the plain retirement shape, without changing either table.
func TestProxyPreviewLeadRetirementRefusesForeignAndPlainShapes(t *testing.T) {
	issued := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name, code, message string
		prepare             func(t *testing.T, ctx context.Context, db *pgx.Conn)
	}{
		{"foreign temporary check", "55000", "is not the check this migration installed", func(t *testing.T, ctx context.Context, db *pgx.Conn) {
			if _, err := db.Exec(ctx, `ALTER TABLE oauth_rp.proxy_preview_bindings ADD CONSTRAINT `+proxyPreviewLeadRetirementShape+` CHECK (true)`); err != nil {
				t.Fatal(err)
			}
		}},
		{"plain retirement shape", "P0001", "already has the plain retirement shape", func(t *testing.T, ctx context.Context, db *pgx.Conn) {
			proxyPreviewApply(t, ctx, db, proxyPreviewLoad(t, ctx, ProxyRetirementMigrationSource{Schema: "oauth_rp", Version: 102, Kind: kernel.OAuthProxyRetirePreview}))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, db := proxyPreviewLeadRetirementBase(t, issued)
			tc.prepare(t, ctx, db)
			before := proxyPreviewChecks(t, ctx, db)
			for _, stage := range proxyPreviewLoad(t, ctx, ProxyPreviewLeadRetirementMigrationSource{Schema: "oauth_rp", Version: 110}) {
				tx, err := db.Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				_, err = tx.Exec(ctx, stage.UpSQL())
				_ = tx.Rollback(ctx)
				var refused *pgconn.PgError
				if !errors.As(err, &refused) || refused.Code != tc.code || !strings.Contains(refused.Message, tc.message) {
					t.Fatal("stage did not refuse", stage.Name(), err)
				}
			}
			if after := proxyPreviewChecks(t, ctx, db); !maps.Equal(before, after) {
				t.Fatal("refused stages changed the installed checks", before, after)
			}
		})
	}
}
