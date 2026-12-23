//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

type velocityAuditMigrationFiles struct{ fs.FS }

func (f velocityAuditMigrationFiles) ReadDir(ctx context.Context, path string, limits migrations.SourceDirectoryLimits) ([]migrations.SourceEntry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	entries, err := fs.ReadDir(f.FS, path)
	if err != nil {
		return nil, err
	}
	if len(entries) > limits.MaxEntries {
		return nil, migrations.ErrSourceLimit
	}
	var result []migrations.SourceEntry
	total := 0
	for _, entry := range entries {
		name := entry.Name()
		if len(name) > limits.MaxNameBytes || len(name) > limits.MaxTotalNameBytes-total {
			return nil, migrations.ErrSourceLimit
		}
		total += len(name)
		result = append(result, migrations.SourceEntry{Name: name, Directory: entry.IsDir()})
	}
	return result, ctx.Err()
}

func (f velocityAuditMigrationFiles) ReadFile(ctx context.Context, path string, limit int) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	file, err := f.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() < 0 || info.Size() > int64(limit) {
		return nil, migrations.ErrSourceLimit
	}
	wire, err := io.ReadAll(io.LimitReader(file, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	if len(wire) > limit {
		return nil, migrations.ErrSourceLimit
	}
	return wire, ctx.Err()
}

func velocityUnavailableAuditFixture(t *testing.T) (context.Context, VelocityJournalConfig, string, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	t.Cleanup(cancel)
	dsn := os.Getenv("IDENTITY_RISK_POSTGRES_TEST_DSN")
	c, err := pgx.ParseConfig(dsn)
	if dsn == "" || err != nil || c.Host != "127.0.0.1" || c.Database != "identity_test" {
		t.Fatal("explicit disposable loopback primary required")
	}
	admin, err := pgx.ConnectConfig(ctx, c)
	if err != nil {
		t.Fatal("owned primary unavailable", err)
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if err := admin.Close(cleanup); err != nil {
			t.Error("owned admin cleanup", err)
		}
	})
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	name := "velocity_audit_" + string(id)
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{name}.Sanitize()); err != nil {
		t.Fatal("owned database creation", err)
	}
	t.Cleanup(func() {
		// Vet first, so the drop keeps its own cleanup budget.
		vetRiskDatabase(t, name)
		cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if _, err := admin.Exec(cleanup, "DROP DATABASE "+pgx.Identifier{name}.Sanitize()); err != nil {
			t.Error("owned database cleanup", err)
		}
		if _, err := admin.Exec(cleanup, "DROP ROLE audit_writer,audit_reader,audit_retention"); err != nil {
			t.Error("owned audit-role cleanup", err)
		}
	})
	pool, err := database.Connect(ctx, database.Config{DSN: dsn, MaxConns: 4, Configure: func(config *database.PoolConfig) error { config.ConnConfig.Database = name; return nil }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if err := pool.Close(cleanup); err != nil {
			t.Error("owned pool cleanup", err)
		}
	})
	base := VelocityPublicationMigrationSource{Base: VelocityCoverageMigrationSource{Base: VelocityAppliedMigrationSource{Base: VelocityReplayMigrationSource{Base: VelocityIntegrityMigrationSource{Base: VelocityIntentMigrationSource{Base: VelocityMigrationSource{Base: CounterMigrationSource{Base: ReservationMigrationSource{Base: IssuanceIDMigrationSource{Base: MigrationSource{Schema: "risk_store", Version: 20}, Version: 21}, Version: 22}, Version: 23}, Version: 24}, Version: 25}, Version: 26}, Version: 27}, Version: 28}, Version: 29}, Version: 30}
	source, err := migrations.NewFSSource(velocityAuditMigrationFiles{auditpg.Migrations()}, ".")
	if err != nil {
		t.Fatal(err)
	}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer velocityRollback(tx)
	if _, err := tx.Exec(ctx, auditpg.FreshInstallPreflightSQL()); err != nil {
		t.Fatal("owned audit roles", err)
	}
	for _, source := range []migrations.Source{kernel.MigrationSource{}, VelocityActivationMigrationSource{Base: base, Version: 31}, source} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range history {
			if _, err := tx.Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("existing migration unavailable", step.Version(), err)
			}
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	config := protectedConfig(t).CommandCounters
	return ctx, VelocityJournalConfig{Pool: pool, Schema: "risk_store", Namespace: "velocity-audit", JournalKey: wrappingKey(5), Policy: config.Policy, Keys: config.Keys, Timeout: 2 * time.Second}, dsn, name
}

func TestVelocityUnavailableAuditSharesNativeTransaction(t *testing.T) {
	ctx, config, dsn, databaseName := velocityUnavailableAuditFixture(t)
	for index, mode := range []string{"commit-and-replay", "audit-failure", "native-failure", "lost-commit-ack", "cancelled", "foreign-owner", "default-unchanged"} {
		t.Run(mode, func(t *testing.T) {
			selected := config
			var fault *commitAckFault
			if mode == "lost-commit-ack" {
				selected.Pool, fault = newCommitAckPool(t, ctx, dsn, databaseName, nil)
			}
			journal, err := NewVelocityJournal(selected)
			if err != nil {
				t.Fatal(err)
			}
			tenantID, err := identity.NewCommandID()
			if err != nil {
				t.Fatal(err)
			}
			tenant := identity.TenantID(tenantID)
			// Real primary activation/transaction custody; only the pre-existing
			// native confirmation fixture is simulated, not Valkey interoperability.
			f := prepareEmptyVelocityActivation(t, ctx, journal, string(tenant), [16]byte{byte(index + 1)}, 20*time.Second)
			healthy, err := f.activate(ctx)
			if err != nil {
				t.Fatal(err)
			}
			command, err := identity.NewCommandID()
			if err != nil {
				t.Fatal(err)
			}
			attribution := VelocityUnavailableAuditInput{CommandID: command, CorrelationID: command, WorkerActorID: identity.SubjectID(command), PolicyID: string(command)}
			original, err := f.r.PrepareUnavailableAudit(ctx, healthy, attribution)
			if err != nil || original.EventID() == "" {
				t.Fatal("prepare exact original unavailable audit", err)
			}
			epoch := func() map[string]any {
				t.Helper()
				var raw string
				if err := config.Pool.Raw().QueryRow(ctx, `SELECT to_jsonb(e)::text FROM risk_store.velocity_epochs e WHERE tenant_id=$1 AND namespace_digest=$2 AND epoch=$3`, tenant, journal.state.namespace, f.l.state.epoch[:]).Scan(&raw); err != nil {
					t.Fatal(err)
				}
				var state map[string]any
				if err := json.Unmarshal([]byte(raw), &state); err != nil {
					t.Fatal(err)
				}
				return state
			}
			auditCount := func() int {
				t.Helper()
				var count int
				if err := config.Pool.Raw().QueryRow(ctx, `SELECT count(*) FROM audit.records WHERE record_id=$1`, original.EventID()).Scan(&count); err != nil {
					t.Fatal(err)
				}
				return count
			}
			before := epoch()
			if mode == "audit-failure" {
				if _, err := config.Pool.Raw().Exec(ctx, `CREATE FUNCTION audit.fail_velocity_audit() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RAISE EXCEPTION 'synthetic audit rollback'; END$$;
CREATE TRIGGER fail_velocity_audit BEFORE INSERT ON audit.records FOR EACH ROW EXECUTE FUNCTION audit.fail_velocity_audit()`); err != nil {
					t.Fatal(err)
				}
				defer func() {
					if _, err := config.Pool.Raw().Exec(ctx, `DROP TRIGGER fail_velocity_audit ON audit.records; DROP FUNCTION audit.fail_velocity_audit()`); err != nil {
						t.Error(err)
					}
				}()
			}
			if mode == "native-failure" {
				// Fail only after the actual canonical audit is visible inside
				// the transition transaction; rollback must remove that event too.
				if _, err := config.Pool.Raw().Exec(ctx, `CREATE FUNCTION risk_store.fail_audited_unavailable() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN
IF EXISTS(SELECT 1 FROM audit.records WHERE tenant_id=NEW.tenant_id AND action='identity.risk_valkey.mark_unavailable') THEN RAISE EXCEPTION 'synthetic native rollback after audit'; END IF;
RETURN NEW; END$$;
CREATE TRIGGER fail_audited_unavailable BEFORE UPDATE ON risk_store.velocity_epochs FOR EACH ROW WHEN(NEW.state='unavailable') EXECUTE FUNCTION risk_store.fail_audited_unavailable()`); err != nil {
					t.Fatal(err)
				}
				defer func() {
					if _, err := config.Pool.Raw().Exec(ctx, `DROP TRIGGER fail_audited_unavailable ON risk_store.velocity_epochs; DROP FUNCTION risk_store.fail_audited_unavailable()`); err != nil {
						t.Error(err)
					}
				}()
			}
			if fault != nil {
				fault.velocityInvalidate.Store(&f.l.state.epoch)
			}
			switch mode {
			case "cancelled":
				cancelled, cancel := context.WithCancel(ctx)
				cancel()
				err = f.r.InvalidateHealthyAudited(cancelled, original)
				if !errors.Is(err, context.Canceled) {
					t.Fatal("invalidation lost caller cancellation", err)
				}
			case "foreign-owner":
				foreign := VelocityRecovery{state: &velocityRecovery{journal: journal.state}}
				err = foreign.InvalidateHealthyAudited(ctx, original)
			case "default-unchanged":
				err = f.r.InvalidateHealthy(ctx, healthy)
			default:
				err = f.r.InvalidateHealthyAudited(ctx, original)
			}
			if mode == "audit-failure" || mode == "native-failure" || mode == "cancelled" || mode == "foreign-owner" {
				if err == nil || !reflect.DeepEqual(before, epoch()) || auditCount() != 0 || f.r.CheckHealthy(ctx, healthy) != nil {
					t.Fatal("failed/denied audit invalidated native health or persisted an event", err)
				}
				return
			}
			if mode == "lost-commit-ack" {
				var unknown identity.UnknownCommitError
				if !errors.As(err, &unknown) || unknown.CommandID != command || fault.hits.Load() != 1 {
					t.Fatal("lost native commit acknowledgement fabricated an outcome", err)
				}
				fault.velocityInvalidate.Store(nil)
			} else if err != nil {
				t.Fatal("native unavailable transition failed", err)
			}
			before["state"], before["healthy_at"] = "unavailable", nil
			if !reflect.DeepEqual(before, epoch()) || f.r.CheckHealthy(ctx, healthy) == nil {
				t.Fatal("native invalidation changed original generation, expiry, cut or admission")
			}
			if mode == "default-unchanged" {
				if auditCount() != 0 {
					t.Fatal("default invalidation implicitly emitted the selected event")
				}
				return
			}
			if auditCount() != 1 {
				t.Fatal("native invalidation and audit did not commit together")
			}
			var raw []byte
			if err := config.Pool.Raw().QueryRow(ctx, `SELECT canonical_record FROM audit.records WHERE record_id=$1`, original.EventID()).Scan(&raw); err != nil {
				t.Fatal(err)
			}
			record, err := audit.ParseCanonicalJSON(raw, audit.DefaultLimits())
			if err != nil || record.Action() != "identity.risk_valkey.mark_unavailable" || record.Subject().ID() != base64.RawURLEncoding.EncodeToString(f.l.state.epoch[:]) || record.Context().TenantID() != string(tenant) || record.Attributes()["command.id"] != string(command) || record.Attributes()["retention.class"] != "protected" || !record.Changes().Redacted() || len(record.Attributes()) != 5 {
				t.Fatal("durable native audit lost canonical scope or leaked native fields", err)
			}
			if err := f.r.InvalidateHealthyAudited(ctx, original); err != nil || auditCount() != 1 || !reflect.DeepEqual(before, epoch()) {
				t.Fatal("exact original audit reconciliation changed its transition or event", err)
			}
			fresh, err := f.r.PrepareUnavailableAudit(ctx, healthy, attribution)
			if err != nil {
				t.Fatal(err)
			}
			var conflict identity.ConflictError
			if err := f.r.InvalidateHealthyAudited(ctx, fresh); !errors.As(err, &conflict) || auditCount() != 1 || !reflect.DeepEqual(before, epoch()) {
				t.Fatal("fresh audit on unavailable epoch invented another transition", err)
			}
			var freshCount int
			if err := config.Pool.Raw().QueryRow(ctx, `SELECT count(*) FROM audit.records WHERE record_id=$1`, fresh.EventID()).Scan(&freshCount); err != nil || freshCount != 0 {
				t.Fatal("rejected fresh event survived rollback", err)
			}
		})
	}
}
