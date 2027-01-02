//go:build integration

package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identitypostgres "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// The original counter key readers read the retained key versions of the
// exact charge back from PostgreSQL, report a missing charge as not found,
// and refuse a charge retained under another policy or a key version this
// repository no longer retains.
func TestOriginalCounterKeysReadRetainedVersions(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	t.Cleanup(cancel)
	dsn := os.Getenv("IDENTITY_RISK_POSTGRES_TEST_DSN")
	c, err := pgx.ParseConfig(dsn)
	if dsn == "" || err != nil || c.Host != "127.0.0.1" || c.Database != "identity_test" {
		t.Fatal("explicit task-owned loopback database required")
	}
	admin, err := pgx.ConnectConfig(ctx, c)
	if err != nil {
		t.Fatal("fixture connection unavailable")
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if err := admin.Close(cleanup); err != nil {
			t.Error("admin cleanup failed")
		}
	})
	id, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	name := "alias_history_" + strings.ReplaceAll(string(id), "-", "_")
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{name}.Sanitize()); err != nil {
		t.Fatal("fixture creation unavailable")
	}
	t.Cleanup(func() {
		vetRiskDatabase(t, name)
		cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if _, err := admin.Exec(cleanup, "DROP DATABASE "+pgx.Identifier{name}.Sanitize()); err != nil {
			t.Error("fixture cleanup failed")
		}
	})
	pool, err := database.Connect(ctx, database.Config{DSN: dsn, MaxConns: 4, Configure: func(c *database.PoolConfig) error { c.ConnConfig.Database = name; return nil }})
	if err != nil {
		t.Fatal("fixture pool unavailable")
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if err := pool.Close(cleanup); err != nil {
			t.Error("pool cleanup failed")
		}
	})
	kernel, err := (identitypostgres.MigrationSource{}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	counters, err := (CounterMigrationSource{Base: ReservationMigrationSource{Base: IssuanceIDMigrationSource{Base: MigrationSource{Schema: "risk_store", Version: 20}, Version: 21}, Version: 22}, Version: 23}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	keyVersions, err := (CounterKeyVersionMigrationSource{Schema: "risk_store", Version: 24}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range append(append(kernel, counters...), keyVersions...) {
		if _, err := pool.Raw().Exec(ctx, m.UpSQL()); err != nil {
			t.Fatal("install migration", m.Version(), err)
		}
	}
	older, _ := risk.NewCounterDigestKey(7, bytes.Repeat([]byte{0x31}, 32))
	newer, _ := risk.NewCounterDigestKey(8, bytes.Repeat([]byte{0x32}, 32))
	config := protectedConfig(t, newer, older)
	config.RetainCounterKeyVersions = true
	repository, err := NewRepository(config)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Truncate(time.Microsecond)
	binding := func(command string) identity.CommandBinding {
		return identity.CommandBinding{CommandID: identity.CommandID(command), TenantID: "tenant", UserID: "subject", ActorID: "subject", ActorKind: authorization.SubjectUser, OperationID: "identity.account.unlink", SchemaID: "identity-account", SchemaVersion: 1, RecordID: "link", PolicyVersion: repository.policy}
	}
	charge := func(policy, versions string) identity.CommandBinding {
		t.Helper()
		command, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		b := binding(string(command))
		raw, _ := base64.RawURLEncoding.DecodeString(string(command))
		sum := bytes.Repeat([]byte{1}, 32)
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES($1,$2,$3,$4,1,$5)`, raw, string(b.TenantID), b.OperationID, sum, []byte{1}); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES($1,$2,$3)`, raw, string(b.TenantID), b.OperationID); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO risk_store.counter_charges(command_id,tenant_id,operation,command_fingerprint,counter_fingerprint,policy_version,generation,allowed,observed_at,prepared_at,key_versions) VALUES($1,$2,$3,$4,$4,$5::numeric,1,true,$6,$6,$7::bigint[])`, raw, string(b.TenantID), b.OperationID, sum, policy, at, versions); err != nil {
			t.Fatal(err)
		}
		return b
	}
	current := charge("3", "{8,7}")
	versions, found, err := repository.OriginalAccountUnlinkCounterKeys(ctx, pool, current, at, time.Second)
	if err != nil || !found || !slices.Equal(versions, []uint32{8, 7}) {
		t.Fatal("the retained key versions were not read back", versions, found, err)
	}
	missing, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	if versions, found, err := repository.OriginalAccountUnlinkCounterKeys(ctx, pool, binding(string(missing)), at, time.Second); err != nil || found || versions != nil {
		t.Fatal("a missing charge was found", versions, found, err)
	}
	foreign := charge("4", "{8,7}")
	if _, _, err := repository.OriginalAccountUnlinkCounterKeys(ctx, pool, foreign, at, time.Second); !errors.Is(err, risk.ErrInvalidCounterCommand) {
		t.Fatal("a charge under another policy was accepted", err)
	}
	unretained := charge("3", "{9,7}")
	if _, _, err := repository.OriginalAccountUnlinkCounterKeys(ctx, pool, unretained, at, time.Second); !errors.Is(err, risk.ErrInvalidCounterCommand) {
		t.Fatal("a charge under a key version this repository does not retain was accepted", err)
	}
}
