//go:build integration

package passwordpostgres_test

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	passworddb "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
)

var consumptionPurposeOrder = []string{"identity.user.anonymize", "identity.deletion.request", "identity.organization.delete", "identity.mfa.security-key-register-options"}

// The runtime purpose source composes the same admitted set whatever order
// purposes are enabled in, after a purpose-baked history already installed
// one, and when the same purpose is applied twice. A consumed proof installed
// before the expansion stays valid, and an unlisted purpose stays refused.
func TestConsumptionPurposeMigrationIsOrderIndependent(t *testing.T) {
	cases := map[string]func(t *testing.T, ctx context.Context, owned *migrationdb.Backend, nextVersion func() migrations.Version){
		"forward": func(t *testing.T, ctx context.Context, owned *migrationdb.Backend, next func() migrations.Version) {
			for _, purpose := range consumptionPurposeOrder {
				applyConsumptionPurpose(t, ctx, owned, purpose, next)
			}
		},
		"reverse and repeated": func(t *testing.T, ctx context.Context, owned *migrationdb.Backend, next func() migrations.Version) {
			for i := len(consumptionPurposeOrder) - 1; i >= 0; i-- {
				applyConsumptionPurpose(t, ctx, owned, consumptionPurposeOrder[i], next)
			}
			applyConsumptionPurpose(t, ctx, owned, consumptionPurposeOrder[1], next)
		},
	}
	for name, apply := range cases {
		t.Run(name, func(t *testing.T) {
			ctx, conn, owned, next := consumptionPurposeDatabase(t, nil)
			apply(t, ctx, owned, next)
			assertConsumptionPurposes(t, ctx, conn, consumptionPurposeOrder)
		})
	}
	t.Run("native after runtime is caught at readiness", func(t *testing.T) {
		ctx, conn, owned, next := consumptionPurposeDatabase(t, nil)
		runtime := consumptionPurposeOrder[:2]
		for _, purpose := range runtime {
			applyConsumptionPurpose(t, ctx, owned, purpose, next)
		}
		pool, err := database.Connect(ctx, database.Config{DSN: conn.Config().ConnString(), MaxConns: 2})
		if err != nil {
			t.Fatal(err)
		}
		if err := kernel.ResolveIssuancePrivacy(ctx, pool); err != nil {
			t.Fatal("resolve issuance privacy", err)
		}
		t.Cleanup(func() { _ = pool.Close(context.Background()) })
		if err := passworddb.RequireConsumptionPurposes(ctx, pool, "identity_password", runtime); err != nil {
			t.Fatal("installed runtime purposes not admitted", err)
		}
		if err := passworddb.RequireConsumptionPurposes(ctx, pool, "identity_password", consumptionPurposeOrder); !errors.As(err, new(identity.ForbiddenError)) {
			t.Fatal("a purpose never installed passed readiness", err)
		}
		// A native fixed-list replacement appended after the runtime purposes
		// drops them while their histories stay applied; readiness refuses.
		native := passworddb.ActionReauthenticationMigrationSource{Base: passworddb.MigrationSource{}, Version: 900}
		runner, err := migrations.NewRunner(native, owned)
		if err != nil {
			t.Fatal("native replacement rejected", err)
		}
		if _, err := runner.Up(ctx); err != nil {
			t.Fatal("native replacement install failed", err)
		}
		if err := passworddb.RequireConsumptionPurposes(ctx, pool, "identity_password", runtime); !errors.As(err, new(identity.ForbiddenError)) {
			t.Fatal("readiness missed runtime purposes a native replacement dropped", err)
		}
	})
	t.Run("dropped staging cannot complete; a fresh namespace recovers", func(t *testing.T) {
		ctx, conn, owned, next := consumptionPurposeDatabase(t, nil)
		purpose := consumptionPurposeOrder[2]
		source := passworddb.ConsumptionPurposeMigrationSource{Purpose: purpose, AddVersion: 1, ValidateVersion: 2, CutoverVersion: 3}
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		namespace, err := owned.ForNamespace("identity_password_purpose_" + passworddb.ConsumptionPurposeLabel(purpose) + "_" + fmt.Sprint(next()))
		if err != nil {
			t.Fatal(err)
		}
		staged, err := migrations.NewRunner(fixedConsumptionHistory(history[:2]), namespace)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := staged.Up(ctx); err != nil {
			t.Fatal("add and validate failed", err)
		}
		if _, err := conn.Exec(ctx, `ALTER TABLE identity_password.reauthentication_records DROP CONSTRAINT reauthentication_consumption_p_`+passworddb.ConsumptionPurposeLabel(purpose)); err != nil {
			t.Fatal("drop staged guard", err)
		}
		complete, err := migrations.NewRunner(source, namespace)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := complete.Up(ctx); err == nil {
			t.Fatal("cutover completed a purpose that was neither staged nor admitted")
		}
		// The runner redacts SQL failures, so pin the cause on the cutover
		// step's own SQL in a rolled-back transaction.
		tx, err := conn.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		_, err = tx.Exec(ctx, history[2].UpSQL())
		_ = tx.Rollback(context.Background())
		var refused *pgconn.PgError
		if !errors.As(err, &refused) || refused.Code != "55000" || !strings.Contains(refused.Message, "neither staged nor admitted") {
			t.Fatal("cutover refused for another cause", err)
		}
		applyConsumptionPurpose(t, ctx, owned, purpose, next)
		assertConsumptionPurposes(t, ctx, conn, []string{purpose})
	})
	t.Run("after baked anonymize history", func(t *testing.T) {
		baked := func(base migrations.Source) migrations.Source {
			return passworddb.UserAnonymizeConsumptionMigrationSource{Base: base, AddVersion: 40, ValidateVersion: 41, CutoverVersion: 42}
		}
		ctx, conn, owned, next := consumptionPurposeDatabase(t, baked)
		before := liveConsumptionGuard(t, ctx, conn)
		applyConsumptionPurpose(t, ctx, owned, "identity.user.anonymize", next)
		if after := liveConsumptionGuard(t, ctx, conn); after != before {
			t.Fatal("an already admitted purpose changed the guard", before, after)
		}
		for _, purpose := range consumptionPurposeOrder[1:] {
			applyConsumptionPurpose(t, ctx, owned, purpose, next)
		}
		assertConsumptionPurposes(t, ctx, conn, consumptionPurposeOrder)
	})
}

// consumptionPurposeDatabase installs the native password history, optionally
// wrapped by a purpose-baked source, on a fresh database populated with one
// consumed password-change proof.
func consumptionPurposeDatabase(t *testing.T, wrap func(migrations.Source) migrations.Source) (context.Context, *pgx.Conn, *migrationdb.Backend, func() migrations.Version) {
	t.Helper()
	port, file := os.Getenv("IDENTITY_REFERENCE_POSTGRES_PORT"), os.Getenv("IDENTITY_REFERENCE_PASSWORD_FILE")
	credential, err := os.ReadFile(file)
	if err != nil || file == "" || port == "" {
		t.Fatal("disposable PostgreSQL required")
	}
	u := &url.URL{Scheme: "postgres", User: url.UserPassword("postgres", strings.TrimSpace(string(credential))), Host: net.JoinHostPort("127.0.0.1", port), Path: "/postgres", RawQuery: "sslmode=disable"}
	clear(credential)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	admin, err := pgx.Connect(ctx, u.String())
	if err != nil {
		t.Fatal("disposable primary unavailable")
	}
	t.Cleanup(func() { _ = admin.Close(context.Background()) })
	id, _ := identity.NewCommandID()
	database := "consumption_purpose_" + strings.ToLower(strings.ReplaceAll(string(id), "-", "_"))
	quoted := pgx.Identifier{database}.Sanitize()
	if _, err = admin.Exec(ctx, "CREATE DATABASE "+quoted); err != nil {
		t.Fatal("isolated migration database creation failed", err)
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if _, err := admin.Exec(cleanup, "DROP DATABASE "+quoted+" WITH (FORCE)"); err != nil {
			t.Error("isolated migration database cleanup failed", err)
		}
	})
	u.Path = "/" + database
	config, err := pgx.ParseConfig(u.String())
	if err != nil {
		t.Fatal("disposable configuration rejected")
	}
	db := stdlib.OpenDB(*config)
	t.Cleanup(func() { _ = db.Close() })
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal("migration backend rejected")
	}
	base := kernel.CredentialReplacementMigrationSource{Base: kernel.CredentialMigrationSource{Base: kernel.StatusMigrationSource{Base: kernel.MigrationSource{}, Version: 10}, Version: 11}, Version: 12}
	runner, err := migrations.NewRunner(base, backend)
	if err != nil {
		t.Fatal("kernel history rejected")
	}
	if _, err = runner.Up(ctx); err != nil {
		t.Fatal("native kernel install failed", err)
	}
	owned, err := backend.ForNamespace("identity_password")
	if err != nil {
		t.Fatal("owned namespace rejected")
	}
	var history migrations.Source = passworddb.MigrationSource{}
	if wrap != nil {
		history = wrap(history)
	}
	if runner, err = migrations.NewRunner(history, owned); err != nil {
		t.Fatal("password history rejected", err)
	}
	if _, err = runner.Up(ctx); err != nil {
		t.Fatal("password history install failed", err)
	}
	conn, err := pgx.Connect(ctx, u.String())
	if err != nil {
		t.Fatal("native storage unavailable")
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	command := func(purpose string) []byte {
		t.Helper()
		id, err := identity.NewCommandID()
		if err != nil {
			t.Fatal("fixture identity unavailable")
		}
		wire, err := base64.RawURLEncoding.Strict().DecodeString(string(id))
		if err != nil {
			t.Fatal("fixture identity invalid")
		}
		if _, err = conn.Exec(ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES($1,'tenant-a',$2,$3,1,decode('01','hex'))`, wire, purpose, make([]byte, 32)); err != nil {
			t.Fatal("fixture claim rejected", err)
		}
		if _, err = conn.Exec(ctx, `INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES($1,'tenant-a',$2)`, wire, purpose); err != nil {
			t.Fatal("fixture command rejected", err)
		}
		return wire
	}
	proof, consumer := command("identity.password.verify"), command("identity.password.change")
	if _, err = conn.Exec(ctx, `INSERT INTO identity_password.reauthentication_records(proof_id,tenant_id,user_id,command_id,purpose,record,consumed_command_id,consumed_purpose,consumed_at) VALUES('consumed-proof-aaaaaaa','tenant-a','user-a',$1,'identity.password.verify',$2,$3,'identity.password.change',clock_timestamp())`, proof, []byte("migration-only-opaque-fixture"), consumer); err != nil {
		t.Fatal("populated consumed proof rejected", err)
	}
	version := migrations.Version(1000)
	next := func() migrations.Version {
		version++
		return version
	}
	return ctx, conn, owned, next
}

// applyConsumptionPurpose runs one runtime purpose history in its own
// namespace, as Reference composes it after the password history.
func applyConsumptionPurpose(t *testing.T, ctx context.Context, owned *migrationdb.Backend, purpose string, next func() migrations.Version) {
	t.Helper()
	namespace, err := owned.ForNamespace("identity_password_purpose_" + passworddb.ConsumptionPurposeLabel(purpose) + "_" + fmt.Sprint(next()))
	if err != nil {
		t.Fatal("purpose namespace rejected", err)
	}
	source := passworddb.ConsumptionPurposeMigrationSource{Purpose: purpose, AddVersion: 1, ValidateVersion: 2, CutoverVersion: 3}
	runner, err := migrations.NewRunner(source, namespace)
	if err != nil {
		t.Fatal("purpose history rejected", err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("purpose history install failed", purpose, err)
	}
}

func liveConsumptionGuard(t *testing.T, ctx context.Context, conn *pgx.Conn) string {
	t.Helper()
	var guard string
	if err := conn.QueryRow(ctx, `SELECT pg_catalog.pg_get_expr(conbin,conrelid) FROM pg_catalog.pg_constraint WHERE conrelid='identity_password.reauthentication_records'::pg_catalog.regclass AND conname='reauthentication_consumption_complete' AND contype='c' AND convalidated`).Scan(&guard); err != nil {
		t.Fatal("validated consumption guard missing", err)
	}
	var staged int
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM pg_catalog.pg_constraint WHERE conrelid='identity_password.reauthentication_records'::pg_catalog.regclass AND conname LIKE 'reauthentication_consumption_p_%'`).Scan(&staged); err != nil || staged != 0 {
		t.Fatal("a staged purpose guard was left behind", staged, err)
	}
	return guard
}

// assertConsumptionPurposes probes the live guard on an empty temporary table
// inside a rolled-back transaction: every native and listed purpose is
// admitted, an unlisted one and a half-empty tuple are not.
func assertConsumptionPurposes(t *testing.T, ctx context.Context, conn *pgx.Conn, listed []string) {
	t.Helper()
	guard := liveConsumptionGuard(t, ctx, conn)
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if _, err := tx.Exec(ctx, `CREATE TEMP TABLE consumption_guard_probe (consumed_command_id bytea, consumed_purpose text COLLATE "C", consumed_at timestamptz, CONSTRAINT live CHECK (`+guard+`)) ON COMMIT DROP`); err != nil {
		t.Fatal("live guard did not apply to the tuple columns", err)
	}
	admits := func(id string, purpose any, at string) bool {
		t.Helper()
		if _, err := tx.Exec(ctx, `SAVEPOINT probe`); err != nil {
			t.Fatal(err)
		}
		_, err := tx.Exec(ctx, `INSERT INTO consumption_guard_probe VALUES (decode($1,'hex'),$2,$3::timestamptz)`, id, purpose, at)
		if _, rollback := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT probe`); rollback != nil {
			t.Fatal(rollback)
		}
		return err == nil
	}
	const id = "000102030405060708090a0b0c0d0e0f"
	for _, purpose := range append([]string{"identity.password.change", "identity.mfa.enable"}, listed...) {
		if !admits(id, purpose, "2026-01-01T00:00:00Z") {
			t.Fatal("purpose not admitted", purpose, guard)
		}
	}
	if admits(id, "identity.mfa.disable", "2026-01-01T00:00:00Z") || admits(id, nil, "2026-01-01T00:00:00Z") || admits(id[:30], "identity.user.anonymize", "2026-01-01T00:00:00Z") || admits(id, "identity.user.anonymize", "infinity") {
		t.Fatal("guard admitted an unlisted purpose or a malformed tuple", guard)
	}
}

// fixedConsumptionHistory replays a prefix of a loaded history.
type fixedConsumptionHistory []migrations.Migration

func (h fixedConsumptionHistory) Load(context.Context) ([]migrations.Migration, error) {
	return append([]migrations.Migration(nil), h...), nil
}
