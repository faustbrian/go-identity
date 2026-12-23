//go:build integration

package passwordpostgres

import (
	"context"
	"errors"
	"net"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Deletion and anonymization consumption stacked in either order admit both
// purposes, each still one use, and nothing else.
func TestStackedConsumptionAdmitsBothPurposes(t *testing.T) {
	t.Run("deletion after anonymization", func(t *testing.T) {
		anonymize := UserAnonymizeConsumptionMigrationSource{Base: MigrationSource{}, AddVersion: 40, ValidateVersion: 41, CutoverVersion: 42}
		assertStackedConsumption(t, DeletionConsumptionMigrationSource{Base: anonymize, AddVersion: 50, ValidateVersion: 51, CutoverVersion: 52})
	})
	t.Run("anonymization after deletion", func(t *testing.T) {
		deletion := DeletionConsumptionMigrationSource{Base: MigrationSource{}, AddVersion: 40, ValidateVersion: 41, CutoverVersion: 42}
		assertStackedConsumption(t, UserAnonymizeConsumptionMigrationSource{Base: deletion, AddVersion: 50, ValidateVersion: 51, CutoverVersion: 52})
	})
}

func assertStackedConsumption(t *testing.T, source migrations.Source) {
	t.Helper()
	port, file := os.Getenv("IDENTITY_REFERENCE_POSTGRES_PORT"), os.Getenv("IDENTITY_REFERENCE_PASSWORD_FILE")
	credential, err := os.ReadFile(file)
	if err != nil || file == "" || port == "" {
		t.Fatal("disposable PostgreSQL required")
	}
	u := &url.URL{Scheme: "postgres", User: url.UserPassword("postgres", strings.TrimSpace(string(credential))), Host: net.JoinHostPort("127.0.0.1", port), Path: "/postgres", RawQuery: "sslmode=disable"}
	clear(credential)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	conn, err := pgx.Connect(ctx, u.String())
	if err != nil {
		t.Fatal("disposable primary unavailable")
	}
	defer conn.Close(context.Background())
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := tx.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("fixture failed: %v", err)
		}
	}
	exec(`CREATE SCHEMA identity;
CREATE DOMAIN identity.directory_id AS text CHECK(VALUE<>'');
CREATE DOMAIN identity.version AS bigint CHECK(VALUE>0);
CREATE TABLE identity.users(tenant_id identity.directory_id,user_id identity.directory_id,PRIMARY KEY(tenant_id,user_id));
CREATE TABLE identity.commands(tenant_id identity.directory_id,purpose text COLLATE "C",command_id bytea,PRIMARY KEY(tenant_id,purpose,command_id));
CREATE TABLE identity.credential_references(tenant_id identity.directory_id,user_id identity.directory_id,credential_id identity.directory_id,PRIMARY KEY(tenant_id,user_id,credential_id));
INSERT INTO identity.users VALUES('tenant-a','user-a');`)
	history, err := source.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for i, step := range history {
		exec(step.UpSQL())
		// The outer transaction replaces each step's commit; keep the
		// guards' temporary tables apart.
		for _, guard := range []string{"user_anonymize", "identity_deletion"} {
			if strings.Contains(step.Name(), guard+"_consumption_add") {
				exec("ALTER TABLE pg_temp.identity_password_" + guard + "_guard RENAME TO identity_password_" + guard + "_add_guard_" + string(rune('a'+i%26)))
			}
		}
	}
	var n byte
	command := func(purpose string) []byte {
		n++
		id := make([]byte, 16)
		id[15] = n
		exec(`INSERT INTO identity.commands(tenant_id,purpose,command_id) VALUES('tenant-a',$1,$2)`, purpose, id)
		return id
	}
	proof := func(id string) {
		exec(`INSERT INTO identity_password.reauthentication_records(proof_id,tenant_id,user_id,command_id,purpose,record) VALUES($1,'tenant-a','user-a',$2,'identity.password.verify','opaque')`, id, command("identity.password.verify"))
	}
	consume := func(id string, consumer []byte, purpose, want string) {
		t.Helper()
		exec("SAVEPOINT consume")
		_, err := tx.Exec(ctx, `UPDATE identity_password.reauthentication_records SET consumed_command_id=$2,consumed_purpose=$3,consumed_at='2026-02-01 00:00:00+00' WHERE proof_id=$1`, id, consumer, purpose)
		if want == "" {
			if err != nil {
				t.Fatalf("%s consumption refused: %v", purpose, err)
			}
		} else {
			pgErr, ok := errors.AsType[*pgconn.PgError](err)
			if !ok || pgErr.Code != want {
				t.Fatalf("%s: expected %s, got %v", purpose, want, err)
			}
			exec("ROLLBACK TO SAVEPOINT consume")
		}
		exec("RELEASE SAVEPOINT consume")
	}
	proof("proof-a-aaaaaaaaaaaaaaaa")
	proof("proof-b-aaaaaaaaaaaaaaaa")
	proof("proof-c-aaaaaaaaaaaaaaaa")
	deletion, erase := command("identity.deletion.request"), command("identity.user.anonymize")
	consume("proof-a-aaaaaaaaaaaaaaaa", deletion, "identity.deletion.request", "")
	consume("proof-b-aaaaaaaaaaaaaaaa", erase, "identity.user.anonymize", "")
	// Each consuming command still uses one proof.
	consume("proof-c-aaaaaaaaaaaaaaaa", deletion, "identity.deletion.request", "23505")
	consume("proof-c-aaaaaaaaaaaaaaaa", command("identity.mfa.disable"), "identity.mfa.disable", "23514")
}
