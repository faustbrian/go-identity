//go:build integration

package mfapostgres

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/stdlib"
)

// Reuse the canonical populated native history fixture. This is historical
// storage/query evidence, not an accepted phone command, OTP or factor proof.
func TestPhoneOTPContinuationHistoryPostgres(t *testing.T) {
	f := newPhoneOTPHistoryFixture(t)
	c, primary, challenge := phoneOTPContinuationFixture(t)
	s, _ := c.Bindings()
	primary.Command.CommandID = "BAQEBAQEBAQEBAQEBAQEBA"
	s.PrimaryProofID = auth.ProofID(primary.Command.CommandID)
	c, err := mfa.NewPartialAuthContinuation(s)
	if err != nil {
		t.Fatal(err)
	}
	challenge.ScopeDigest, _ = c.ScopeDigest()
	wire, err := encodeContinuationScope(c)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	func() {
		conn, err := f.pool.Raw().Acquire(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Release()
		seedHistoricalPasswordAssociations(t, f.ctx, conn.Conn(), primary.Command, challenge, historicalPasswordRow{child: string(s.ID), user: string(s.SubjectID), source: string(s.SourcePreAuthID), digest: challenge.ScopeDigest[:], wire: wire, maximum: int32(s.MaxAttempts), issued: s.IssuedAt, expires: s.ExpiresAt})
	}()
	if original, err := ReadPhoneOTPContinuation(f.ctx, f.pool, primary, challenge, time.Second); err != nil || !phoneOTPContinuationMatches(original, primary, challenge) {
		t.Fatal("original committed metadata cannot be restored", err)
	}
	for _, mode := range []string{"original", "completed", "expired", "revoked", "absent", "wrong-child", "wrong-browser", "wrong-digest", "other-primary", "pending-journal"} {
		t.Run(mode, func(t *testing.T) {
			tx, err := f.pool.Raw().Begin(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(context.Background())
			if _, err := tx.Exec(f.ctx, `SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='250ms'`); err != nil {
				t.Fatal(err)
			}
			binding := primary
			var change string
			selectedRows := 1
			switch mode {
			case "completed":
				change = `UPDATE identity_mfa.continuations SET state=3,version=2,attempts_remaining=2 WHERE tenant_id=$1 AND continuation_id=$2`
			case "expired":
				change = `UPDATE identity_mfa.continuations SET state=4,version=2,attempts_remaining=0 WHERE tenant_id=$1 AND continuation_id=$2`
			case "revoked":
				change = `UPDATE identity_mfa.continuations SET state=5,version=2,attempts_remaining=0 WHERE tenant_id=$1 AND continuation_id=$2`
			case "absent":
				selectedRows = 0
				change = `DELETE FROM identity_mfa.continuations WHERE tenant_id=$1 AND continuation_id=$2`
			case "wrong-child":
				change = `UPDATE identity_mfa.continuations SET continuation_id='AgICAgICAgICAgICAgICAg' WHERE tenant_id=$1 AND continuation_id=$2`
			case "wrong-browser":
				change = `UPDATE identity_mfa.continuations SET source_preauth_id='AgICAgICAgICAgICAgICAg' WHERE tenant_id=$1 AND continuation_id=$2`
			case "wrong-digest":
				change = `UPDATE identity_mfa.continuations SET scope_digest=decode(repeat('05',32),'hex') WHERE tenant_id=$1 AND continuation_id=$2`
			case "other-primary":
				binding.Plan.AttemptFingerprint[0] ^= 1
			case "pending-journal":
				if _, err := tx.Exec(f.ctx, `UPDATE identity.commands SET state='pending',result_version=NULL,terminal_class=NULL,result=NULL,terminal_at=NULL WHERE tenant_id=$1 AND purpose=$2 AND command_id=$3`, string(primary.Command.TenantID), primary.Command.OperationID, mustContinuationCommandBytes(string(primary.Command.CommandID))); err != nil {
					t.Fatal(err)
				}
			}
			if change != "" {
				if _, err := tx.Exec(f.ctx, change, string(s.TenantID), string(s.ID)); err != nil {
					t.Fatal(err)
				}
			}
			before := snapshotHistoricalPasswordAssociation(t, f.ctx, tx, primary.Command)
			var executed string
			var arguments []any
			calls := 0
			query := func(ctx context.Context, sql string, args []any, dst ...any) error {
				calls++
				executed, arguments = sql, append([]any(nil), args...)
				return tx.QueryRow(ctx, sql, args...).Scan(dst...)
			}
			original, found, err := readPhoneOTPContinuation(f.ctx, query, binding, challenge, true)
			good := mode == "original" || mode == "completed" || mode == "expired" || mode == "revoked"
			if good {
				if err != nil || !found || !phoneOTPContinuationMatches(original, primary, challenge) {
					t.Fatal("retained historical metadata denied or renewed", err)
				}
			} else if mode == "absent" {
				if err != nil || found {
					t.Fatal("missing row fabricated historical effect", err)
				}
			} else if err == nil || !reflect.DeepEqual(original, mfa.PartialAuthContinuation{}) {
				t.Fatal("foreign or noncommitted original returned metadata")
			}
			if calls != 1 || snapshotHistoricalPasswordAssociation(t, f.ctx, tx, primary.Command) != before {
				t.Fatal("history read amplified queries or changed original rows", calls)
			}
			values, oids, formats := make([][]byte, 3), []uint32{pgtype.TextOID, pgtype.ByteaOID, pgtype.BoolOID}, []int16{pgtype.BinaryFormatCode, pgtype.BinaryFormatCode, pgtype.BinaryFormatCode}
			codecs := pgtype.NewMap()
			if _, ok := arguments[0].(string); !ok {
				t.Fatal("tenant is not the native text binding")
			}
			if _, ok := arguments[1].([]byte); !ok {
				t.Fatal("command is not the native bytea binding")
			}
			if _, ok := arguments[2].(bool); !ok {
				t.Fatal("committed selection is not the native boolean binding")
			}
			for i, arg := range arguments {
				values[i], err = codecs.Encode(oids[i], formats[i], arg, nil)
				if err != nil {
					t.Fatal(err)
				}
			}
			t.Logf("actual history SQL=%s Go bindings=(%T,%T,%T) OIDs=%v; existing native history fixture6001, hot tenant4801; no production timing claim", executed, arguments[0], arguments[1], arguments[2], oids)
			for range 3 {
				privacyTOTPPlanEvidence(t, f.ctx, tx.Conn().PgConn(), executed, values, oids, formats, selectedRows, 1, 1)
			}
		})
	}
}

// The shared canonical seed owns an initially empty Kernel directory/journal.
// Do not use the OAuth fixture, whose bootstrap claim is already a journal row.
func newPhoneOTPHistoryFixture(t *testing.T) *ssoOIDCJITFactorMigrationFixture {
	t.Helper()
	dsn, directory := os.Getenv("IDENTITY_MFA_TEST_DSN"), os.Getenv("IDENTITY_POSTGRES_TEST_DATA_DIRECTORY")
	config, err := pgx.ParseConfig(dsn)
	if dsn == "" || err != nil || config.Host != "127.0.0.1" || config.Database != "identity_test" || !filepath.IsAbs(directory) || filepath.Clean(directory) != directory {
		t.Fatal("explicit owned loopback identity_test cluster and exact data directory required")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	t.Cleanup(cancel)
	admin, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Close(context.Background()) })
	var actual string
	if err := admin.QueryRow(ctx, "SHOW data_directory").Scan(&actual); err != nil || actual != directory {
		t.Fatal("not the exact task-owned history cluster", err)
	}
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	quoted := pgx.Identifier{"phone_otp_history_" + string(id)}.Sanitize()
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+quoted); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if _, err := admin.Exec(cleanup, "DROP DATABASE "+quoted); err != nil {
			t.Error("owned phone history database cleanup", err)
		}
	})
	pool, err := database.Connect(ctx, database.Config{DSN: dsn, MaxConns: 4, Configure: func(native *database.PoolConfig) error {
		native.ConnConfig.Database = "phone_otp_history_" + string(id)
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := kernel.ResolveIssuancePrivacy(ctx, pool); err != nil {
		t.Fatal("resolve issuance privacy", err)
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if err := pool.Close(cleanup); err != nil {
			t.Error("owned phone history pool cleanup", err)
		}
	})
	db := stdlib.OpenDBFromPool(pool.Raw())
	t.Cleanup(func() { _ = db.Close() })
	backend, err := migrationpg.New(db)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(kernel.MigrationSource{}, backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("install empty native Kernel store", err)
	}
	var empty bool
	if err := pool.Raw().QueryRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM identity.users) AND NOT EXISTS(SELECT 1 FROM identity.identity_command_id_claims) AND NOT EXISTS(SELECT 1 FROM identity.commands)`).Scan(&empty); err != nil || !empty {
		t.Fatal("canonical history seed requires a genuinely empty Kernel store", err)
	}
	f := &ssoOIDCJITFactorMigrationFixture{ctx: ctx, pool: pool}
	history, err := (PhoneOTPContinuationMigrationSource{Base: phoneOTPContinuationBase(), Version: 4, ValidationVersion: 5}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, stage := range history {
		f.apply(t, stage)
	}
	return f
}
