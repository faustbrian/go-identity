//go:build integration

package mfapostgres

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

// Reuse the genuine recorded TOTP fixture and its installed device migration.
// Sibling rows are synthetic storage load, not accepted logins or credentials.
func measureTrustedDeviceIssueQueries(t *testing.T, ctx context.Context, pool *database.Pool, phase *trustedDeviceIssuePhase) {
	t.Helper()
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO trusted_issue_session.families
SELECT CASE WHEN n<=14400 THEN 'tenant-a' ELSE 'other-tenant' END,'sibling-'||n,'mfa-user',1,'active' FROM generate_series(1,16000) n;
INSERT INTO trusted_issue_session.sessions
SELECT f.tenant_id,f.family_id,f.user_id,f.family_id,1,1,'active',1,sha256(convert_to(f.family_id,'UTF8')),s.expires_at,
s.record||jsonb_build_object('TenantID',f.tenant_id,'SessionID',f.family_id,'FamilyID',f.family_id)
FROM trusted_issue_session.families f CROSS JOIN LATERAL (SELECT record,expires_at FROM trusted_issue_session.sessions LIMIT 1) s
WHERE f.family_id LIKE 'sibling-%';
INSERT INTO trusted_issue_session.session_issuances
SELECT tenant_id,substring(sha256(convert_to(session_id,'UTF8')) FROM 1 FOR 16),'identity.mfa.totp-verify',user_id,session_id,family_id,sha256(convert_to(record::text,'UTF8'))
FROM trusted_issue_session.sessions WHERE session_id LIKE 'sibling-%';
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
SELECT substring(sha256(convert_to('device-origin-'||n,'UTF8')) FROM 1 FOR 16),'tenant-a','identity.mfa.totp-verify',sha256(convert_to('claim-'||n,'UTF8')),1,decode('01','hex') FROM generate_series(1,12010) n;
INSERT INTO identity.commands(command_id,tenant_id,purpose)
SELECT substring(sha256(convert_to('device-origin-'||n,'UTF8')) FROM 1 FOR 16),'tenant-a','identity.mfa.totp-verify' FROM generate_series(1,12010) n;
INSERT INTO identity_mfa.trusted_devices
(tenant_id,user_id,device_id,deployment,state,version,digest_version,digest,issued_at,expires_at,
factor_id,enrollment_version,factor_authority_version,issuing_command_id,issuing_purpose,primary_command_id,
continuation_id,continuation_scope_digest,continuation_version,session_schema,session_id,session_version,
family_id,family_version,session_digest_version,session_digest,session_authority)
SELECT d.tenant_id,d.user_id,translate(rtrim(encode(substring(sha256(convert_to('device-display-'||n,'UTF8')) FROM 1 FOR 16),'base64'),'='),'+/','-_'),
d.deployment,d.state,d.version,d.digest_version,sha256(convert_to('device-lookup-'||n,'UTF8')),d.issued_at,d.expires_at,
d.factor_id,d.enrollment_version,d.factor_authority_version,substring(sha256(convert_to('device-origin-'||n,'UTF8')) FROM 1 FOR 16),d.issuing_purpose,d.primary_command_id,
d.continuation_id,d.continuation_scope_digest,d.continuation_version,d.session_schema,'sibling-'||n,d.session_version,
'sibling-'||n,d.family_version,d.session_digest_version,sha256(convert_to('sibling-'||n,'UTF8')),d.session_authority
FROM generate_series(1,12000) n CROSS JOIN LATERAL (SELECT * FROM identity_mfa.trusted_devices LIMIT 1) d;
ANALYZE trusted_issue_session.families; ANALYZE trusted_issue_session.sessions;
ANALYZE trusted_issue_session.session_issuances; ANALYZE identity.identity_command_id_claims;
ANALYZE identity.commands; ANALYZE identity_mfa.trusted_devices;`); err != nil {
		t.Fatal("populate unrelated native lookup/origin partitions", err)
	}
	var engine, columns, indexes string
	var sessions, origins, devices, dense int
	if err := pool.Raw().QueryRow(ctx, `SELECT version(),
(SELECT string_agg(table_schema||'.'||table_name||'.'||column_name||':'||COALESCE(domain_name,udt_name),',' ORDER BY table_schema,table_name,ordinal_position) FROM information_schema.columns WHERE table_schema='trusted_issue_session' OR (table_schema='identity_mfa' AND table_name='trusted_devices')),
(SELECT string_agg(indexdef,E'\n' ORDER BY indexname) FROM pg_indexes WHERE schemaname='trusted_issue_session' OR (schemaname='identity_mfa' AND tablename='trusted_devices')),
(SELECT count(*) FROM trusted_issue_session.sessions),(SELECT count(*) FROM trusted_issue_session.session_issuances),
(SELECT count(*) FROM identity_mfa.trusted_devices),(SELECT count(*) FROM trusted_issue_session.sessions WHERE tenant_id='tenant-a')`).Scan(&engine, &columns, &indexes, &sessions, &origins, &devices, &dense); err != nil || sessions != 16001 || origins != 16001 || devices != 12001 || dense != 14401 {
		t.Fatal("unexpected populated query context", err, sessions, origins, devices, dense)
	}
	t.Logf("engine=%s; sessions=%d origins=%d devices=%d selected-tenant-sessions=%d; columns=%s; indexes:\n%s", engine, sessions, origins, devices, dense, columns, indexes)
	t.Logf("actual native Issue client duration before load=%s; populated measurements below isolate its new exact owner SELECT and device INSERT, not TOTP verification or whole login; setup, commit durability, cold caches and contention are excluded", phase.issueElapsed)
	conn, err := pool.Raw().Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='250ms'`); err != nil {
		t.Fatal(err)
	}
	commandID := mustContinuationCommandBytes(string(factorCommand(phase.command)))
	args, _, err := trustedDeviceIssueSessionArguments(phase.record, commandID)
	if err != nil {
		t.Fatal(err)
	}
	query := strings.ReplaceAll(trustedDeviceIssueSessionSQL, "@schema@", pgx.Identifier{phase.issuer.config.SessionSchema}.Sanitize())
	for _, target := range []struct {
		name string
		args []any
		rows int
	}{
		{"exact-dense-tenant", args, 1},
		{"absent-session", append([]any(nil), args...), 0},
		{"absent-origin", append([]any(nil), args...), 0},
	} {
		if target.name == "absent-session" {
			target.args[2] = "absent-session"
		}
		if target.name == "absent-origin" {
			target.args[15] = []byte("missing-origin!!")
		}
		t.Run(target.name, func(t *testing.T) {
			values, oids, formats := trustedDeviceIssueBinaryBindings(t, target.args)
			t.Logf("same-source owner-query Work binary OIDs=%v; parameter types string/int64/bytea; exact PK selector admits only zero or one row, so dense result-set and pagination cases are inapplicable", oids)
			var samples [4]time.Duration
			for sample := range samples {
				started := time.Now()
				result := conn.Conn().PgConn().ExecParams(ctx, query, values, oids, formats, nil).Read()
				samples[sample] = time.Since(started)
				if result.Err != nil || len(result.Rows) != target.rows {
					t.Fatal("point query changed result", result.Err, len(result.Rows))
				}
			}
			t.Logf("first observed client=%s; three warm client samples=%v; first observed is after population, not a cold-cache claim", samples[0], samples[1:])
			privacyTOTPPlanEvidence(t, ctx, conn.Conn().PgConn(), query, values, oids, formats, target.rows, 1, 1)
		})
	}
	insertArgs := trustedDeviceIssueOriginalInsertArguments(t, ctx, tx, commandID)
	original, _ := phase.record.Bindings()
	if !insertArgs[6].(time.Time).Equal(original.IssuedAt) || !insertArgs[7].(time.Time).Equal(original.IssuedAt.Add(30*24*time.Hour)) {
		t.Fatal("native storage rounded or renewed original issuance/expiry")
	}
	for caseIndex, name := range []string{"fresh", "same-original", "device-id-conflict", "digest-conflict", "issuing-command-conflict"} {
		t.Run(name, func(t *testing.T) {
			args := append([]any(nil), insertArgs...)
			if name != "same-original" {
				display := sha256.Sum256([]byte("measure-display-" + name))
				lookup := sha256.Sum256([]byte("measure-lookup-" + name))
				origin := sha256.Sum256([]byte(fmt.Sprintf("device-origin-%d", 12001+caseIndex)))
				args[2], args[5], args[11] = base64.RawURLEncoding.EncodeToString(display[:16]), lookup[:], origin[:16]
				switch name {
				case "device-id-conflict":
					args[2] = insertArgs[2]
				case "digest-conflict":
					args[5] = insertArgs[5]
				case "issuing-command-conflict":
					args[11] = insertArgs[11]
				}
			}
			want := int64(0)
			if name == "fresh" {
				want = 1
			}
			values, oids, formats := trustedDeviceIssueBinaryBindings(t, args)
			t.Logf("same-source insert Work binary OIDs=%v; original time.Time inputs retain exact microsecond instants; conflicts return zero rows", oids)
			var samples [4]time.Duration
			for sample := range samples {
				if _, err := tx.Exec(ctx, "SAVEPOINT device_measurement"); err != nil {
					t.Fatal(err)
				}
				started := time.Now()
				result := conn.Conn().PgConn().ExecParams(ctx, trustedDeviceIssueInsertSQL, values, oids, formats, nil).Read()
				samples[sample] = time.Since(started)
				if result.Err != nil || result.CommandTag.RowsAffected() != want {
					t.Fatal("native insert uniqueness result changed", result.Err, result.CommandTag.RowsAffected(), want)
				}
				if _, err := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT device_measurement"); err != nil {
					t.Fatal(err)
				}
			}
			t.Logf("first observed INSERT client=%s; three warm INSERT client samples=%v; savepoint/rollback timing excluded", samples[0], samples[1:])
			if _, err := tx.Exec(ctx, "SAVEPOINT device_plan"); err != nil {
				t.Fatal(err)
			}
			privacyTOTPPlanEvidence(t, ctx, conn.Conn().PgConn(), trustedDeviceIssueInsertSQL, values, oids, formats, 0, 1, 1)
			if _, err := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT device_plan"); err != nil {
				t.Fatal(err)
			}
		})
	}
	t.Run("fixed-elapsed-window-across-spring-dst", func(t *testing.T) {
		// This isolated structural witness changes only the new record's
		// timeline. It retains actual native factor/command foreign keys and
		// executes the same INSERT and binary bindings, not a calendar proxy.
		if _, err := tx.Exec(ctx, "SET LOCAL TIME ZONE 'Europe/Helsinki'"); err != nil {
			t.Fatal("select non-UTC timezone for native expiry boundary")
		}
		issued := time.Date(2026, time.March, 1, 12, 0, 0, 123456000, time.UTC)
		for _, extra := range []time.Duration{0, time.Microsecond} {
			args := append([]any(nil), insertArgs...)
			display := sha256.Sum256([]byte("dst-window-display"))
			lookup := sha256.Sum256([]byte("dst-window-lookup"))
			origin := sha256.Sum256([]byte("device-origin-12009"))
			args[2], args[5], args[11] = base64.RawURLEncoding.EncodeToString(display[:16]), lookup[:], origin[:16]
			args[6], args[7] = issued, issued.Add(2160*time.Hour+extra)
			values, oids, formats := trustedDeviceIssueBinaryBindings(t, args)
			if _, err := tx.Exec(ctx, "SAVEPOINT device_dst_boundary"); err != nil {
				t.Fatal("isolate native expiry boundary")
			}
			result := conn.Conn().PgConn().ExecParams(ctx, trustedDeviceIssueInsertSQL, values, oids, formats, nil).Read()
			if _, err := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT device_dst_boundary"); err != nil {
				t.Fatal("restore isolated native expiry witness")
			}
			var postgresError *pgconn.PgError
			if extra == 0 {
				if result.Err != nil || result.CommandTag.RowsAffected() != 1 {
					code := "non-postgres-error"
					if errors.As(result.Err, &postgresError) {
						code = postgresError.Code
					}
					t.Fatalf("exact fixed 2160-hour expiry denied across spring DST: SQLSTATE=%s", code)
				}
			} else if !errors.As(result.Err, &postgresError) || postgresError.Code != "23514" || postgresError.ConstraintName != "trusted_devices_check" {
				t.Fatal("native original-window constraint did not deny 2160 hours plus one microsecond")
			}
		}
	})
}

func trustedDeviceIssueOriginalInsertArguments(t *testing.T, ctx context.Context, tx pgx.Tx, command []byte) []any {
	t.Helper()
	var tenant, user, id, deployment, factor, enrollment, factorVersion, primary, continuation, continuationVersion, schema, sessionID, sessionVersion, family, familyVersion, authority string
	var digestVersion, sessionDigestVersion int64
	var digest, origin, scope, sessionDigest []byte
	var issued, expires time.Time
	if err := tx.QueryRow(ctx, `SELECT tenant_id::text,user_id::text,device_id,deployment,digest_version,digest,issued_at,expires_at,factor_id,enrollment_version::text,factor_authority_version::text,issuing_command_id,primary_command_id,continuation_id,continuation_scope_digest,continuation_version::text,session_schema,session_id,session_version::text,family_id,family_version::text,session_digest_version,session_digest,session_authority::text FROM identity_mfa.trusted_devices WHERE tenant_id='tenant-a' AND issuing_command_id=$1`, command).Scan(&tenant, &user, &id, &deployment, &digestVersion, &digest, &issued, &expires, &factor, &enrollment, &factorVersion, &origin, &primary, &continuation, &scope, &continuationVersion, &schema, &sessionID, &sessionVersion, &family, &familyVersion, &sessionDigestVersion, &sessionDigest, &authority); err != nil {
		t.Fatal(err)
	}
	return []any{tenant, user, id, deployment, digestVersion, digest, issued.UTC(), expires.UTC(), factor, enrollment, factorVersion, origin, primary, continuation, scope, continuationVersion, schema, sessionID, sessionVersion, family, familyVersion, sessionDigestVersion, sessionDigest, authority}
}

// Match Work's existing closed scalar encoder, not pgx's inferred OIDs or an
// interpolated SQL approximation. No bearer or correlated binding is logged.
func trustedDeviceIssueBinaryBindings(t *testing.T, args []any) ([][]byte, []uint32, []int16) {
	t.Helper()
	codecs := pgtype.NewMap()
	values, oids, formats := make([][]byte, len(args)), make([]uint32, len(args)), make([]int16, len(args))
	for index, arg := range args {
		switch arg.(type) {
		case string:
			oids[index] = pgtype.TextOID
		case int64:
			oids[index] = pgtype.Int8OID
		case []byte:
			oids[index] = pgtype.ByteaOID
		case time.Time:
			oids[index] = pgtype.TimestamptzOID
		default:
			t.Fatal("binding outside selected native Work scalar types")
		}
		formats[index] = pgtype.BinaryFormatCode
		var err error
		values[index], err = codecs.Encode(oids[index], formats[index], arg, make([]byte, 0))
		if err != nil {
			t.Fatal("encode exact native Work binding", err)
		}
	}
	return values, oids, formats
}
