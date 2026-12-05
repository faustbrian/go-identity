package postgres

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestUserAnonymizeSSOPreAuthRecipientMigrationSourcesAreSeparateForwardSteps(t *testing.T) {
	for _, tc := range []struct {
		name    string
		source  migrations.Source
		version migrations.Version
		mode    migrations.TransactionMode
	}{
		{"identity_session_sso_preauth_recipient_projection", UserAnonymizeSSOPreAuthRecipientProjectionMigrationSource{Schema: "session_store", Version: 180}, 180, migrations.TransactionModeDefault},
		{"identity_session_sso_preauth_transactions_recipient_order", UserAnonymizeSSOPreAuthRecipientIndexMigrationSource{Schema: "session_store", Version: 181}, 181, migrations.TransactionModeNone},
	} {
		t.Run(tc.name, func(t *testing.T) {
			history, err := tc.source.Load(t.Context())
			if err != nil || len(history) != 1 {
				t.Fatal("recipient prerequisite requires one independently loadable step", err)
			}
			step := history[0]
			if step.Name() != tc.name || step.Version() != tc.version || step.TransactionMode() != tc.mode || step.DownSQL() != "" {
				t.Fatal("recipient prerequisite changed allocation, execution or forward-only contract")
			}
			history[0] = migrations.Migration{}
			again, err := tc.source.Load(t.Context())
			if err != nil || len(again) != 1 || again[0] != step {
				t.Fatal("history changed or aliases caller-owned storage", err)
			}
		})
	}
}

func TestUserAnonymizeSSOPreAuthRecipientProjectionMigrationOwnsOnlyLookupFunction(t *testing.T) {
	history, err := (UserAnonymizeSSOPreAuthRecipientProjectionMigrationSource{Schema: "session_store", Version: 180}).Load(t.Context())
	if err != nil || len(history) != 1 {
		t.Fatal("projection migration missing", err)
	}
	sql := history[0].UpSQL()
	for _, required := range []string{
		`CREATE FUNCTION "session_store".sso_preauth_recipient_id(payload bytea)`,
		`RETURNS text`, `LANGUAGE plpgsql`, `IMMUTABLE`, `STRICT`, `PARALLEL SAFE`, `SECURITY INVOKER`, `SET search_path = pg_catalog`,
		`pg_catalog.substring(payload, 1, 12)`, `pg_catalog.decode('7b22536368656d61223a332c', 'hex')`,
		`pg_catalog.convert_from(payload, 'UTF8')`, `::jsonb`,
		`pg_catalog.jsonb_typeof(document -> 'Schema')`, `document ->> 'Schema'`,
		`pg_catalog.jsonb_typeof(document -> 'Purpose')`, `document ->> 'Purpose'`,
		`pg_catalog.jsonb_typeof(document -> 'Action')`, `identity.sso.break-glass.consume`,
		`pg_catalog.jsonb_typeof(document -> 'SSORecovery')`, `pg_catalog.jsonb_typeof(document #> '{SSORecovery,RecipientID}')`,
		`COLLATE "C"`, `^[!-~]{1,128}$`,
		`EXCEPTION WHEN OTHERS THEN`, `RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'session: invalid SSO pre-auth recipient record'`,
	} {
		if !strings.Contains(sql, required) {
			t.Fatalf("projection SQL lacks required lookup boundary %q", required)
		}
	}
	guard := strings.Index(sql, "pg_catalog.substring(payload, 1, 12)")
	decode := strings.Index(sql, "pg_catalog.convert_from(payload, 'UTF8')")
	if guard < 0 || decode <= guard || !strings.Contains(sql[guard:decode], "RETURN NULL;") {
		t.Fatal("other private profiles must return SQL NULL before text decoding or JSON parsing")
	}
	for _, forbidden := range []string{"CREATE OR REPLACE", "ALTER TABLE", "UPDATE ", "INSERT ", "DELETE ", "SELECT ", "SECURITY DEFINER", "SQLERRM", "SQLSTATE", "RAISE NOTICE"} {
		if strings.Contains(sql, forbidden) {
			t.Fatalf("lookup-only source contains forbidden operation or error disclosure %q", forbidden)
		}
	}
}

func TestUserAnonymizeSSOPreAuthRecipientIndexMigrationOwnsConcurrentExpressionIndex(t *testing.T) {
	history, err := (UserAnonymizeSSOPreAuthRecipientIndexMigrationSource{Schema: "session_store", Version: 181}).Load(t.Context())
	if err != nil || len(history) != 1 {
		t.Fatal("recipient index missing", err)
	}
	const want = `CREATE INDEX CONCURRENTLY preauth_transactions_sso_recipient_order ON "session_store".preauth_transactions(tenant_id,("session_store".sso_preauth_recipient_id(record)) COLLATE "C",flow_id) WHERE record IS NOT NULL AND "session_store".sso_preauth_recipient_id(record) IS NOT NULL;`
	if history[0].UpSQL() != want {
		t.Fatal("recipient index must preserve tenant, exact C recipient, flow order and retained-profile predicate")
	}
}

func TestUserAnonymizeSSOPreAuthRecipientMigrationRejectsInvalidAllocation(t *testing.T) {
	for _, projection := range []bool{true, false} {
		makeSource := func(schema string, version migrations.Version) (migrations.Source, string) {
			if projection {
				return UserAnonymizeSSOPreAuthRecipientProjectionMigrationSource{Schema: schema, Version: version}, "session_user_anonymize_sso_preauth_recipient_projection_migration"
			}
			return UserAnonymizeSSOPreAuthRecipientIndexMigrationSource{Schema: schema, Version: version}, "session_user_anonymize_sso_preauth_recipient_index_migration"
		}
		for _, schema := range []string{"", "public", "identity", "information_schema", "pg_sessions", "session.store", "SessionStore", "1sessions", `sessions";DROP SCHEMA identity;--`, strings.Repeat("s", 64)} {
			source, field := makeSource(schema, 180)
			history, err := source.Load(t.Context())
			invalid, ok := errors.AsType[identity.InvalidInputError](err)
			if !ok || invalid.Field != field || history != nil || err.Error() != (identity.InvalidInputError{}).Error() {
				t.Fatal("invalid allocation produced history or lost redacted error classification")
			}
		}
		for _, version := range []migrations.Version{0, migrations.Version(math.MaxInt64) + 1} {
			source, _ := makeSource("session_store", version)
			if history, err := source.Load(t.Context()); err == nil || history != nil {
				t.Fatal("invalid version produced recipient history")
			}
		}
		for _, tc := range []struct {
			schema  string
			version migrations.Version
		}{{"s", 1}, {strings.Repeat("s", 63), migrations.Version(math.MaxInt64)}} {
			source, _ := makeSource(tc.schema, tc.version)
			if history, err := source.Load(t.Context()); err != nil || len(history) != 1 || history[0].Version() != tc.version {
				t.Fatal("valid boundary rejected", err)
			}
		}
		source, _ := makeSource("session_store", 180)
		if history, err := source.Load(nil); err == nil || history != nil {
			t.Fatal("nil context admitted")
		}
		cancelled, cancel := context.WithCancel(t.Context())
		cancel()
		deadline, stop := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
		for _, ctx := range []context.Context{cancelled, deadline} {
			if history, err := source.Load(ctx); !errors.Is(err, ctx.Err()) || history != nil {
				t.Fatal("cancelled or expired context produced history or lost its cause", err)
			}
		}
		stop()
	}
}

func TestUserAnonymizeSSOPreAuthRecipientProjectionMatchesCanonicalCodecProfile(t *testing.T) {
	record := testSSORecoveryPreAuth(t)
	bound, err := record.SSORecoveryBindings()
	if err != nil {
		t.Fatal(err)
	}
	payload, err := encodePreAuth(record)
	if err != nil || !bytes.HasPrefix(payload, []byte(`{"Schema":3,`)) {
		t.Fatal("schema-3 byte guard no longer identifies canonical SSO records", err)
	}
	var document map[string]json.RawMessage
	if err := json.Unmarshal(payload, &document); err != nil {
		t.Fatal(err)
	}
	if string(document["Schema"]) != "3" || string(document["Purpose"]) != "2" || session.PreAuthSSORecovery != 2 || string(document["Action"]) != `"identity.sso.break-glass.consume"` {
		t.Fatal("SQL profile selector diverged from private codec or exact action")
	}
	var scope map[string]json.RawMessage
	if err := json.Unmarshal(document["SSORecovery"], &scope); err != nil {
		t.Fatal(err)
	}
	var recipient string
	if err := json.Unmarshal(scope["RecipientID"], &recipient); err != nil || identity.UserID(recipient) != bound.Scope.RecipientID {
		t.Fatal("SQL recipient path no longer matches canonical private scope", err)
	}
	legacy, err := encodePreAuth(testPreAuth(t, time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC)))
	if err != nil || bytes.HasPrefix(legacy, []byte(`{"Schema":3,`)) {
		t.Fatal("schema-3 selector admitted ordinary private profile", err)
	}
}
