//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

func TestUserAnonymizeAbortedPasswordPreparationErasure(t *testing.T) {
	ctx, pool := lifecyclePositionDatabase(t)
	privacy := PrivacyExportMigrationSource{Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11}
	credentials := CredentialMigrationSource{Base: privacy, Version: 12}
	registration := PasswordRegistrationMigrationSource{Base: credentials, Version: 13}
	preparation := PreparationMigrationSource{Base: registration, Version: 14}
	installUnlinkPreparationHistory(t, ctx, pool, preparation)
	install := func(source migrations.Source) {
		t.Helper()
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range history {
			if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("install", step.Name(), err)
			}
		}
	}
	install(UserAnonymizeSignupOutputMigrationSource{Version: 20, ValidationVersion: 21})
	rows := map[string]identity.CommandID{}
	seed := func(name, purpose, state, class string) []byte {
		t.Helper()
		key := make([]byte, 16)
		key[0], key[15] = 9, byte(len(rows)+1)
		rows[name] = identity.CommandID(base64.RawURLEncoding.EncodeToString(key))
		terminal := `NULL,NULL,NULL,NULL`
		if state != "pending" {
			terminal = `1,'` + class + `',decode('a0','hex'),now()`
		}
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES($1,'aborted-prep',$2,decode(repeat('01',32),'hex'),1,decode('a0','hex'));
INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,result_version,terminal_class,result,terminal_at,
 command_plan,preparation_profile,preparation_started_generation,preparation_ciphertext_generation,preparation_ciphertext)
 VALUES($1,'aborted-prep',$2,$3,1,1,$1,now(),now(),now(),now(),`+terminal+`,decode('b0','hex'),1,1,1,decode(repeat('5e',64),'hex'))`,
			pgx.QueryExecModeSimpleProtocol, key, purpose, state); err != nil {
			t.Fatal("seed", name, err)
		}
		return key
	}
	pending := seed("pending", passwordResetCompletionOutputPurpose, "pending", "")
	historical := seed("historical", "identity.admin.user-password-set", "aborted", "conflict")
	committed := seed("committed", phoneResetCompletionOutputPurpose, "committed", "committed")
	unrelated := seed("unrelated", "identity.account.unlink", "aborted", "conflict")
	clear := func(key []byte, extra string) error {
		_, err := pool.Raw().Exec(ctx, `UPDATE identity.commands SET preparation_ciphertext=NULL,preparation_ciphertext_generation=NULL`+extra+` WHERE command_id=$1`, key)
		return err
	}
	if err := clear(historical, ""); err == nil {
		t.Fatal("aborted preparation was cleared before the exemption was installed")
	}
	predicate := func() string {
		t.Helper()
		var value string
		if err := pool.Raw().QueryRow(ctx, `SELECT pg_get_triggerdef(oid) FROM pg_trigger WHERE tgrelid='identity.commands'::regclass AND tgname='identity_command_preparation_immutable'`).Scan(&value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	before := predicate()
	if err := RequireAbortedPasswordPreparationErasure(ctx, pool); !errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("the composition check accepted a missing exemption", err)
	}
	install(UserAnonymizeAbortedPasswordPreparationMigrationSource{Version: 22, ExemptionVersion: 23})
	if err := RequireAbortedPasswordPreparationErasure(ctx, pool); err != nil {
		t.Fatal("the composition check refused the installed exemption", err)
	}
	// Each exemption appends its own conjuncts. PostgreSQL flattens the AND
	// chain when it prints the predicate, so the earlier conjunction must be
	// the verbatim start of the new one, followed by the appended conjuncts.
	conjunction := func(definition string) string {
		at, end := strings.Index(definition, " WHEN ("), strings.LastIndex(definition, ") EXECUTE FUNCTION ")
		if at < 0 || end <= at {
			t.Fatal("the preparation guard has no WHEN predicate", definition)
		}
		inner := definition[at+7 : end]
		// PostgreSQL prints an AND chain as one parenthesized group, so the
		// outer parentheses wrap the whole chain. A body such as "(a) AND (b)"
		// would be mis-stripped, which fails this row rather than passing it.
		if strings.HasPrefix(inner, "(") && strings.HasSuffix(inner, ")") {
			inner = inner[1 : len(inner)-1]
		}
		return inner
	}
	if earlier, carried := conjunction(before), conjunction(predicate()); !strings.HasPrefix(carried, earlier+" AND ") ||
		!strings.Contains(earlier, "'identity.password.signup'::text") {
		t.Fatal("the earlier signup exception was not carried verbatim", earlier, carried)
	}
	if err := clear(committed, ""); err == nil {
		t.Fatal("a committed completion's preparation was cleared")
	}
	if err := clear(unrelated, ""); err == nil {
		t.Fatal("an unrelated aborted purpose was exempted")
	}
	if err := clear(pending, ""); err == nil {
		t.Fatal("a pending completion was cleared without its aborted terminal")
	}
	if err := clear(pending, ",preparation_profile=2,state='aborted',result_version=1,terminal_class='conflict',result=decode('a0','hex'),terminal_at=now(),updated_at=now()"); err == nil {
		t.Fatal("the terminal erasure changed the preparation profile")
	}
	if err := clear(pending, ",state='aborted',result_version=1,terminal_class='conflict',result=decode('a0','hex'),terminal_at=now(),updated_at=now()"); err != nil {
		t.Fatal("the aborted terminal could not end its preparation", err)
	}
	call, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, err := pool.Raw().Begin(call)
	if err != nil {
		t.Fatal(err)
	}
	n, err := RetireAbortedPasswordPreparations(call, tx, "aborted-prep", 10)
	if err != nil || n != 1 || tx.Commit(call) != nil {
		t.Fatal("historical aborted preparation was not retired exactly once", n, err)
	}
	var retained []string
	if err := pool.Raw().QueryRow(ctx, `SELECT array_agg(purpose ORDER BY purpose) FROM identity.commands WHERE tenant_id='aborted-prep' AND preparation_ciphertext IS NOT NULL`).Scan(&retained); err != nil ||
		strings.Join(retained, ",") != "identity.account.unlink,"+phoneResetCompletionOutputPurpose {
		t.Fatal("retirement cleared the wrong rows", retained, err)
	}
	// A later verbatim-carry extension of the guard keeps the printed
	// exemption call and its dependency.
	if _, err := pool.Raw().Exec(ctx, `DO $carry$
DECLARE definition text; header text; predicate text; when_at integer;
 execution_clause constant text := ' EXECUTE FUNCTION identity.guard_command_preparation()';
BEGIN
 SELECT pg_catalog.pg_get_triggerdef(t.oid) INTO definition FROM pg_catalog.pg_trigger t
  WHERE t.tgrelid='identity.commands'::pg_catalog.regclass AND t.tgname='identity_command_preparation_immutable';
 header := left(definition,length(definition)-length(execution_clause));
 when_at := strpos(header,' WHEN (');
 predicate := substring(header FROM when_at+7 FOR length(header)-when_at-7);
 header := left(header,when_at-1);
 EXECUTE 'DROP TRIGGER identity_command_preparation_immutable ON identity.commands';
 EXECUTE header || ' WHEN ((' || predicate || ') AND NOT (OLD.purpose=''identity.test.carried''))' || execution_clause;
END
$carry$`); err != nil {
		t.Fatal("carry the guard predicate verbatim", err)
	}
	if err := RequireAbortedPasswordPreparationErasure(ctx, pool); err != nil {
		t.Fatal("a verbatim carry lost the exemption", err)
	}
	// A later migration that replaces the guard without the exemption is
	// caught at composition even though the marker function remains.
	if _, err := pool.Raw().Exec(ctx, `DROP TRIGGER identity_command_preparation_immutable ON identity.commands; `+before); err != nil {
		t.Fatal("replace the guard without the exemption", err)
	}
	if err := RequireAbortedPasswordPreparationErasure(ctx, pool); !errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("the composition check accepted a guard that lost the exemption", err)
	}
	sweep, cancelSweep := context.WithTimeout(ctx, 5*time.Second)
	defer cancelSweep()
	swept, err := pool.Raw().Begin(sweep)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = swept.Rollback(ctx) }()
	if _, err := RetireAbortedPasswordPreparations(sweep, swept, "aborted-prep", 10); !errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("the sweep ran without a live exemption", err)
	}
	_ = rows
}
