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
	at := strings.Index(before, " WHEN (")
	if after := predicate(); at < 0 || !strings.Contains(after, before[at+7:strings.LastIndex(before, ") EXECUTE FUNCTION ")]) {
		t.Fatal("the earlier signup exception was not carried verbatim")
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
	// A later migration that replaces the guard without the exemption is
	// caught at composition even though the marker function remains.
	if _, err := pool.Raw().Exec(ctx, `DROP TRIGGER identity_command_preparation_immutable ON identity.commands; `+before); err != nil {
		t.Fatal("replace the guard without the exemption", err)
	}
	if err := RequireAbortedPasswordPreparationErasure(ctx, pool); !errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("the composition check accepted a guard that lost the exemption", err)
	}
	_ = rows
}
