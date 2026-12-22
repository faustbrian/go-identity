package postgres

import (
	"context"
	"errors"
	"math"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestSecurityKeyMFARecordMigrationHasThreeBoundedForwardStages(t *testing.T) {
	for _, predecessor := range []string{"session_record_binding_v6", "session_record_binding_v7", "session_record_binding_v8", "session_record_binding_v9", "session_record_binding_passkey_mfa_v1", "session_record_binding_trusted_device_v1"} {
		source := SecurityKeyMFARecordMigrationSource{Schema: "session_store", Version: migrations.Version(math.MaxInt64) - 2, PreviousConstraint: predecessor}
		history, err := source.Load(t.Context())
		if err != nil || len(history) != 3 {
			t.Fatal("known original record history lost staged extension", predecessor, err)
		}
		for i, step := range history {
			if step.Version() != source.Version+migrations.Version(i) || step.TransactionMode() != migrations.TransactionModeDefault || step.DownSQL() != "" {
				t.Fatal("security-key schema changed immutable forward allocation")
			}
		}
	}
}

// The staged password-MFA replacement installs its own record and continuation
// pair; security keys must extend exactly that pair and drop both at cutover.
func TestSecurityKeyMFARecordMigrationFollowsStagedPasswordMFA(t *testing.T) {
	history, err := (SecurityKeyMFARecordMigrationSource{Schema: "session_store", Version: 23, PreviousConstraint: "session_record_binding_password_mfa_v1"}).Load(t.Context())
	if err != nil || len(history) != 3 {
		t.Fatal("staged password MFA predecessor not accepted", err)
	}
	for _, name := range []string{"session_record_binding_password_mfa_v1", "session_credential_continuation_password_mfa_v1"} {
		if !strings.Contains(history[0].UpSQL(), "conname='"+name+"'") || !strings.Contains(history[2].UpSQL(), "DROP CONSTRAINT "+name+";") {
			t.Fatal("security-key expansion or cutover lost the staged password MFA constraint", name)
		}
	}
}

func TestSecurityKeyMFARecordMigrationRejectsInvalidOwnerAndCancellation(t *testing.T) {
	for _, source := range []SecurityKeyMFARecordMigrationSource{
		{},
		{Schema: "public", Version: 23, PreviousConstraint: "session_record_binding_v9"},
		{Schema: "session.store", Version: 23, PreviousConstraint: "session_record_binding_v9"},
		{Schema: "session_store", PreviousConstraint: "session_record_binding_v9"},
		{Schema: "session_store", Version: migrations.Version(math.MaxInt64) - 1, PreviousConstraint: "session_record_binding_v9"},
		{Schema: "session_store", Version: 23},
		{Schema: "session_store", Version: 23, PreviousConstraint: "session_record_binding_v10"},
	} {
		history, err := source.Load(t.Context())
		if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || history != nil {
			t.Fatal("invalid migration owner/allocation yielded history", err)
		}
	}
	source := SecurityKeyMFARecordMigrationSource{Schema: "session_store", Version: 23, PreviousConstraint: "session_record_binding_v9"}
	//glippy:ignore nil-context -- this test proves a nil context is rejected.
	if history, err := source.Load(nil); err == nil || history != nil {
		t.Fatal("nil migration context admitted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if history, err := source.Load(ctx); !errors.Is(err, context.Canceled) || history != nil {
		t.Fatal("cancelled migration lost cancellation or returned history", err)
	}
}
