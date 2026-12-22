package postgres

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestPasswordMFAMigrationRejectsUnknownPredecessorAndInvalidOwner(t *testing.T) {
	for name, source := range map[string]PasswordMFAMigrationSource{
		"own successor":       {Schema: "session_store", Version: 7, PreviousConstraint: "session_record_binding_v7"},
		"unknown predecessor": {Schema: "session_store", Version: 7, PreviousConstraint: "session_record_binding_v10"},
		"continuation name":   {Schema: "session_store", Version: 7, PreviousConstraint: "session_credential_continuation_passkey_mfa_v1"},
		"reserved schema":     {Schema: "public", Version: 7, PreviousConstraint: "session_record_binding_passkey_mfa_v1"},
		"qualified schema":    {Schema: "session.store", Version: 7, PreviousConstraint: "session_record_binding_trusted_device_v1"},
		"zero version":        {Schema: "session_store", PreviousConstraint: "session_record_binding_passkey_mfa_v1"},
		"version overflow":    {Schema: "session_store", Version: migrations.Version(math.MaxInt64) + 1, PreviousConstraint: "session_record_binding_trusted_device_v1"},
		"no validation slot":  {Schema: "session_store", Version: migrations.Version(math.MaxInt64), PreviousConstraint: "session_record_binding_passkey_mfa_v1"},
		"no cutover slot":     {Schema: "session_store", Version: migrations.Version(math.MaxInt64) - 1, PreviousConstraint: "session_record_binding_trusted_device_v1"},
	} {
		t.Run(name, func(t *testing.T) {
			history, err := source.Load(t.Context())
			if _, ok := errors.AsType[identity.InvalidInputError](err); !ok || history != nil {
				t.Fatal("invalid password MFA predecessor or owner produced history", err)
			}
		})
	}
	source := PasswordMFAMigrationSource{Schema: "session_store", Version: 7, PreviousConstraint: "session_record_binding_passkey_mfa_v1"}
	//glippy:ignore nil-context -- this test proves a nil context is rejected.
	if history, err := source.Load(nil); err == nil || history != nil {
		t.Fatal("nil migration context admitted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if history, err := source.Load(ctx); !errors.Is(err, context.Canceled) || history != nil {
		t.Fatal("cancelled migration returned history or lost cancellation", err)
	}
}

func TestPasswordMFAMigrationKeepsV6HistoryForEmptyOrExplicitPredecessor(t *testing.T) {
	implicit, err := (PasswordMFAMigrationSource{Schema: "session_store", Version: 7}).Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	explicit, err := (PasswordMFAMigrationSource{Schema: "session_store", Version: 7, PreviousConstraint: "session_record_binding_v6"}).Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(implicit) != 1 || len(explicit) != 1 || implicit[0].UpSQL() != explicit[0].UpSQL() || implicit[0].Name() != explicit[0].Name() {
		t.Fatal("explicit v6 predecessor changed the installed password MFA history")
	}
	if !strings.Contains(implicit[0].UpSQL(), "ADD CONSTRAINT session_record_binding_v7 CHECK(") || !strings.Contains(implicit[0].UpSQL(), "DROP CONSTRAINT session_credential_continuation_v3;") {
		t.Fatal("v6 password MFA history no longer installs v7 and continuation v4")
	}
}

func TestPasswordMFAMigrationStagesTheNamedReplacedRecordPair(t *testing.T) {
	for previous, continuation := range map[string]string{
		"session_record_binding_passkey_mfa_v1":    "session_credential_continuation_passkey_mfa_v1",
		"session_record_binding_trusted_device_v1": "session_credential_continuation_trusted_device_v1",
	} {
		t.Run(previous, func(t *testing.T) {
			history, err := (PasswordMFAMigrationSource{Schema: "session_store", Version: 41, PreviousConstraint: previous}).Load(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if len(history) != 3 {
				t.Fatal("password MFA extension is not three staged steps", len(history))
			}
			for i, stage := range []struct {
				name, mode string
				want       []string
			}{
				{"identity_session_password_mfa_expand", "ACCESS EXCLUSIVE", []string{"(((%s) OR (", ")) IS TRUE) NOT VALID", "SET LOCAL lock_timeout = '2s';", "IN ACCESS EXCLUSIVE MODE", "c.conname='" + previous + "'", "c.conname='" + continuation + "'", "ADD CONSTRAINT session_record_binding_password_mfa_v1 ", "ADD CONSTRAINT session_credential_continuation_password_mfa_v1 ", "NOT VALID", "NOT record ? ''TrustedDevice''"}},
				{"identity_session_password_mfa_validate", "SHARE UPDATE EXCLUSIVE", []string{"SET LOCAL lock_timeout = '2s';", "IN SHARE UPDATE EXCLUSIVE MODE", "VALIDATE CONSTRAINT session_record_binding_password_mfa_v1;", "VALIDATE CONSTRAINT session_credential_continuation_password_mfa_v1;"}},
				{"identity_session_password_mfa_cutover", "ACCESS EXCLUSIVE", []string{"SET LOCAL lock_timeout = '2s';", "IN ACCESS EXCLUSIVE MODE", "DROP CONSTRAINT " + previous + ";", "DROP CONSTRAINT " + continuation + ";"}},
			} {
				step := history[i]
				if step.Version() != migrations.Version(41+i) || step.Name() != stage.name {
					t.Fatal("password MFA stage has the wrong allocation", i, step.Version(), step.Name())
				}
				sql := step.UpSQL()
				prefix := "SET LOCAL lock_timeout = '2s';\nSET LOCAL search_path = pg_catalog;\nLOCK TABLE \"session_store\".sessions IN " + stage.mode + " MODE;\n"
				if !strings.HasPrefix(sql, prefix) {
					t.Fatal("password MFA stage does not open with its bounded lock", stage.name)
				}
				for _, want := range append(stage.want, `"session_store".sessions`) {
					if !strings.Contains(sql, want) {
						t.Fatal("password MFA stage SQL is missing", stage.name, want)
					}
				}
				if strings.Contains(sql, "session_record_binding_v6") || strings.Contains(sql, "@schema") || strings.Contains(sql, "@previous") || strings.Contains(sql, "@branch@") || strings.Contains(sql, "@require_validated@") {
					t.Fatal("password MFA stage reached for the replaced v6 history or left a placeholder", stage.name)
				}
			}
			if strings.Contains(history[1].UpSQL(), "ACCESS EXCLUSIVE") {
				t.Fatal("password MFA validation blocks ordinary reads and writes")
			}
			if strings.Count(history[0].UpSQL(), "IS TRUE) NOT VALID") != 2 {
				t.Fatal("password MFA expansion admits a NULL check result")
			}
			if strings.Contains(history[0].UpSQL(), "DROP CONSTRAINT") || strings.Contains(history[1].UpSQL(), "DROP CONSTRAINT") {
				t.Fatal("password MFA dropped its predecessor before cutover")
			}
		})
	}
}

// The v6 password MFA step and the recovery step built from its SQL are
// already applied in installed histories, and the runner refuses a changed
// checksum. These values were captured before PreviousConstraint existed.
func TestPasswordMFAMigrationAppliedChecksumsArePinned(t *testing.T) {
	pinned := func(t *testing.T, name string, source migrations.Source, checksum, digest string) {
		t.Helper()
		history, err := source.Load(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if len(history) != 1 {
			t.Fatal(name, "is no longer one applied step", len(history))
		}
		if got := history[0].Checksum().String(); got != checksum {
			t.Fatal(name, "applied checksum drifted", got)
		}
		if got := fmt.Sprintf("%x", sha256.Sum256([]byte(history[0].UpSQL()))); got != digest {
			t.Fatal(name, "SQL drifted", got)
		}
	}
	for _, previous := range []string{"", "session_record_binding_v6"} {
		pinned(t, "password MFA "+previous, PasswordMFAMigrationSource{Schema: "session_store", Version: 7, PreviousConstraint: previous}, "sha256:9b7805b954677f06bfbb99ddf4e90790ab2827d7fdfb9553aef670b78a57a8bb", "5d040528be68ee78b1a35222a6821f7d3ee2f7713efca621b4dd787c921a6b07")
	}
	pinned(t, "MFA recovery", MFARecoveryMigrationSource{Schema: "session_store", Version: 8}, "sha256:561ec9210be34aef6276a54f7bf0a0ba80750612d1ff48c5f7f0363397c0b783", "181090c9b8e312a5b9c003c4333a975d9431fb8d81e00cee96ec0dc2eb01df07")
}
