package postgres

import (
	"context"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// Required families are always probed; optional provenance only narrows the
// historical probe. Probes read only live payload
// columns and never an erasure marker or worker progress.
func TestUserAnonymizePasswordKernelResidueSQLFollowsInstalledStorage(t *testing.T) {
	for mask := range 8 {
		s := passwordResidueStorage{phoneSubject: mask&1 != 0, phoneSuppressed: mask&2 != 0, credentialReplacements: mask&4 != 0}
		sql := s.residueSQL()
		if strings.Contains(sql, "identity.credential_replacements") != s.credentialReplacements {
			t.Fatal("the kernel replacement probe does not follow its installed table", mask)
		}
		if !strings.Contains(sql, uncommittedRetainedPreparationSQL) || !strings.Contains(sql, uncommittedAdminPasswordSetSQL) || !strings.Contains(sql, adminPasswordSetRetainedInputSQL) {
			t.Fatal("the interim unattributed preparation probe is missing", mask)
		}
		for _, table := range []string{"identity_password.replacements", "public.capability_identity_one_use"} {
			if !strings.Contains(sql, table) {
				t.Fatal("required family probe is missing", table, mask)
			}
		}
		if strings.Contains(sql, "phone_reset_request_preparation_subject_id") != s.phoneSubject || strings.Contains(sql, "phone_reset_request_preparation_suppressed") != s.phoneSuppressed {
			t.Fatal("phone provenance probes do not follow installed columns", mask)
		}
		for _, forbidden := range []string{"erased", "_after", "exhausted", "progress", "$3"} {
			if strings.Contains(sql, forbidden) {
				t.Fatal("residue read a marker, progress or a foreign parameter", forbidden, mask)
			}
		}
		for _, required := range []string{"'identity.password.change'", "'identity.password.set'", "'identity.admin.user-password-set'"} {
			if !strings.Contains(sql, required) {
				t.Fatal("a user-keyed or kernel replacement probe is missing", required, mask)
			}
		}
		if !strings.Contains(sql, "actor_kind='service-account'") {
			t.Fatal("the historical phone reset probe is missing", mask)
		}
	}
}

func TestUserAnonymizePasswordKernelResidueRequiresPasswordSelectionAndDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	selection := signupMaterialSelection()
	for name, call := range map[string]func() error{
		"nil context": func() error {
			//glippy:ignore nil-context -- the nil context refusal is the behaviour under test.
			_, err := ObserveUserAnonymizePasswordKernelResidue(nil, nil, signupMaterialScope(), selection)
			return err
		},
		"unbounded": func() error {
			_, err := ObserveUserAnonymizePasswordKernelResidue(context.Background(), &signupMaterialObservationTx{}, signupMaterialScope(), selection)
			return err
		},
		"foreign consumer": func() error {
			foreign := selection
			foreign.ID = "identity/session"
			_, err := ObserveUserAnonymizePasswordKernelResidue(ctx, &signupMaterialObservationTx{}, signupMaterialScope(), foreign)
			return err
		},
	} {
		if _, ok := call().(identity.InvalidInputError); !ok {
			t.Error(name, "was not refused as invalid input")
		}
	}
}

func TestUserAnonymizePasswordRetainedPreparationIndexMigration(t *testing.T) {
	history, err := (UserAnonymizePasswordRetainedPreparationIndexMigrationSource{Version: 40, MappingVersion: 41, InputVersion: 42}).Load(t.Context())
	if err != nil || len(history) != 3 {
		t.Fatal("load the retained preparation indexes", err)
	}
	for i, predicate := range []string{uncommittedRetainedPreparationSQL, uncommittedAdminPasswordSetSQL, adminPasswordSetRetainedInputSQL} {
		step := history[i]
		if step.TransactionMode() != migrations.TransactionModeNone || step.DownSQL() != "" ||
			!strings.HasPrefix(step.UpSQL(), "CREATE INDEX CONCURRENTLY ") || strings.Count(step.UpSQL(), ";") != 1 ||
			strings.Contains(step.UpSQL(), "IF NOT EXISTS") || !strings.HasSuffix(step.UpSQL(), "WHERE "+predicate+";") {
			t.Fatal("each index must be one concurrent, non-adopting build with the shared predicate", i)
		}
	}
	for _, bad := range []UserAnonymizePasswordRetainedPreparationIndexMigrationSource{{}, {Version: 2, MappingVersion: 2, InputVersion: 3}, {Version: 2, MappingVersion: 3, InputVersion: 3}} {
		if got, err := bad.Load(t.Context()); err == nil || got != nil {
			t.Fatal("invalid versions produced history", bad)
		}
	}
}
