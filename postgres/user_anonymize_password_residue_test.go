package postgres

import (
	"context"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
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
		if !strings.Contains(sql, "(state,terminal_class) IS DISTINCT FROM ('committed','committed')") {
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
