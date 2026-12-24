package postgres

import (
	"context"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// Each probe exists exactly when its storage does, reads only live payload
// columns and never an erasure marker or worker progress.
func TestUserAnonymizePasswordKernelResidueSQLFollowsInstalledStorage(t *testing.T) {
	for mask := range 32 {
		s := passwordResidueStorage{replacements: mask&1 != 0, grants: mask&2 != 0, registrations: mask&4 != 0, phoneSubject: mask&8 != 0, phoneSuppressed: mask&16 != 0}
		sql := s.residueSQL()
		for table, present := range map[string]bool{"identity_password.replacements": s.replacements, "public.capability_identity_one_use": s.grants, "identity.registration_bindings": s.registrations} {
			if strings.Contains(sql, table) != present {
				t.Fatal("probe does not follow installed storage", table, mask)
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
		if !strings.Contains(sql, "route_id='identity.password.change'") || strings.Count(sql, "SELECT ") < 2 {
			t.Fatal("unattached password-change outputs or the historical probe are missing", mask)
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
