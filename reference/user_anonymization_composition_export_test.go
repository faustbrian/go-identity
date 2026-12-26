package reference

import (
	"context"

	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizationAbsenceForTest exposes the composed never-composed proof
// the settlement composition receives.
func UserAnonymizationAbsenceForTest(s StoreSet) kernel.UserAnonymizeConsumerAbsence {
	return s.userAnonymizationAbsence()
}

// WriteUserAnonymizationCompositionForTest runs the startup composition
// write in tx, so a test can hold it against a concurrent proof.
func WriteUserAnonymizationCompositionForTest(ctx context.Context, tx pgx.Tx, consumers []string) error {
	return writeUserAnonymizationComposition(ctx, tx, consumers)
}
