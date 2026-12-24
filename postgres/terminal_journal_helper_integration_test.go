//go:build integration

package postgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// terminalizeJournal writes a terminal without a coordinator's selected
// custody, for tests that drive the journal directly.
func terminalizeJournal(ctx context.Context, tx pgx.Tx, q claimRequest, r journalReservation, owner [16]byte, result identity.CommandResult, class string) error {
	return terminalizeJournalWith(ctx, tx, q, r, owner, result, class, false)
}
