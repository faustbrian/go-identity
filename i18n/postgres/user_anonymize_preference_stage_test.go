//go:build integration

package postgres

import (
	"context"

	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// Test-only adapter retains the provisional same-transaction assertions without
// exposing an unused production path beside the lifecycle-bound owner.
func (s *UserAnonymizePreferenceContributor) stage(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, limit int) (PreferenceAnonymizationResult, error) {
	return s.stageLifecycle(ctx, tx, scope, limit, nil)
}
