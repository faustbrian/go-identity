package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

var _ func(context.Context, pgx.Tx, UserAnonymizeCascadeScope, UserAnonymizeSignupOutputSelection) (UserAnonymizeSignupOutputResult, error) = StageUserAnonymizeSignupOutputErasure

func TestUserAnonymizeSignupOutputRejectsInvalidWork(t *testing.T) {
	if got, err := StageUserAnonymizeSignupOutputErasure(context.Background(), nil, UserAnonymizeCascadeScope{}, UserAnonymizeSignupOutputSelection{}); err == nil || got != (UserAnonymizeSignupOutputResult{}) {
		t.Fatal("an unbounded or absent transaction must not report erasure", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	cancel()
	if got, err := StageUserAnonymizeSignupOutputErasure(ctx, nil, UserAnonymizeCascadeScope{}, UserAnonymizeSignupOutputSelection{}); !errors.Is(err, context.Canceled) || got != (UserAnonymizeSignupOutputResult{}) {
		t.Fatal("cancellation must not return an erasure outcome", err)
	}
}

func TestUserAnonymizeSignupOutputMigrationRequiresOrderedVersions(t *testing.T) {
	for _, source := range []UserAnonymizeSignupOutputMigrationSource{{}, {Version: 10, ValidationVersion: 10}, {Version: 10, ValidationVersion: 9}} {
		if steps, err := source.Load(t.Context()); err == nil || len(steps) != 0 {
			t.Fatal("missing or unordered versions must fail without exposing migration SQL", err)
		}
	}
	steps, err := (UserAnonymizeSignupOutputMigrationSource{Version: 10, ValidationVersion: 11}).Load(t.Context())
	if err != nil || len(steps) != 2 || steps[0].Version() != 10 || steps[1].Version() != 11 {
		t.Fatal("the optional forward expansion and validation must stay ordered", err)
	}
}
