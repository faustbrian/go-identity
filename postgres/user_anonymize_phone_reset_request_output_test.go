package postgres

import (
	"context"
	"errors"
	"math"
	"slices"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

func TestUserAnonymizePhoneResetRequestOutputRequiresBoundedCommand(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	for _, tc := range []struct {
		ctx context.Context
		tx  pgx.Tx
		id  identity.CommandID
	}{
		{nil, unusedPasswordResetOutputTx{}, "AAAAAAAAAAAAAAAAAAAAAQ"},
		{context.WithoutCancel(t.Context()), unusedPasswordResetOutputTx{}, "AAAAAAAAAAAAAAAAAAAAAQ"},
		{ctx, nil, "AAAAAAAAAAAAAAAAAAAAAQ"},
		{ctx, unusedPasswordResetOutputTx{}, ""},
	} {
		got, err := StageUserAnonymizePhoneResetRequestOutputErasure(tc.ctx, tc.tx, UserAnonymizeCascadeScope{}, tc.id, UserAnonymizePhoneResetRequestOutputSelection{})
		invalid, ok := errors.AsType[identity.InvalidInputError](err)
		if !ok || invalid.Field != "user_anonymize_phone_reset_request_output" || got != (UserAnonymizePhoneResetRequestOutputResult{}) {
			t.Fatal("incomplete or unbounded output disposition accessed borrowed transaction", err)
		}
	}
}

func TestUserAnonymizePhoneResetRequestOutputMigrationRejectsInvalidConfiguration(t *testing.T) {
	for _, source := range []UserAnonymizePhoneResetRequestOutputMigrationSource{
		{}, {Version: 10}, {Version: 10, ValidationVersion: 10}, {Version: 10, ValidationVersion: 9},
		{Version: 10, ValidationVersion: migrations.Version(math.MaxInt64) + 1},
	} {
		if history, err := source.Load(t.Context()); err == nil || history != nil {
			t.Fatal("invalid versions exposed phone request disposition history", err)
		}
	}
	source := UserAnonymizePhoneResetRequestOutputMigrationSource{Version: 29, ValidationVersion: 30}
	if history, err := source.Load(nil); err == nil || history != nil {
		t.Fatal("nil context exposed phone request disposition history", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if history, err := source.Load(ctx); !errors.Is(err, context.Canceled) || history != nil {
		t.Fatal("cancelled source exposed migration history", err)
	}
}

func TestUserAnonymizePhoneResetRequestOutputMigrationRetainsForwardHistory(t *testing.T) {
	source := UserAnonymizePhoneResetRequestOutputMigrationSource{Version: 29, ValidationVersion: 30}
	history, err := source.Load(t.Context())
	if err != nil || len(history) != 2 || history[0].Version() != 29 || history[1].Version() != 30 ||
		history[0].Name() != "identity_phone_reset_request_output_disposition" || history[1].Name() != "identity_phone_reset_request_output_disposition_validate" {
		t.Fatal("phone request disposition lost ordered expansion and validation", err)
	}
	for _, step := range history {
		if step.DownSQL() != "" {
			t.Fatal("retained output disposition gained destructive down SQL")
		}
	}
	repeated, err := source.Load(t.Context())
	if err != nil || !slices.Equal(history, repeated) {
		t.Fatal("loading phone request disposition changed immutable history", err)
	}
}
