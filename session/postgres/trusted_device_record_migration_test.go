package postgres

import (
	"context"
	"errors"
	"math"
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestTrustedDeviceRecordMigrationRejectsInvalidOwnerAndPreservesCancellation(t *testing.T) {
	for name, source := range map[string]TrustedDeviceRecordMigrationSource{
		"zero":                {},
		"reserved schema":     {Schema: "public", Version: 23, PreviousConstraint: "session_record_binding_v6"},
		"qualified schema":    {Schema: "session.store", Version: 23, PreviousConstraint: "session_record_binding_v6"},
		"zero version":        {Schema: "session_store", PreviousConstraint: "session_record_binding_v6"},
		"no validation slot":  {Schema: "session_store", Version: migrations.Version(math.MaxInt64), PreviousConstraint: "session_record_binding_v6"},
		"no cutover slot":     {Schema: "session_store", Version: migrations.Version(math.MaxInt64) - 1, PreviousConstraint: "session_record_binding_v6"},
		"missing predecessor": {Schema: "session_store", Version: 23},
		"unknown predecessor": {Schema: "session_store", Version: 23, PreviousConstraint: "session_record_binding_v10"},
	} {
		t.Run(name, func(t *testing.T) {
			history, err := source.Load(t.Context())
			var invalid identity.InvalidInputError
			if !errors.As(err, &invalid) || history != nil {
				t.Fatal("invalid migration allocation or owner produced history", err)
			}
		})
	}
	source := TrustedDeviceRecordMigrationSource{Schema: "session_store", Version: 23, PreviousConstraint: "session_record_binding_v6"}
	if history, err := source.Load(nil); err == nil || history != nil {
		t.Fatal("nil migration context admitted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if history, err := source.Load(ctx); !errors.Is(err, context.Canceled) || history != nil {
		t.Fatal("cancelled migration returned history or lost cancellation", err)
	}
}

func TestTrustedDeviceRecordMigrationReservesAllThreeTransactionalStages(t *testing.T) {
	for _, predecessor := range []string{"session_record_binding_v6", "session_record_binding_v7", "session_record_binding_v8", "session_record_binding_v9", "session_record_binding_passkey_mfa_v1"} {
		t.Run(predecessor, func(t *testing.T) {
			source := TrustedDeviceRecordMigrationSource{Schema: "session_store", Version: migrations.Version(math.MaxInt64) - 2, PreviousConstraint: predecessor}
			history, err := source.Load(t.Context())
			if err != nil || len(history) != 3 {
				t.Fatal("known predecessor did not retain all three lock-safe stages", err)
			}
			for i, step := range history {
				if step.Version() != source.Version+migrations.Version(i) || step.TransactionMode() != migrations.TransactionModeDefault || step.DownSQL() != "" {
					t.Fatal("migration lost its consecutive transactional forward-only allocation")
				}
			}
		})
	}
}
