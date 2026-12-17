package postgres

import (
	"context"
	"errors"
	"math"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestMFAClockLeadMigrationRejectsInvalidOwnerAndPreservesCancellation(t *testing.T) {
	for name, source := range map[string]MFAClockLeadMigrationSource{
		"zero":                {},
		"reserved schema":     {Schema: "public", Version: 23, PreviousConstraint: "session_record_binding_v7"},
		"zero version":        {Schema: "session_store", PreviousConstraint: "session_record_binding_v7"},
		"no cutover slot":     {Schema: "session_store", Version: migrations.Version(math.MaxInt64) - 1, PreviousConstraint: "session_record_binding_v7"},
		"magic-link only":     {Schema: "session_store", Version: 23, PreviousConstraint: "session_record_binding_v6"},
		"unknown predecessor": {Schema: "session_store", Version: 23, PreviousConstraint: "session_record_binding_v10"},
	} {
		t.Run(name, func(t *testing.T) {
			history, err := source.Load(t.Context())
			if !errors.As(err, new(identity.InvalidInputError)) || history != nil {
				t.Fatal("invalid migration allocation or owner produced history", err)
			}
		})
	}
	source := MFAClockLeadMigrationSource{Schema: "session_store", Version: 23, PreviousConstraint: "session_record_binding_v7"}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if history, err := source.Load(ctx); !errors.Is(err, context.Canceled) || history != nil {
		t.Fatal("cancelled migration returned history or lost cancellation", err)
	}
}

func TestMFAClockLeadMigrationReservesThreeTransactionalStages(t *testing.T) {
	for _, predecessor := range []string{"session_record_binding_v7", "session_record_binding_v8", "session_record_binding_v9", "session_record_binding_passkey_mfa_v1", "session_record_binding_trusted_device_v1"} {
		t.Run(predecessor, func(t *testing.T) {
			source := MFAClockLeadMigrationSource{Schema: "session_store", Version: migrations.Version(math.MaxInt64) - 2, PreviousConstraint: predecessor}
			history, err := source.Load(t.Context())
			if err != nil || len(history) != 3 {
				t.Fatal("known predecessor did not retain all three lock-safe stages", err)
			}
			for i, step := range history {
				if step.Version() != source.Version+migrations.Version(i) || step.TransactionMode() != migrations.TransactionModeDefault || step.DownSQL() != "" || strings.Contains(step.UpSQL(), "@") {
					t.Fatal("migration lost its consecutive transactional forward-only allocation")
				}
			}
			if !strings.Contains(history[0].UpSQL(), "NOT VALID") || !strings.Contains(history[1].UpSQL(), "VALIDATE CONSTRAINT session_record_binding_clock_lead_v1") || !strings.Contains(history[2].UpSQL(), "DROP CONSTRAINT "+predecessor) {
				t.Fatal("stages are not expand, validate and cutover")
			}
		})
	}
}
