package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// The completion source refuses every malformed invocation before any read
// and never reports a usable acknowledgement for it.
func TestReadUserAnonymizeEmailCompletionRejectsInvalidInvocation(t *testing.T) {
	scope := kernel.UserAnonymizeCascadeScope{TenantID: "tenant", UserID: "AAAAAAAAAAAAAAAAAAAAAQ", CascadeID: "AQEBAQEBAQEBAQEBAQEBAQ", Generation: 1}
	configured := func() *LifecycleCheckpointContributor {
		return &LifecycleCheckpointContributor{pool: &database.Pool{}, domain: &kernel.EmailAnonymizationRetirementDomain{}, config: LifecycleCheckpointConfig{MaximumDuration: time.Second}}
	}
	var typedNil *pgxTxStub
	for name, c := range map[string]struct {
		owner *LifecycleCheckpointContributor
		ctx   context.Context
		tx    pgx.Tx
		scope kernel.UserAnonymizeCascadeScope
	}{
		"nil-contributor":    {nil, t.Context(), &pgxTxStub{}, scope},
		"missing-pool":       {&LifecycleCheckpointContributor{domain: &kernel.EmailAnonymizationRetirementDomain{}, config: LifecycleCheckpointConfig{MaximumDuration: time.Second}}, t.Context(), &pgxTxStub{}, scope},
		"unconfigured":       {&LifecycleCheckpointContributor{pool: &database.Pool{}, config: LifecycleCheckpointConfig{MaximumDuration: time.Second}}, t.Context(), &pgxTxStub{}, scope},
		"nil-transaction":    {configured(), t.Context(), nil, scope},
		"typed-nil-tx":       {configured(), t.Context(), typedNil, scope},
		"nil-context":        {configured(), nil, &pgxTxStub{}, scope},
		"missing-tenant":     {configured(), t.Context(), &pgxTxStub{}, kernel.UserAnonymizeCascadeScope{UserID: scope.UserID, CascadeID: scope.CascadeID, Generation: 1}},
		"missing-user":       {configured(), t.Context(), &pgxTxStub{}, kernel.UserAnonymizeCascadeScope{TenantID: scope.TenantID, CascadeID: scope.CascadeID, Generation: 1}},
		"malformed-cascade":  {configured(), t.Context(), &pgxTxStub{}, kernel.UserAnonymizeCascadeScope{TenantID: scope.TenantID, UserID: scope.UserID, CascadeID: "cascade", Generation: 1}},
		"missing-generation": {configured(), t.Context(), &pgxTxStub{}, kernel.UserAnonymizeCascadeScope{TenantID: scope.TenantID, UserID: scope.UserID, CascadeID: scope.CascadeID}},
	} {
		t.Run(name, func(t *testing.T) {
			ack, err := c.owner.ReadUserAnonymizeEmailCompletion(c.ctx, c.tx, c.scope)
			if !errors.As(err, new(identity.InvalidInputError)) || ack.Valid() {
				t.Fatal("invalid completion invocation was admitted", err)
			}
		})
	}
	for _, d := range []time.Duration{0, time.Microsecond, 6 * time.Second} {
		owner := configured()
		owner.config.MaximumDuration = d
		if _, err := owner.ReadUserAnonymizeEmailCompletion(t.Context(), &pgxTxStub{}, scope); !errors.As(err, new(identity.InvalidInputError)) {
			t.Fatal("unbounded completion duration was admitted", d, err)
		}
	}
}

// pgxTxStub fails every call; validation must refuse before reaching it.
type pgxTxStub struct{ pgx.Tx }
