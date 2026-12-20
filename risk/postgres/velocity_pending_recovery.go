package postgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/risk/internal/velocity"
	"github.com/jackc/pgx/v5"
)

// originalRecoverableAttempt reconstructs only this primary's authenticated
// original row. It does not declare native truth or authorize dispatch. The
// exact original RecordResult transition remains the sole terminal writer.
// Close the shared scope/row locks before any native receipt readback.
func (j VelocityJournal) originalRecoverableAttempt(ctx context.Context, c risk.CounterCommand) (velocity.Attempt, error) {
	if j.state == nil || c.ValidateConfiguration(j.state.policy, j.state.keys) != nil {
		return velocity.Attempt{}, risk.ErrInvalidCounterCommand
	}
	if ctx == nil {
		return velocity.Attempt{}, identity.InvalidInputError{Field: "context"}
	}
	if err := ctx.Err(); err != nil {
		return velocity.Attempt{}, err
	}
	s := j.state
	bounded, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	tx, err := s.pool.Raw().BeginTx(bounded, pgx.TxOptions{})
	if err != nil {
		return velocity.Attempt{}, identity.UnavailableError{}
	}
	defer velocityRollbackContext(bounded, tx)
	if err := s.scopeLock(bounded, tx, c.Bindings().Tenant, true); err != nil {
		return velocity.Attempt{}, err
	}
	sequence, state, _, err := s.velocityRead(bounded, tx, c, true)
	if err != nil {
		return velocity.Attempt{}, err
	}
	if state != "pending" && state != "committed" {
		return velocity.Attempt{}, identity.UnavailableError{}
	}
	if err := tx.Commit(bounded); err != nil {
		return velocity.Attempt{}, identity.UnavailableError{}
	}
	a := VelocityAttempt{&velocityAttempt{owner: s, sequence: sequence, command: c}}
	return velocity.BindAttempt(c, func(resultCtx context.Context, result risk.CounterResult) error {
		outcome, snapshot, err := result.Declaration(c)
		if err != nil || outcome != risk.CounterCommitted {
			return risk.ErrInvalidCounterResult
		}
		return j.RecordResult(resultCtx, a, outcome, snapshot)
	})
}
