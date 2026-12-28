package postgres

import (
	"context"
	"crypto/hmac"
	"encoding/hex"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/risk/internal/velocity"
	"github.com/jackc/pgx/v5"
)

// originalRecoverableAttempt reconstructs only this primary's authenticated
// original row. It does not declare native truth or authorize dispatch. The
// exact original RecordResult transition remains the sole terminal writer.
// Close the shared scope/row locks before any native receipt readback.
// A pending row journaled under another fingerprint, such as before a policy
// change altered its dimension set, is bound by its own recorded binding.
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
	recorded, sequence, state, err := s.velocityRecorded(bounded, tx, c)
	if err != nil {
		return velocity.Attempt{}, err
	}
	if recorded.Fingerprint != c.Bindings().Fingerprint {
		if state != "pending" {
			return velocity.Attempt{}, risk.ErrInvalidCounterCommand
		}
		if err := tx.Commit(bounded); err != nil {
			return velocity.Attempt{}, identity.UnavailableError{}
		}
		return velocity.BindRecordedAttempt(recorded, func(resultCtx context.Context, snapshot []risk.Counter) error {
			return s.retainRecorded(resultCtx, sequence, recorded, snapshot)
		})
	}
	sequence, state, _, err = s.velocityRead(bounded, tx, c, true)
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

// velocityRecorded reads the sealed original row for c's attempt by its unique
// identity alone, so a row whose fingerprint, policy version or profile no
// longer matches c is still found. It returns the row's own binding.
func (s *velocityJournal) velocityRecorded(ctx context.Context, tx pgx.Tx, c risk.CounterCommand) (risk.CounterBinding, int64, string, error) {
	b := c.Bindings()
	digest, err := s.replay.Attempt(c)
	if err != nil {
		return risk.CounterBinding{}, 0, "", err
	}
	var sequence, window int64
	var state, policy, limit string
	var fingerprint []byte
	var prepared time.Time
	if err := tx.QueryRow(ctx, `SELECT sequence,outcome,counter_fingerprint,policy_version::text,prepared_at,window_us,attempt_limit::text FROM `+s.schema+`.velocity_attempts WHERE tenant_id=$1 AND namespace_digest=$2 AND operation=$3 AND phase=$4 AND attempt_digest=$5 FOR UPDATE`, b.Tenant, s.namespace, string(b.Operation), string(b.Phase), digest[:]).Scan(&sequence, &state, &fingerprint, &policy, &prepared, &window, &limit); err != nil || len(fingerprint) != 32 {
		return risk.CounterBinding{}, 0, "", identity.UnavailableError{}
	}
	if err := s.checkVelocitySeal(ctx, tx, sequence); err != nil {
		return risk.CounterBinding{}, 0, "", err
	}
	recorded := risk.CounterBinding{Tenant: b.Tenant, Operation: b.Operation, Attempt: b.Attempt, Phase: b.Phase, PreparedAt: prepared, Window: time.Duration(window) * time.Microsecond, Fingerprint: hex.EncodeToString(fingerprint)}
	if recorded.Fingerprint == b.Fingerprint {
		return recorded, sequence, state, nil
	}
	recorded.PolicyVersion, err = strconv.ParseUint(policy, 10, 64)
	if err != nil || recorded.PolicyVersion == 0 || window <= 0 || window > time.Hour.Microseconds() {
		return risk.CounterBinding{}, 0, "", identity.UnavailableError{}
	}
	recorded.Limit, err = strconv.ParseUint(limit, 10, 64)
	if err != nil || recorded.Limit == 0 || recorded.Limit > 120 {
		return risk.CounterBinding{}, 0, "", identity.UnavailableError{}
	}
	recorded.Targets, err = s.readReplayTargets(ctx, tx, sequence, b.Operation, b.Phase, recorded.Window)
	if err != nil {
		return risk.CounterBinding{}, 0, "", err
	}
	return recorded, sequence, state, nil
}

// retainRecorded moves one recorded row from pending to committed with the
// native receipt's snapshot. Only one concurrent recovery writes: the row lock
// orders them, and a later one finding the same committed snapshot writes
// nothing. Any other state or snapshot is refused.
func (s *velocityJournal) retainRecorded(ctx context.Context, sequence int64, r risk.CounterBinding, snapshot []risk.Counter) error {
	if ctx == nil {
		return identity.InvalidInputError{Field: "context"}
	}
	if len(snapshot) != len(r.Targets) || !velocitySnapshotsValid(r, snapshot) {
		return risk.ErrInvalidCounterResult
	}
	bounded, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	tx, err := s.pool.Raw().BeginTx(bounded, pgx.TxOptions{})
	if err != nil {
		return identity.UnavailableError{}
	}
	defer velocityRollbackContext(bounded, tx)
	if err := s.scopeLock(bounded, tx, r.Tenant, true); err != nil {
		return err
	}
	var state string
	var fingerprint []byte
	if err := tx.QueryRow(bounded, `SELECT outcome,counter_fingerprint FROM `+s.schema+`.velocity_attempts WHERE sequence=$1 AND tenant_id=$2 AND namespace_digest=$3 FOR UPDATE`, sequence, r.Tenant, s.namespace).Scan(&state, &fingerprint); err != nil {
		return identity.UnavailableError{}
	}
	expected, _ := hex.DecodeString(r.Fingerprint)
	if !hmac.Equal(expected, fingerprint) {
		return risk.ErrInvalidCounterResult
	}
	if err := s.checkVelocitySeal(bounded, tx, sequence); err != nil {
		return err
	}
	if state != "pending" {
		stored, err := s.readVelocitySnapshot(bounded, tx, sequence)
		if err != nil {
			return err
		}
		if state != "committed" || !velocitySnapshotsEqual(snapshot, stored) {
			return risk.ErrInvalidCounterResult
		}
		return nil
	}
	if err := s.writerOpen(bounded, tx, r.Tenant); err != nil {
		return err
	}
	if err := s.stageVelocityTerminal(bounded, tx, sequence, r, "committed", snapshot); err != nil {
		return err
	}
	if err := tx.Commit(bounded); err != nil {
		return identity.UnavailableError{}
	}
	return nil
}

func (s *velocityJournal) readVelocitySnapshot(ctx context.Context, tx pgx.Tx, sequence int64) ([]risk.Counter, error) {
	rows, err := tx.Query(ctx, `SELECT dimension,value::text,observed_at,started_at,expires_at FROM `+s.schema+`.velocity_snapshots WHERE sequence=$1 ORDER BY dimension LIMIT 5`, sequence)
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	defer rows.Close()
	var snapshot []risk.Counter
	for rows.Next() {
		var v risk.Counter
		var value string
		if err := rows.Scan(&v.Kind, &value, &v.ObservedAt, &v.WindowStartedAt, &v.WindowExpiresAt); err != nil {
			return nil, identity.UnavailableError{}
		}
		if v.Value, err = strconv.ParseUint(value, 10, 64); err != nil {
			return nil, identity.UnavailableError{}
		}
		snapshot = append(snapshot, v)
	}
	if rows.Err() != nil {
		return nil, identity.UnavailableError{}
	}
	return snapshot, nil
}
