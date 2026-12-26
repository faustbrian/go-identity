package postgres

import (
	"context"
	"errors"
	"strconv"

	identity "github.com/faustbrian/go-identity"
)

// UserAnonymizeNeverComposed is the absence reason a settlement records for a
// frozen consumer that this graph never composed. It is evidence that the
// graph never held that consumer's data, not evidence of erasure.
const UserAnonymizeNeverComposed = "never-composed"

// ErrUserAnonymizeConsumerNeverComposed means settlement closed this consumer
// as never composed for the generation. An owner application read or apply
// for it returns this, never an outage; nothing can be recorded over it.
var ErrUserAnonymizeConsumerNeverComposed = errors.New("identity/postgres: user anonymization consumer closed as never composed")

// UserAnonymizeAbsenceRead scans the single row one absence query selects in
// the caller's transaction. No row is pgx.ErrNoRows.
type UserAnonymizeAbsenceRead func(ctx context.Context, sql string, args []any, dest ...any) error

// UserAnonymizeConsumerAbsence proves that a frozen consumer was never composed
// in this graph and holds nothing for the scope's user. The composition owner
// implements it from its own durable record of composed consumers and the
// consumer's native storage: it answers true only when the consumer was never
// composed and none of its storage holds rows for the user. With lock set it
// must take a lock that conflicts with any write that composes a consumer, so
// a concurrent composition either commits first, keeping the consumer open,
// or waits for the settlement. It
// answers false for a consumer it cannot prove absent, including one composed
// earlier and disabled later, or one whose storage still holds the user's rows.
type UserAnonymizeConsumerAbsence interface {
	ProveUserAnonymizeConsumerNeverComposed(ctx context.Context, read UserAnonymizeAbsenceRead, scope UserAnonymizeCascadeScope, consumer string, lock bool) (bool, error)
}

// neverComposed filters the open consumers down to those the absence owner
// proves never composed. A nil owner proves none.
func neverComposed(ctx context.Context, absence UserAnonymizeConsumerAbsence, read UserAnonymizeAbsenceRead, scope UserAnonymizeCascadeScope, open []string, lock bool) ([]string, error) {
	if absence == nil {
		return nil, nil
	}
	var proven []string
	for _, consumer := range open {
		ok, err := absence.ProveUserAnonymizeConsumerNeverComposed(ctx, read, scope, consumer, lock)
		if err != nil {
			return nil, err
		}
		if ok {
			proven = append(proven, consumer)
		}
	}
	return proven, nil
}

const insertUserAnonymizeNeverComposedSQL = `INSERT INTO identity.user_anonymize_consumer_applications
 (tenant_id,cascade_id,generation,consumer_id,absence_reason,applied_at)
 VALUES($1,$2,$3::text::numeric,$4,'` + UserAnonymizeNeverComposed + `',statement_timestamp())`

// recordNeverComposed records the proven consumers inside the settlement Work.
func recordNeverComposed(ctx context.Context, w Work, scope UserAnonymizeCascadeScope, consumers []string) error {
	for _, consumer := range consumers {
		n, err := w.Exec(ctx, insertUserAnonymizeNeverComposedSQL, string(scope.TenantID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10), consumer)
		if err != nil {
			return err
		}
		if n != 1 {
			return identity.ConflictError{}
		}
	}
	return nil
}
