package postgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// RiskEpochPublicationLifecycleWriter is the configured durable outbox owner
// for exactly risk_valkey.epoch_published.v1. It is not a request callback or a
// generic canonical-event sink. The marker must name that exact schema.
// Persist receives the original native transaction and closed metadata only
// after its locked owner rechecks actual lease/cut/revision/time. It must use
// the existing outbox binding, uniqueness, immutable-digest and pruning owner;
// it must not commit, roll back, retain the transaction or perform network IO.
// The bool is true only for newly accepted persistence, false only for an exact
// retained duplicate. Missing, changed or conflicting state returns an error,
// never a guessed duplicate. Context bounds the same native transaction.
type RiskEpochPublicationLifecycleWriter interface {
	RiskEpochPublicationSchema() identity.LifecycleEventSchemaV1
	PersistRiskEpochPublication(context.Context, pgx.Tx, kernel.RiskEpochPublicationLifecycle) (inserted bool, err error)
}
