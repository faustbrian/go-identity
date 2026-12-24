package postgres

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// StatusCascadeConsumerScope selects one original committed status cascade.
// A worker must obtain it from trusted dispatch; identifiers are locators,
// not credentials. Only the password compromise cascade admits today.
type StatusCascadeConsumerScope struct {
	TenantID  identity.TenantID
	UserID    identity.UserID
	CascadeID identity.CascadeID
	CommandID identity.CommandID
}

// Format keeps pseudonymous subject and cascade identifiers out of diagnostics.
func (StatusCascadeConsumerScope) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.StatusCascadeConsumerScope(redacted)"))
}

// StatusCascadeConsumerSelection pins one configured consumer and the
// contract frozen at admission. Use worker configuration, never a selection
// supplied in an input event or other external request.
type StatusCascadeConsumerSelection struct {
	ID       string
	Contract StatusConsumerContract
}

// StatusConsumerOutcome is one consumer's terminal acknowledgement.
type StatusConsumerOutcome string

const (
	// StatusConsumerApplied means the consumer removed every local effect the
	// cascade's trigger invalidates.
	StatusConsumerApplied StatusConsumerOutcome = "applied"
	// StatusConsumerNotApplicable means the consumer held nothing to change.
	StatusConsumerNotApplicable StatusConsumerOutcome = "not_applicable"
	// StatusConsumerLimited means the consumer finished locally but could not
	// ensure an external effect. Settlement reports it, never hides it.
	StatusConsumerLimited StatusConsumerOutcome = "limited"
)

func (o StatusConsumerOutcome) valid() bool {
	return o == StatusConsumerApplied || o == StatusConsumerNotApplicable || o == StatusConsumerLimited
}

// StatusCascadeConsumerAdmission describes the original committed trigger
// and any retained acknowledgement of the selected consumer. Do not retain it
// after the borrowing transaction ends. It never asserts whole-cascade
// completion; read ReadStatusCascadeSettlement for that.
type StatusCascadeConsumerAdmission struct {
	Scope            StatusCascadeConsumerScope
	OperationID      string
	EventID          string
	EventType        string
	AuthorityVersion uint64
	AggregateVersion uint64
	RequestedAt      time.Time
	Deadline         time.Time
	Outcome          StatusConsumerOutcome
	AcknowledgedAt   time.Time
}

// Format keeps the original event, subject state and time out of diagnostics.
func (StatusCascadeConsumerAdmission) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.StatusCascadeConsumerAdmission(redacted)"))
}

func invalidStatusCascadeConsumer() error {
	return identity.InvalidInputError{Field: "status_cascade_consumer"}
}

func statusCascadeConsumerScopeValid(scope StatusCascadeConsumerScope) bool {
	shape := identity.User{TenantID: scope.TenantID, ID: scope.UserID, Status: identity.StatusActive, Version: 1}
	_, cascadeErr := identity.ParseCascadeID(string(scope.CascadeID))
	_, commandErr := identity.ParseCommandID(string(scope.CommandID))
	return shape.Validate(scope.TenantID) == nil && cascadeErr == nil && commandErr == nil
}

func statusCascadeConsumerSelectionValid(scope StatusCascadeConsumerScope, selection StatusCascadeConsumerSelection) bool {
	return statusCascadeConsumerScopeValid(scope) && selection.Contract.Version != 0 && selection.Contract.Fingerprint != ([32]byte{}) &&
		slices.Contains(identity.PasswordCompromiseConsumers(), selection.ID)
}

// LockStatusCascadeConsumer locks the selected consumer of an original
// committed password compromise cascade in the caller's transaction. It
// admits only the original command, trigger event and frozen contract, and
// returns any retained acknowledgement. The caller supplies a finite context
// and owns commit and rollback. It does not apply an effect or acknowledge.
func LockStatusCascadeConsumer(ctx context.Context, tx pgx.Tx, scope StatusCascadeConsumerScope, selection StatusCascadeConsumerSelection) (StatusCascadeConsumerAdmission, error) {
	var zero StatusCascadeConsumerAdmission
	if ctx == nil || nilQueryDependency(tx) || !statusCascadeConsumerSelectionValid(scope, selection) {
		return zero, invalidStatusCascadeConsumer()
	}
	var operation, event, eventType, authority, aggregate string
	var requested, deadline time.Time
	var version uint32
	var fingerprint []byte
	var outcome *string
	var acknowledged *time.Time
	err := tx.QueryRow(ctx, lockStatusCascadeConsumerSQL, string(scope.TenantID), string(scope.UserID), string(scope.CascadeID), string(scope.CommandID), selection.ID).Scan(
		&operation, &event, &eventType, &authority, &aggregate, &requested, &deadline, &version, &fingerprint, &outcome, &acknowledged)
	if errors.Is(err, pgx.ErrNoRows) {
		return zero, identity.ForbiddenError{}
	}
	if err != nil {
		return zero, readFailure(ctx, err)
	}
	if version != selection.Contract.Version || !bytes.Equal(fingerprint, selection.Contract.Fingerprint[:]) {
		return zero, identity.ConflictError{}
	}
	authorityVersion, e1 := strconv.ParseUint(authority, 10, 64)
	aggregateVersion, e2 := strconv.ParseUint(aggregate, 10, 64)
	if e1 != nil || e2 != nil || authorityVersion <= 1 || aggregateVersion == 0 || event != lifecycleEventID(scope.CommandID, 0) ||
		!postgresExactTime(requested) || !postgresExactTime(deadline) || !deadline.After(requested) || (outcome == nil) != (acknowledged == nil) {
		return zero, identity.UnavailableError{}
	}
	out := StatusCascadeConsumerAdmission{
		Scope: scope, OperationID: operation, EventID: event, EventType: eventType,
		AuthorityVersion: authorityVersion, AggregateVersion: aggregateVersion,
		RequestedAt: requested.UTC(), Deadline: deadline.UTC(),
	}
	if outcome != nil {
		out.Outcome = StatusConsumerOutcome(*outcome)
		if !out.Outcome.valid() || !postgresExactTime(*acknowledged) {
			return zero, identity.UnavailableError{}
		}
		out.AcknowledgedAt = acknowledged.UTC()
	}
	if err := ctx.Err(); err != nil {
		return zero, readFailure(ctx, err)
	}
	return out, nil
}

// AcknowledgeStatusCascadeConsumer records the selected consumer's terminal
// outcome, once. The caller must already have applied, in this transaction,
// every local effect the outcome claims. It re-locks the original admission;
// a replay with the same outcome returns the original acknowledgement and a
// different outcome is a ConflictError. Commit belongs to the caller; read
// back an unknown commit through LockStatusCascadeConsumer.
func AcknowledgeStatusCascadeConsumer(ctx context.Context, tx pgx.Tx, scope StatusCascadeConsumerScope, selection StatusCascadeConsumerSelection, outcome StatusConsumerOutcome) (StatusCascadeConsumerAdmission, error) {
	if !outcome.valid() {
		return StatusCascadeConsumerAdmission{}, invalidStatusCascadeConsumer()
	}
	admission, err := LockStatusCascadeConsumer(ctx, tx, scope, selection)
	if err != nil {
		return StatusCascadeConsumerAdmission{}, err
	}
	if admission.Outcome != "" {
		if admission.Outcome != outcome {
			return StatusCascadeConsumerAdmission{}, identity.ConflictError{}
		}
		return admission, nil
	}
	var acknowledged time.Time
	err = tx.QueryRow(ctx, `INSERT INTO identity.status_consumer_acknowledgements(tenant_id,cascade_id,consumer_id,outcome,acknowledged_at)
 VALUES($1,$2,$3,$4,date_trunc('microseconds',clock_timestamp())) RETURNING acknowledged_at`,
		string(scope.TenantID), string(scope.CascadeID), selection.ID, string(outcome)).Scan(&acknowledged)
	if err != nil || ctx.Err() != nil {
		return StatusCascadeConsumerAdmission{}, readFailure(ctx, err)
	}
	admission.Outcome, admission.AcknowledgedAt = outcome, acknowledged.UTC()
	return admission, nil
}

// StatusCascadeSettlement is a derived observation of one status cascade's
// acknowledgements, not current authority. Status is RevocationCompleted only
// when every frozen consumer has an acknowledgement, and RevocationPending
// otherwise. Limited lists consumers that acknowledged limited. The cascade
// row itself stays pending: there is no status-cascade terminalizer yet.
type StatusCascadeSettlement struct {
	Status    identity.RevocationStatus
	Consumers []identity.RevocationOwnerReceipt
	Limited   []string
}

// ReadStatusCascadeSettlement derives the settlement of one original
// password compromise cascade from its acknowledgements in the caller's
// transaction. It fails closed: a missing acknowledgement keeps the cascade
// pending, and a consumer set that differs from the frozen manifest, in
// order or membership, is UnavailableError, never a completion.
func ReadStatusCascadeSettlement(ctx context.Context, tx pgx.Tx, scope StatusCascadeConsumerScope) (StatusCascadeSettlement, error) {
	var zero StatusCascadeSettlement
	if ctx == nil || nilQueryDependency(tx) || !statusCascadeConsumerScopeValid(scope) {
		return zero, invalidStatusCascadeConsumer()
	}
	rows, err := tx.Query(ctx, readStatusCascadeSettlementSQL, string(scope.TenantID), string(scope.UserID), string(scope.CascadeID), string(scope.CommandID))
	if err != nil {
		return zero, readFailure(ctx, err)
	}
	defer rows.Close()
	manifest := identity.PasswordCompromiseConsumers()
	out := StatusCascadeSettlement{Status: identity.RevocationCompleted}
	for rows.Next() {
		var ordinal int16
		var consumer string
		var outcome *string
		if err := rows.Scan(&ordinal, &consumer, &outcome); err != nil {
			return zero, readFailure(ctx, err)
		}
		if int(ordinal) != len(out.Consumers) || int(ordinal) >= len(manifest) || manifest[ordinal] != consumer {
			return zero, identity.UnavailableError{}
		}
		receipt := identity.RevocationOwnerReceipt{Owner: consumer, Status: identity.RevocationPending}
		switch {
		case outcome == nil:
			out.Status = identity.RevocationPending
		case !StatusConsumerOutcome(*outcome).valid():
			return zero, identity.UnavailableError{}
		default:
			receipt.Status = identity.RevocationCompleted
			if StatusConsumerOutcome(*outcome) == StatusConsumerLimited {
				out.Limited = append(out.Limited, consumer)
			}
		}
		out.Consumers = append(out.Consumers, receipt)
	}
	if err := rows.Err(); err != nil {
		return zero, readFailure(ctx, err)
	}
	if len(out.Consumers) == 0 {
		return zero, identity.ForbiddenError{}
	}
	if len(out.Consumers) != len(manifest) {
		return zero, identity.UnavailableError{}
	}
	if err := ctx.Err(); err != nil {
		return zero, readFailure(ctx, err)
	}
	return out, nil
}

const statusCascadeConsumerOriginSQL = ` FROM identity.status_cascades c
 JOIN identity.status_consumers m USING(tenant_id,cascade_id)
 JOIN identity.commands j ON (j.tenant_id,j.purpose,j.command_id)=(c.tenant_id,c.operation,c.command_key)
 LEFT JOIN identity.status_consumer_acknowledgements a ON (a.tenant_id,a.cascade_id,a.consumer_id)=(m.tenant_id,m.cascade_id,m.consumer_id)
 WHERE c.tenant_id=$1 AND c.user_id=$2 AND c.cascade_id=$3 AND c.command_id=$4 AND c.generation=1
 AND c.manifest_version='identity-lifecycle-consumers-v1' AND c.state='pending' AND j.state='committed'
 AND c.operation='` + identity.PasswordCompromiseOperationID + `' AND c.trigger_event_type='password.compromised.v1'
 AND c.trigger_schema_version=1 AND m.state='pending'`

// Only the selected consumer row is locked; its acknowledgement insert takes
// the foreign key's share lock on the same row inside this transaction.
const lockStatusCascadeConsumerSQL = `SELECT c.operation,c.trigger_event_id,c.trigger_event_type,c.authority_version::text,
 c.aggregate_version::text,c.requested_at,c.deadline,m.contract_version,m.contract_fingerprint,a.outcome,a.acknowledged_at` +
	statusCascadeConsumerOriginSQL + ` AND m.consumer_id=$5 FOR UPDATE OF m`

const readStatusCascadeSettlementSQL = `SELECT m.ordinal,m.consumer_id,a.outcome` + statusCascadeConsumerOriginSQL + ` ORDER BY m.ordinal`

// StatusConsumerAcknowledgementMigrationSource adds the append-only
// acknowledgement ledger for status cascade consumers. It must run after the
// status schema and PasswordCompromiseCascadeMigrationSource. Creating the
// foreign key briefly takes a share row exclusive lock on status_consumers,
// bounded by lock_timeout. There is no backfill or down migration.
type StatusConsumerAcknowledgementMigrationSource struct{ Version migrations.Version }

var _ migrations.Source = StatusConsumerAcknowledgementMigrationSource{}

// Load returns the single creation step.
func (s StatusConsumerAcknowledgementMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version >= migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "status_consumer_acknowledgement_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	step, err := migrations.NewMigration(s.Version, "identity_status_consumer_acknowledgements", migrations.TransactionModeDefault, statusConsumerAcknowledgementSQL, "")
	if err != nil {
		return nil, err
	}
	return []migrations.Migration{step}, nil
}

const statusConsumerAcknowledgementSQL = `SET LOCAL lock_timeout='2s';
CREATE TABLE identity.status_consumer_acknowledgements (
 tenant_id identity.directory_id NOT NULL,
 cascade_id text COLLATE "C" NOT NULL,
 consumer_id text COLLATE "C" NOT NULL,
 outcome text COLLATE "C" NOT NULL CHECK (outcome IN ('applied','not_applicable','limited')),
 acknowledged_at timestamptz NOT NULL CHECK (isfinite(acknowledged_at)),
 PRIMARY KEY(tenant_id,cascade_id,consumer_id),
 FOREIGN KEY(tenant_id,cascade_id,consumer_id) REFERENCES identity.status_consumers(tenant_id,cascade_id,consumer_id)
);`
