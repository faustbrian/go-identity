package postgres

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// GlobalCascadeEvent selects which global-authority cascade the identity/risk
// consumer is closing. Both close by the same proof: risk binds no global
// authority.
type GlobalCascadeEvent uint8

const (
	// GlobalCompromiseCascade is authority.global_compromised.v1.
	GlobalCompromiseCascade GlobalCascadeEvent = iota + 1
	// GlobalLogoutCascade is authority.global_logged_out.v1.
	GlobalLogoutCascade
)

// GlobalCompromiseReconcilerConfig selects the primary journal, the frozen
// identity/risk consumer contract, the exact configured velocity tenants and
// the freshness window: an observation older than Freshness by the primary's
// clock at acknowledgement no longer counts. RiskSchemas names every installed
// risk schema on this primary, the journal's own included; each must prove no
// global binding before the acknowledgement. NativeVerifier is the risk/valkey
// owner's paired native verifier (its PrimaryAuthorities): only observations
// that owner sealed are accepted.
type GlobalCompromiseReconcilerConfig struct {
	Journal        VelocityJournal
	NativeVerifier risk.VelocityNativeVerifier
	Contract       kernel.StatusConsumerContract
	Tenants        []string
	RiskSchemas    []string
	Freshness      time.Duration
}

// GlobalCompromiseReconciler is the only production caller of the kernel's
// identity/risk global-cascade acknowledgements. It persists subordinate
// checkpoints and acknowledges once, in one primary transaction, when every
// configured tenant has a fresh checkpoint taken after the cascade was
// requested whose epoch is still that tenant's healthy epoch, and every
// configured risk schema proves no global binding. Both methods hold every
// configured tenant's shared velocity scope lock, in sorted order, so no
// recovery can retire a checked epoch before the transaction commits. Zero is invalid; it owns no
// pool or goroutine. The cascade's requested_at and the checkpoint's
// observed_at are both this PostgreSQL primary's clock, so no skew bound applies
// when the kernel and risk schemas share one primary, as the Reference does.
type GlobalCompromiseReconciler struct{ state *globalCompromiseReconciler }
type globalCompromiseReconciler struct {
	journal   *velocityJournal
	verifier  risk.VelocityNativeVerifier
	contract  kernel.StatusConsumerContract
	tenants   []string
	schemas   []string
	freshness time.Duration
}

func (GlobalCompromiseReconciler) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.GlobalCompromiseReconciler(redacted)")
}

// ErrGlobalCompromisePending means the acknowledgement's prerequisites are not
// all durable and current: a configured tenant lacks a fresh, post-request
// checkpoint for its current healthy epoch, or the installed risk schema does
// not prove that it binds no global authority. The consumer stays pending.
var ErrGlobalCompromisePending = errors.New("risk/postgres: global cascade acknowledgement pending")

// GlobalCompromisePendingReason names why an acknowledgement stays pending.
type GlobalCompromisePendingReason uint8

const (
	// PendingCheckpoint: a configured tenant lacks a fresh, post-request
	// checkpoint of its current healthy epoch, or the observation presented
	// is not of a current healthy epoch.
	PendingCheckpoint GlobalCompromisePendingReason = iota + 1
	// PendingSchemaViolation: a configured risk schema does not prove that
	// it binds no global authority.
	PendingSchemaViolation
	// PendingSchemaUnconfigured: another schema on the primary holds a risk
	// table but is not in RiskSchemas, so it was never vetted.
	PendingSchemaUnconfigured
)

// GlobalCompromisePendingError is the typed ErrGlobalCompromisePending:
// errors.Is(err, ErrGlobalCompromisePending) holds for every reason. Schema
// names the schema for the two schema reasons; it is configuration, never
// tenant data. For PendingSchemaUnconfigured it may name another
// application's schema on a shared primary whose table name coincides with
// a risk table.
type GlobalCompromisePendingError struct {
	Reason GlobalCompromisePendingReason
	Schema string
}

func (e GlobalCompromisePendingError) Error() string {
	switch e.Reason {
	case PendingSchemaViolation:
		return ErrGlobalCompromisePending.Error() + ": risk schema " + e.Schema + " is not vetted"
	case PendingSchemaUnconfigured:
		return ErrGlobalCompromisePending.Error() + ": risk schema " + e.Schema + " is not in RiskSchemas"
	case PendingCheckpoint:
		return ErrGlobalCompromisePending.Error() + ": checkpoint missing or stale"
	default:
		return ErrGlobalCompromisePending.Error()
	}
}

// Is reports ErrGlobalCompromisePending.
func (GlobalCompromisePendingError) Is(target error) bool {
	return target == ErrGlobalCompromisePending
}

// NewGlobalCompromiseReconciler validates configuration without IO. Install
// GlobalCompromiseCheckpointMigrationSource and the kernel's
// RiskGlobalConsumerMigrationSource first.
func NewGlobalCompromiseReconciler(c GlobalCompromiseReconcilerConfig) (*GlobalCompromiseReconciler, error) {
	invalid := identity.InvalidInputError{Field: "global_compromise_reconciler"}
	if c.Journal.state == nil || c.NativeVerifier == (risk.VelocityNativeVerifier{}) || c.Contract.Version == 0 || c.Contract.Fingerprint == ([32]byte{}) || len(c.Tenants) == 0 || len(c.Tenants) > 128 ||
		len(c.RiskSchemas) == 0 || len(c.RiskSchemas) > 16 || c.Freshness < time.Second || c.Freshness > time.Hour {
		return nil, invalid
	}
	tenants := slices.Clone(c.Tenants)
	slices.Sort(tenants)
	for i, tenant := range tenants {
		if !velocityNamespace(tenant) || i > 0 && tenants[i-1] == tenant {
			return nil, invalid
		}
	}
	schemas := slices.Clone(c.RiskSchemas)
	slices.Sort(schemas)
	for i, schema := range schemas {
		if !validSchema(schema) || i > 0 && schemas[i-1] == schema {
			return nil, invalid
		}
	}
	if !slices.Contains(schemas, c.Journal.state.schemaName) {
		return nil, invalid
	}
	return &GlobalCompromiseReconciler{state: &globalCompromiseReconciler{journal: c.Journal.state, verifier: c.NativeVerifier, contract: c.Contract, tenants: tenants, schemas: schemas, freshness: c.Freshness}}, nil
}

// RecordCheckpoint persists one subordinate checkpoint for the original
// cascade: risk/valkey's GlobalCompromiseCheckpoint.Observation, sealed by the
// configured native owner. Its tenant must be configured, its namespace this
// journal's, its cascade the scope's, its epoch the tenant's current healthy
// epoch, and its observed time not in the primary's future. A newer
// observation replaces an older one; an older one never replaces a newer one.
func (r *GlobalCompromiseReconciler) RecordCheckpoint(ctx context.Context, event GlobalCascadeEvent, scope kernel.RiskGlobalConsumerScope, observation risk.VelocityGlobalObservation) error {
	if r == nil || r.state == nil || ctx == nil {
		return identity.InvalidInputError{Field: "global_compromise_checkpoint"}
	}
	o, err := r.state.verifier.GlobalObservation(observation)
	if err != nil || !r.configured(o.Tenant) || o.Cascade != scope.CascadeID || !bytes.Equal(o.Namespace[:], r.state.journal.namespace) ||
		o.Epoch == ([16]byte{}) || o.ObservedAt.IsZero() || o.ObservedAt.Location() != time.UTC {
		return identity.InvalidInputError{Field: "global_compromise_checkpoint"}
	}
	tenant := o.Tenant
	return r.inTransaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := r.lock(ctx, tx, event, scope); err != nil {
			return err
		}
		if err := r.lockTenants(ctx, tx); err != nil {
			return err
		}
		s := r.state.journal
		var current bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM `+s.schema+`.velocity_epochs WHERE tenant_id=$1 AND namespace_digest=$2 AND epoch=$3 AND state='healthy') AND $4::timestamptz<=clock_timestamp()`,
			tenant, s.namespace, o.Epoch[:], o.ObservedAt).Scan(&current); err != nil {
			return contextOrUnavailable(ctx)
		}
		if !current {
			return GlobalCompromisePendingError{Reason: PendingCheckpoint}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO `+s.schema+`.global_compromise_checkpoints(cascade_id,tenant_id,namespace_digest,epoch,observed_at) VALUES($1,$2,$3,$4,$5)
 ON CONFLICT (cascade_id,tenant_id) DO UPDATE SET namespace_digest=excluded.namespace_digest,epoch=excluded.epoch,observed_at=excluded.observed_at
 WHERE `+s.schema+`.global_compromise_checkpoints.observed_at<excluded.observed_at`,
			string(o.Cascade), tenant, s.namespace, o.Epoch[:], o.ObservedAt); err != nil {
			return contextOrUnavailable(ctx)
		}
		return nil
	})
}

// Reconcile acknowledges the identity/risk consumer of the original cascade
// once, in one transaction that re-locks the admission and requires, for
// every configured tenant, a checkpoint observed at or after the cascade was
// requested, within the freshness window of the primary's clock, whose epoch
// is still that tenant's healthy epoch; and that the installed risk schema
// proves no global binding. Otherwise it returns ErrGlobalCompromisePending
// and the consumer stays pending; record a fresh checkpoint and retry. A
// replay returns the original acknowledgement.
func (r *GlobalCompromiseReconciler) Reconcile(ctx context.Context, event GlobalCascadeEvent, scope kernel.RiskGlobalConsumerScope) (kernel.RiskGlobalConsumerAdmission, error) {
	if r == nil || r.state == nil || ctx == nil {
		return kernel.RiskGlobalConsumerAdmission{}, identity.InvalidInputError{Field: "global_compromise_reconcile"}
	}
	var result kernel.RiskGlobalConsumerAdmission
	err := r.inTransaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		admission, err := r.lock(ctx, tx, event, scope)
		if err != nil {
			return err
		}
		if !admission.AcknowledgedAt.IsZero() {
			result = admission
			return nil
		}
		if err := r.lockTenants(ctx, tx); err != nil {
			return err
		}
		if err := r.requireCheckpoints(ctx, tx, scope, admission.RequestedAt); err != nil {
			return err
		}
		for _, schema := range r.state.schemas {
			violations, err := riskSchemaViolations(ctx, tx, schema)
			if err != nil {
				return err
			}
			if len(violations) != 0 {
				return GlobalCompromisePendingError{Reason: PendingSchemaViolation, Schema: schema}
			}
		}
		if err := r.requireEveryRiskSchema(ctx, tx); err != nil {
			return err
		}
		switch event {
		case GlobalCompromiseCascade:
			result, err = kernel.AcknowledgeRiskGlobalConsumer(ctx, tx, scope, r.state.contract)
		case GlobalLogoutCascade:
			result, err = kernel.AcknowledgeRiskGlobalLogoutConsumer(ctx, tx, scope, r.state.contract)
		default:
			err = identity.InvalidInputError{Field: "global_cascade_event"}
		}
		return err
	})
	if err != nil {
		return kernel.RiskGlobalConsumerAdmission{}, err
	}
	return result, nil
}

func (r *GlobalCompromiseReconciler) lock(ctx context.Context, tx pgx.Tx, event GlobalCascadeEvent, scope kernel.RiskGlobalConsumerScope) (kernel.RiskGlobalConsumerAdmission, error) {
	admission, err := r.lockConsumer(ctx, tx, event, scope)
	// The kernel already reports a cancellation it observed. A storage
	// failure it redacted as unavailable while the context was ending is
	// reported as that cancellation or deadline; refusals stay as they are.
	var unavailable identity.UnavailableError
	if errors.As(err, &unavailable) {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return kernel.RiskGlobalConsumerAdmission{}, ctxErr
		}
	}
	return admission, err
}

func (r *GlobalCompromiseReconciler) lockConsumer(ctx context.Context, tx pgx.Tx, event GlobalCascadeEvent, scope kernel.RiskGlobalConsumerScope) (kernel.RiskGlobalConsumerAdmission, error) {
	switch event {
	case GlobalCompromiseCascade:
		return kernel.LockRiskGlobalConsumer(ctx, tx, scope, r.state.contract)
	case GlobalLogoutCascade:
		return kernel.LockRiskGlobalLogoutConsumer(ctx, tx, scope, r.state.contract)
	default:
		return kernel.RiskGlobalConsumerAdmission{}, identity.InvalidInputError{Field: "global_cascade_event"}
	}
}

func (r *GlobalCompromiseReconciler) requireCheckpoints(ctx context.Context, tx pgx.Tx, scope kernel.RiskGlobalConsumerScope, requested time.Time) error {
	s := r.state.journal
	var count int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM `+s.schema+`.global_compromise_checkpoints k
 JOIN `+s.schema+`.velocity_epochs e ON e.tenant_id=k.tenant_id AND e.namespace_digest=k.namespace_digest AND e.epoch=k.epoch AND e.state='healthy'
 WHERE k.cascade_id=$1 AND k.namespace_digest=$2 AND k.tenant_id=ANY($3::text[])
 AND k.observed_at>=$4 AND k.observed_at<=clock_timestamp() AND clock_timestamp()-k.observed_at<=$5::bigint*interval '1 microsecond'`,
		string(scope.CascadeID), s.namespace, r.state.tenants, requested, r.state.freshness.Microseconds()).Scan(&count); err != nil {
		return contextOrUnavailable(ctx)
	}
	if count != len(r.state.tenants) {
		return GlobalCompromisePendingError{Reason: PendingCheckpoint}
	}
	return nil
}

// requireEveryRiskSchema refuses while any other schema on this primary holds a
// risk table: an installed risk schema missing from RiskSchemas was never
// vetted, so it cannot prove the absence of a global binding.
func (r *GlobalCompromiseReconciler) requireEveryRiskSchema(ctx context.Context, tx pgx.Tx) error {
	var unconfigured *string
	if err := tx.QueryRow(ctx, `SELECT min(n.nspname) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
 WHERE c.relkind IN ('r','p') AND c.relname=ANY($1::text[]) AND n.nspname<>ALL($2::text[])
 AND n.nspname NOT IN ('pg_catalog','information_schema') AND n.nspname NOT LIKE 'pg\_%'`, riskSchemaTables, r.state.schemas).Scan(&unconfigured); err != nil {
		return contextOrUnavailable(ctx)
	}
	if unconfigured != nil {
		return GlobalCompromisePendingError{Reason: PendingSchemaUnconfigured, Schema: *unconfigured}
	}
	return nil
}

// lockTenants takes every configured tenant's shared velocity scope lock in
// sorted order: recovery takes the same lock exclusively before retiring an
// epoch, so the checked epochs stay healthy until this transaction ends.
func (r *GlobalCompromiseReconciler) lockTenants(ctx context.Context, tx pgx.Tx) error {
	for _, tenant := range r.state.tenants {
		if err := r.state.journal.scopeLock(ctx, tx, tenant, true); err != nil {
			// Velocity writers keep scopeLock's redaction; the reconciler
			// reports its caller's cancellation or deadline.
			return contextOrUnavailable(ctx)
		}
	}
	return nil
}

// contextOrUnavailable preserves the caller's cancellation or deadline and
// otherwise redacts a storage failure as unavailable.
func contextOrUnavailable(ctx context.Context) error {
	if err := identity.CallerCause(ctx); err != nil {
		return err
	}
	return identity.UnavailableError{}
}

func (r *GlobalCompromiseReconciler) configured(tenant string) bool {
	_, found := slices.BinarySearch(r.state.tenants, tenant)
	return found
}

// inTransaction runs f in one primary transaction bounded by the journal
// timeout; f receives the bounded context.
func (r *GlobalCompromiseReconciler) inTransaction(ctx context.Context, f func(context.Context, pgx.Tx) error) error {
	s := r.state.journal
	bounded, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	tx, err := s.pool.Raw().BeginTx(bounded, pgx.TxOptions{})
	if err != nil {
		return contextOrUnavailable(bounded)
	}
	defer velocityRollbackContext(bounded, tx)
	if err := f(bounded, tx); err != nil {
		return err
	}
	if err := tx.Commit(bounded); err != nil {
		return contextOrUnavailable(bounded)
	}
	return bounded.Err()
}

// GlobalCompromiseCheckpointMigrationSource adds the subordinate checkpoint
// table to the risk schema: one retained risk/valkey observation per global
// cascade and tenant. It is independent of the velocity chain's versions;
// install it with its own allocation. No down migration is provided.
type GlobalCompromiseCheckpointMigrationSource struct {
	Schema  string
	Version migrations.Version
}

func (s GlobalCompromiseCheckpointMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version >= migrations.Version(math.MaxInt64) || !validSchema(s.Schema) {
		return nil, identity.InvalidInputError{Field: "risk_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m, err := migrations.NewMigration(s.Version, "identity_risk_global_compromise_checkpoints", migrations.TransactionModeDefault,
		strings.ReplaceAll(globalCompromiseCheckpointsSQL, "@schema@", pgx.Identifier{s.Schema}.Sanitize()), "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{m}, nil
}

const globalCompromiseCheckpointsSQL = `SET LOCAL lock_timeout='2s';
CREATE TABLE @schema@.global_compromise_checkpoints(
 cascade_id text COLLATE "C" NOT NULL CHECK (cascade_id ~ '^[A-Za-z0-9_-]{22}$'),
 tenant_id text COLLATE "C" NOT NULL,
 namespace_digest bytea NOT NULL CHECK (octet_length(namespace_digest)=32),
 epoch bytea NOT NULL CHECK (octet_length(epoch)=16 AND epoch<>decode(repeat('00',16),'hex')),
 observed_at timestamptz NOT NULL CHECK (isfinite(observed_at)),
 PRIMARY KEY(cascade_id,tenant_id)
);`
