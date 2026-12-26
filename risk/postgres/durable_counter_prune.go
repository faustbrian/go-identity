package postgres

import (
	"context"
	"math"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// DurableCounterPruneAge is how long after recording a durable counter
// attempt stays: the one-hour maximum counter window plus the largest
// tolerated clock lead between the application and the database. Past the
// window no retry may charge afresh (VelocityAttemptExpiredError, judged on
// the application clock), and the margin keeps a skewed application clock
// from charging an attempt the prune already retired.
const DurableCounterPruneAge = time.Hour + identity.MaximumStampLead

// DurablePruneResult reports one bounded durable prune batch. Remaining
// reports more prunable rows beyond the batch, or a scope a live writer held.
type DurablePruneResult struct {
	Pruned    int
	Remaining bool
}

// Prune deletes at most limit (1..1024) of tenant's expired durable counter
// rows: windows past their expiry with their aliases, then retained attempts
// recorded at least DurableCounterPruneAge ago. Windows and attempts carry
// keyed digests of user identifiers. An expired window resets on its next
// charge anyway, so deleting it changes no admission. A NULL recorded_at
// predates the retention history and counts as recorded at its stored
// legacy_through. The scope row is taken with SKIP LOCKED, so the prune never
// waits on a live charge; a held scope reports Remaining. Run it both as a
// standalone retention worker and inside the identity/risk anonymization wait.
func (s DurableCounterStore) Prune(ctx context.Context, tenant string, limit int) (DurablePruneResult, error) {
	var zero DurablePruneResult
	// Any well-formed tenant is accepted: a tenant outside the configured
	// tenants can hold no durable rows, so it simply prunes nothing.
	if s.state == nil || ctx == nil || !velocityPruneTenant.MatchString(tenant) || limit < 1 || limit > 1024 {
		return zero, identity.InvalidInputError{Field: "risk_durable_counter_prune"}
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	p := s.state
	bounded, cancel := context.WithTimeout(ctx, p.config.Timeout)
	defer cancel()
	tx, err := p.config.Pool.Raw().BeginTx(bounded, pgx.TxOptions{})
	if err != nil {
		return zero, velocityPruneFailure(bounded)
	}
	defer velocityRollbackContext(ctx, tx)
	ns := p.config.Namespace
	var held bool
	err = tx.QueryRow(bounded, `SELECT true FROM `+p.schema+`.durable_counter_scopes WHERE namespace=$1 AND tenant_id=$2 FOR UPDATE SKIP LOCKED`, ns, tenant).Scan(&held)
	if err == pgx.ErrNoRows {
		// Either no scope yet or a live charge holds it; report which.
		var exists bool
		if err := tx.QueryRow(bounded, `SELECT EXISTS(SELECT 1 FROM `+p.schema+`.durable_counter_scopes WHERE namespace=$1 AND tenant_id=$2)`, ns, tenant).Scan(&exists); err != nil {
			return zero, velocityPruneFailure(bounded)
		}
		return DurablePruneResult{Remaining: exists}, nil
	}
	if err != nil {
		return zero, velocityPruneFailure(bounded)
	}
	var now time.Time
	var legacy *time.Time
	if err := tx.QueryRow(bounded, `SELECT pg_catalog.clock_timestamp(),(SELECT legacy_through FROM `+p.schema+`.durable_counter_retention)`).Scan(&now, &legacy); err != nil || legacy == nil {
		return zero, identity.UnavailableError{}
	}
	remaining := limit
	// Expired windows first, each with its aliases.
	windows, err := tx.Query(bounded, `SELECT operation,phase,dimension,root_key FROM `+p.schema+`.durable_counter_windows
 WHERE namespace=$1 AND tenant_id=$2 AND expires_at<=$3 ORDER BY expires_at,root_key LIMIT $4 FOR UPDATE SKIP LOCKED`, ns, tenant, now, remaining+1)
	if err != nil {
		return zero, velocityPruneFailure(bounded)
	}
	type windowKey struct{ operation, phase, dimension, root string }
	var expired []windowKey
	for windows.Next() {
		var k windowKey
		if err := windows.Scan(&k.operation, &k.phase, &k.dimension, &k.root); err != nil {
			windows.Close()
			return zero, velocityPruneFailure(bounded)
		}
		if len(expired) == remaining {
			zero.Remaining = true
			continue
		}
		expired = append(expired, k)
	}
	err = windows.Err()
	windows.Close()
	if err != nil {
		return zero, velocityPruneFailure(bounded)
	}
	for _, k := range expired {
		args := []any{ns, tenant, k.operation, k.phase, k.dimension, k.root}
		if _, err := tx.Exec(bounded, `DELETE FROM `+p.schema+`.durable_counter_aliases WHERE namespace=$1 AND tenant_id=$2 AND operation=$3 AND phase=$4 AND dimension=$5 AND root_key=$6`, args...); err != nil {
			return zero, velocityPruneFailure(bounded)
		}
		if _, err := tx.Exec(bounded, `DELETE FROM `+p.schema+`.durable_counter_windows WHERE namespace=$1 AND tenant_id=$2 AND operation=$3 AND phase=$4 AND dimension=$5 AND root_key=$6`, args...); err != nil {
			return zero, velocityPruneFailure(bounded)
		}
	}
	remaining -= len(expired)
	pruned := len(expired)
	if remaining > 0 {
		cutoff := now.Add(-DurableCounterPruneAge)
		legacyPrunable := !legacy.After(cutoff)
		tag, err := tx.Exec(bounded, `DELETE FROM `+p.schema+`.durable_counter_attempts WHERE (namespace,tenant_id,attempt_digest) IN (
 SELECT namespace,tenant_id,attempt_digest FROM `+p.schema+`.durable_counter_attempts
 WHERE namespace=$1 AND tenant_id=$2 AND (recorded_at<=$3 OR ($4 AND recorded_at IS NULL))
 ORDER BY recorded_at NULLS FIRST,attempt_digest LIMIT $5 FOR UPDATE SKIP LOCKED)`, ns, tenant, cutoff, legacyPrunable, remaining)
		if err != nil {
			return zero, velocityPruneFailure(bounded)
		}
		attempts := int(tag.RowsAffected())
		if attempts > 0 {
			tag, err := tx.Exec(bounded, `UPDATE `+p.schema+`.durable_counter_scopes SET records=records-$3 WHERE namespace=$1 AND tenant_id=$2 AND records>=$3`, ns, tenant, attempts)
			if err != nil {
				return zero, velocityPruneFailure(bounded)
			}
			// A records count below the retained attempts is corrupt custody.
			if tag.RowsAffected() != 1 {
				return zero, identity.UnavailableError{}
			}
		}
		pruned += attempts
		if attempts == remaining {
			zero.Remaining = true
		}
	}
	if err := tx.Commit(bounded); err != nil {
		return zero, velocityPruneFailure(bounded)
	}
	return DurablePruneResult{Pruned: pruned, Remaining: zero.Remaining}, nil
}

// RetainedThrough reports the earliest time at which every durable counter row
// of tenant dated at or before at becomes prunable: window expiry, attempt
// recording plus DurableCounterPruneAge, and legacy attempts from their stored
// legacy_through. Retained is false when no such row remains.
func (s DurableCounterStore) RetainedThrough(ctx context.Context, tenant string, at time.Time) (time.Time, bool, error) {
	if s.state == nil || ctx == nil || !velocityPruneTenant.MatchString(tenant) || at.IsZero() {
		return time.Time{}, false, identity.InvalidInputError{Field: "risk_durable_counter_retained"}
	}
	if err := ctx.Err(); err != nil {
		return time.Time{}, false, err
	}
	p := s.state
	bounded, cancel := context.WithTimeout(ctx, p.config.Timeout)
	defer cancel()
	var latest *time.Time
	if err := p.config.Pool.Raw().QueryRow(bounded, `SELECT GREATEST(
 (SELECT max(w.expires_at) FROM `+p.schema+`.durable_counter_windows w WHERE w.namespace=$1 AND w.tenant_id=$2 AND w.started_at<=$3),
 (SELECT max(a.recorded_at)+($4::bigint*interval '1 microsecond') FROM `+p.schema+`.durable_counter_attempts a WHERE a.namespace=$1 AND a.tenant_id=$2 AND a.recorded_at<=$3),
 (SELECT r.legacy_through+($4::bigint*interval '1 microsecond') FROM `+p.schema+`.durable_counter_retention r
  WHERE EXISTS(SELECT 1 FROM `+p.schema+`.durable_counter_attempts a WHERE a.namespace=$1 AND a.tenant_id=$2 AND a.recorded_at IS NULL)))`,
		p.config.Namespace, tenant, at, DurableCounterPruneAge.Microseconds()).Scan(&latest); err != nil {
		return time.Time{}, false, velocityPruneFailure(bounded)
	}
	if latest == nil {
		return time.Time{}, false, nil
	}
	return *latest, true, nil
}

// DurableCounterPruneMigrationSource adds what the durable counter prune
// reads, in zero-downtime steps: a nullable attempts.recorded_at with no
// default (a metadata-only change); then its clock_timestamp() default for new
// rows together with the immutable legacy_through every NULL row counts as
// recorded at or before, stored once instead of backfilling; then the two
// prune indexes, built concurrently. Every transactional step holds a short
// lock_timeout. Install it after DurableCounterMigrationSource.
type DurableCounterPruneMigrationSource struct {
	Schema                                                   string
	ColumnVersion, DefaultVersion, AttemptIndex, WindowIndex migrations.Version
}

var _ migrations.Source = DurableCounterPruneMigrationSource{}

// Load returns the ordered steps without I/O.
func (s DurableCounterPruneMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	ordered := []migrations.Version{s.ColumnVersion, s.DefaultVersion, s.AttemptIndex, s.WindowIndex}
	invalid := identity.InvalidInputError{Field: "risk_durable_counter_prune_migration"}
	if ctx == nil || !validSchema(s.Schema) || ordered[0] < 1 || ordered[3] > migrations.Version(math.MaxInt64) {
		return nil, invalid
	}
	for i := 1; i < len(ordered); i++ {
		if ordered[i] <= ordered[i-1] {
			return nil, invalid
		}
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	quoted := pgx.Identifier{s.Schema}.Sanitize()
	var out []migrations.Migration
	for _, phase := range []struct {
		version migrations.Version
		name    string
		mode    migrations.TransactionMode
		sql     string
	}{
		{s.ColumnVersion, "identity_risk_durable_counter_recorded_at", migrations.TransactionModeDefault, durableCounterRecordedAtSQL},
		{s.DefaultVersion, "identity_risk_durable_counter_retention", migrations.TransactionModeDefault, durableCounterRetentionSQL},
		{s.AttemptIndex, "identity_risk_durable_counter_attempt_age_index", migrations.TransactionModeNone,
			`CREATE INDEX CONCURRENTLY risk_durable_attempt_age ON @schema@.durable_counter_attempts(namespace,tenant_id,recorded_at,attempt_digest)`},
		{s.WindowIndex, "identity_risk_durable_counter_window_expiry_index", migrations.TransactionModeNone,
			`CREATE INDEX CONCURRENTLY risk_durable_window_expiry ON @schema@.durable_counter_windows(namespace,tenant_id,expires_at,root_key)`},
	} {
		m, err := migrations.NewMigration(phase.version, phase.name, phase.mode, strings.ReplaceAll(phase.sql, "@schema@", quoted), "")
		if err != nil {
			return nil, identity.UnavailableError{}
		}
		out = append(out, m)
	}
	return out, nil
}

// A nullable column without a default changes only the catalog.
const durableCounterRecordedAtSQL = `SET LOCAL lock_timeout='1s';
ALTER TABLE @schema@.durable_counter_attempts ADD COLUMN recorded_at timestamptz;`

// The default applies to new rows only, with no rewrite. Every row still NULL
// was written before this transaction, so it counts as recorded at or before
// legacy_through, which is stored once and never changes.
const durableCounterRetentionSQL = `SET LOCAL lock_timeout='1s';
ALTER TABLE @schema@.durable_counter_attempts ALTER COLUMN recorded_at SET DEFAULT pg_catalog.clock_timestamp();
CREATE TABLE @schema@.durable_counter_retention(
 singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
 legacy_through timestamptz NOT NULL CHECK(isfinite(legacy_through))
);
INSERT INTO @schema@.durable_counter_retention(legacy_through) VALUES(pg_catalog.clock_timestamp());
CREATE FUNCTION @schema@.durable_counter_retention_immutable() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$
BEGIN
 RAISE EXCEPTION 'durable counter legacy_through is immutable' USING ERRCODE='23514';
END;
$guard$;
CREATE TRIGGER durable_counter_retention_immutable BEFORE UPDATE OR DELETE
 ON @schema@.durable_counter_retention FOR EACH ROW
 EXECUTE FUNCTION @schema@.durable_counter_retention_immutable();`
