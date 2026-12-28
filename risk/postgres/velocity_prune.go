package postgres

import (
	"context"
	"crypto/hmac"
	"errors"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// VelocityPruneAge is how long after recording a velocity journal attempt
// stays: the recovery's one-hour maximum counter window plus the one-hour
// Valkey replay horizon (risk/valkey.ReplayHorizon), plus the largest
// tolerated clock lead so a skewed clock never retries a pruned attempt. Past it no counter or
// replay key the attempt wrote can still exist, so no recovery needs it.
const VelocityPruneAge = velocityMaximumWindow + velocityReplayHorizon + identity.MaximumStampLead

// velocityMaximumWindow is the recovery's maximum counter window and
// velocityReplayHorizon the Valkey replay horizon; Reference checks the latter
// against risk/valkey.ReplayHorizon.
const velocityMaximumWindow, velocityReplayHorizon = time.Hour, time.Hour

// VelocityAttemptExpiredError refuses recording an attempt prepared so long
// ago that its journal row would already be prunable: a stale retry of a
// pruned attempt must fail closed, never journal it afresh.
type VelocityAttemptExpiredError struct{}

func (VelocityAttemptExpiredError) Error() string {
	return "risk/postgres: velocity attempt expired"
}

// Unwrap keeps the refusal an invalid counter command.
func (VelocityAttemptExpiredError) Unwrap() error { return risk.ErrInvalidCounterCommand }

// VelocityPruneResult reports one bounded prune batch. Remaining reports more
// prunable attempts beyond the batch.
type VelocityPruneResult struct {
	Pruned    int
	Remaining bool
}

var velocityPruneTenant = regexp.MustCompile(`^[!-~]{1,128}$`)

// Prune deletes at most limit (1..1024) of tenant's positioned velocity
// journal attempts recorded at least VelocityPruneAge ago, with their targets,
// aliases and snapshots, oldest first. Unpositioned attempts stay until
// recovery positions them. Pending and unknown attempts are pruned too: past
// that age RecordAttempt refuses every retry (VelocityAttemptExpiredError),
// so nothing can resolve an abandoned attempt any more, and no counter or
// replay key it could have written still exists. Prune is therefore the
// worker that retires abandoned attempts, which would otherwise block
// recovery closure and the identity/risk anonymization wait forever.
// Each batch advances the namespace's sealed pruned_through watermark in the
// same transaction, so recovery closure can tell a pruned head from a lost
// one. It takes the writers' shared scope lock and skips locked rows, so it
// never blocks live attempt recording and never overlaps a recovery page.
// Run it both as a standalone retention worker and inside the identity/risk
// anonymization wait.
func (j VelocityJournal) Prune(ctx context.Context, tenant string, limit int) (VelocityPruneResult, error) {
	var zero VelocityPruneResult
	if j.state == nil || ctx == nil || !velocityPruneTenant.MatchString(tenant) || limit < 1 || limit > 1024 {
		return zero, identity.InvalidInputError{Field: "risk_velocity_prune"}
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	s := j.state
	bounded, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	tx, err := s.pool.Raw().BeginTx(bounded, pgx.TxOptions{})
	if err != nil {
		return zero, velocityPruneFailure(bounded)
	}
	defer velocityRollbackContext(ctx, tx)
	if err := s.scopeLock(bounded, tx, tenant, true); err != nil {
		return zero, err
	}
	// A bound cutoff, not a volatile clock call, keeps recorded_at an index
	// condition of risk_velocity_replay.
	var cutoff time.Time
	if err := tx.QueryRow(bounded, `SELECT pg_catalog.clock_timestamp()-($1::bigint*interval '1 microsecond')`, VelocityPruneAge.Microseconds()).Scan(&cutoff); err != nil {
		return zero, velocityPruneFailure(bounded)
	}
	rows, err := tx.Query(bounded, `SELECT sequence,replay_position,outcome IN('pending','unknown') FROM `+s.schema+`.velocity_attempts
 WHERE tenant_id=$1 AND namespace_digest=$2 AND recorded_at<=$3
 AND replay_position IS NOT NULL
 ORDER BY recorded_at,sequence LIMIT $4 FOR UPDATE SKIP LOCKED`, tenant, s.namespace, cutoff, limit+1)
	if err != nil {
		return zero, velocityPruneFailure(bounded)
	}
	var sequences, unresolved []int64
	var through int64
	for rows.Next() {
		var sequence, position int64
		var open bool
		if err := rows.Scan(&sequence, &position, &open); err != nil {
			rows.Close()
			return zero, velocityPruneFailure(bounded)
		}
		if len(sequences) == limit {
			zero.Remaining = true
			continue
		}
		sequences = append(sequences, sequence)
		if open {
			unresolved = append(unresolved, sequence)
		}
		through = max(through, position)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return zero, velocityPruneFailure(bounded)
	}
	if len(sequences) == 0 {
		return VelocityPruneResult{Remaining: zero.Remaining}, nil
	}
	// An attempt retired while still pending or unknown was never resolved.
	// Record that it was abandoned, without its attempt digest, fingerprint or
	// keys, so the retirement stays attributable after its facts are gone.
	// A graph without the retirement audit history cannot retire one, so its
	// prune fails rather than drop an unresolved attempt unrecorded.
	if len(unresolved) > 0 {
		if _, err := tx.Exec(bounded, `INSERT INTO `+s.schema+`.velocity_retirements(tenant_id,namespace_digest,sequence,operation,phase,outcome,recorded_at,retired_at)
 SELECT tenant_id,namespace_digest,sequence,operation,phase,outcome,recorded_at,pg_catalog.clock_timestamp() FROM `+s.schema+`.velocity_attempts WHERE sequence=ANY($1)`, unresolved); err != nil {
			return zero, velocityPruneFailure(bounded)
		}
	}
	for _, table := range []string{"velocity_aliases", "velocity_snapshots", "velocity_targets", "velocity_attempts"} {
		if _, err := tx.Exec(bounded, `DELETE FROM `+s.schema+`.`+table+` WHERE sequence=ANY($1)`, sequences); err != nil {
			return zero, velocityPruneFailure(bounded)
		}
	}
	current, err := s.prunedThrough(bounded, tx, tenant)
	if err != nil {
		return zero, err
	}
	through = max(through, current)
	if _, err := tx.Exec(bounded, `INSERT INTO `+s.schema+`.velocity_prune_watermarks(tenant_id,namespace_digest,pruned_through,seal) VALUES($1,$2,$3,$4)
 ON CONFLICT(tenant_id,namespace_digest) DO UPDATE SET pruned_through=EXCLUDED.pruned_through,seal=EXCLUDED.seal`,
		tenant, s.namespace, through, s.prunedSeal(tenant, through)); err != nil {
		return zero, velocityPruneFailure(bounded)
	}
	if err := tx.Commit(bounded); err != nil {
		return zero, velocityPruneFailure(bounded)
	}
	return VelocityPruneResult{Pruned: len(sequences), Remaining: zero.Remaining}, nil
}

// RetainedThrough reports the earliest recording time of tenant's journal
// attempts recorded at or before at, resolved or not. Retained is false when
// none remain.
func (j VelocityJournal) RetainedThrough(ctx context.Context, tenant string, at time.Time) (time.Time, bool, error) {
	if j.state == nil || ctx == nil || !velocityPruneTenant.MatchString(tenant) || at.IsZero() {
		return time.Time{}, false, identity.InvalidInputError{Field: "risk_velocity_retained"}
	}
	if err := ctx.Err(); err != nil {
		return time.Time{}, false, err
	}
	s := j.state
	bounded, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	var oldest *time.Time
	if err := s.pool.Raw().QueryRow(bounded, `SELECT min(recorded_at) FROM `+s.schema+`.velocity_attempts WHERE tenant_id=$1 AND namespace_digest=$2 AND recorded_at<=$3`,
		tenant, s.namespace, at).Scan(&oldest); err != nil {
		return time.Time{}, false, velocityPruneFailure(bounded)
	}
	if oldest == nil {
		return time.Time{}, false, nil
	}
	return *oldest, true, nil
}

// prunedThrough reads and authenticates the namespace's pruned_through
// watermark; zero when nothing was pruned.
func (s *velocityJournal) prunedThrough(ctx context.Context, tx pgx.Tx, tenant string) (int64, error) {
	// A graph that has not applied the native watermark history has never
	// pruned: the prune writes its watermark in the same transaction as its
	// deletes. Its recovery reads no watermark instead of failing.
	var installed bool
	if err := tx.QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, s.schema+".velocity_prune_watermarks").Scan(&installed); err != nil {
		return 0, identity.UnavailableError{}
	}
	if !installed {
		return 0, nil
	}
	var through int64
	var seal []byte
	err := tx.QueryRow(ctx, `SELECT pruned_through,seal FROM `+s.schema+`.velocity_prune_watermarks WHERE tenant_id=$1 AND namespace_digest=$2`, tenant, s.namespace).Scan(&through, &seal)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil
	}
	if err != nil || through <= 0 || !hmac.Equal(seal, s.prunedSeal(tenant, through)) {
		return 0, identity.UnavailableError{}
	}
	return through, nil
}

func (s *velocityJournal) prunedSeal(tenant string, through int64) []byte {
	return velocityMAC(s.key, "identity-risk-velocity-pruned-through-v1", tenant, string(s.namespace), strconv.FormatInt(through, 10))
}

func velocityPruneFailure(ctx context.Context) error {
	if cause := identity.CallerCause(ctx); cause != nil {
		return cause
	}
	return identity.UnavailableError{}
}

// VelocityPruneMigrationSource adds the sealed per-namespace pruned_through
// watermark the velocity prune writes and recovery closure reads (Version),
// then the retirement audit of attempts pruned while unresolved (Version+1).
// Install it after the velocity page history.
type VelocityPruneMigrationSource struct {
	Schema  string
	Version migrations.Version
}

var _ migrations.Source = VelocityPruneMigrationSource{}

// Load returns both steps without I/O.
func (s VelocityPruneMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !validSchema(s.Schema) || s.Version < 1 || s.Version >= migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "risk_velocity_prune_migration"}
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	schema := pgx.Identifier{s.Schema}.Sanitize()
	m, err := migrations.NewMigration(s.Version, "identity_risk_velocity_prune_watermark", migrations.TransactionModeDefault, strings.ReplaceAll(velocityPruneSQL, "@schema@", schema), "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	audit, err := migrations.NewMigration(s.Version+1, "identity_risk_velocity_retirement_audit", migrations.TransactionModeDefault, strings.ReplaceAll(velocityRetirementSQL, "@schema@", schema), "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{m, audit}, nil
}

// velocityRetirementSQL records each attempt the prune retired while still
// pending or unknown. It holds no attempt digest, fingerprint or key, so it
// keeps none of the identifiers the prune removes. Additive: a new table.
const velocityRetirementSQL = `SET LOCAL lock_timeout='2s';
CREATE TABLE @schema@.velocity_retirements(
 tenant_id text COLLATE "C" NOT NULL CHECK(tenant_id ~ '^[!-~]{1,128}$'),
 namespace_digest bytea NOT NULL CHECK(octet_length(namespace_digest)=32 AND namespace_digest<>decode(repeat('00',32),'hex')),
 sequence bigint NOT NULL PRIMARY KEY,
 operation text COLLATE "C" NOT NULL CHECK(operation ~ '^[a-z][a-z0-9._-]{0,127}$'),
 phase text COLLATE "C" NOT NULL CHECK(phase IN('before_credential_or_provider_work','before_return')),
 outcome text COLLATE "C" NOT NULL CHECK(outcome IN('pending','unknown')),
 recorded_at timestamptz NOT NULL CHECK(isfinite(recorded_at)),
 retired_at timestamptz NOT NULL CHECK(isfinite(retired_at) AND retired_at>recorded_at)
);`

const velocityPruneSQL = `CREATE TABLE @schema@.velocity_prune_watermarks(
 tenant_id text COLLATE "C" NOT NULL CHECK(tenant_id ~ '^[!-~]{1,128}$'),
 namespace_digest bytea NOT NULL CHECK(octet_length(namespace_digest)=32 AND namespace_digest<>decode(repeat('00',32),'hex')),
 pruned_through bigint NOT NULL CHECK(pruned_through>0),
 seal bytea NOT NULL CHECK(octet_length(seal)=32),
 PRIMARY KEY(tenant_id,namespace_digest)
);`
