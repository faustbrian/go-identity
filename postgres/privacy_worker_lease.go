package postgres

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// ErrPrivacyExportWorkerOutcomeUnknown means the database did not acknowledge a
// lease write. Do not start effects. Observe the same job with the same claim
// through Claim; observing a committed lease never extends it.
var ErrPrivacyExportWorkerOutcomeUnknown = errors.New("identity/postgres: privacy export worker lease outcome unknown")

// PrivacyExportWorkerClaimID identifies one worker attempt. Possession is not
// public access authority. The trusted worker retains it across uncertain replies.
type PrivacyExportWorkerClaimID string

// NewPrivacyExportWorkerClaimID creates an opaque, canonical attempt ID.
func NewPrivacyExportWorkerClaimID() (PrivacyExportWorkerClaimID, error) {
	id, err := identity.NewCommandID()
	return PrivacyExportWorkerClaimID(id), err
}

// PrivacyExportWorkerJobKey names the exact primary job row. It is not a
// selector or permission to look up other tenants or subjects.
type PrivacyExportWorkerJobKey struct {
	TenantID identity.TenantID
	UserID   identity.UserID
	ExportID identity.PrivacyExportJobID
}

// PrivacyExportWorkerStoreConfig selects short lease and absolute job windows
// and the retained keys needed to authenticate immutable admission receipts.
// MaximumDuration bounds each database operation (at most one minute),
// LeaseDuration is one second to one minute, and JobDuration is at least the
// lease duration and at most thirty minutes. Durations use whole microseconds.
type PrivacyExportWorkerStoreConfig struct {
	MaximumDuration time.Duration
	LeaseDuration   time.Duration
	JobDuration     time.Duration
	EvidenceKeys    []identity.PrivacyExportEvidenceKey
}

// PrivacyExportWorkerStore accesses one exact job per call, with all database
// resources caller-owned. Install the migrations for the selected operations.
// The store does not start workers, contact object storage, serve downloads,
// or reclaim expired jobs whose effects may need reconciliation.
type PrivacyExportWorkerStore struct {
	pool   *database.Pool
	config PrivacyExportWorkerStoreConfig
}

// NewPrivacyExportWorkerStore freezes the optional worker configuration.
// The primary pool is borrowed, not opened or closed by the store.
func NewPrivacyExportWorkerStore(pool *database.Pool, config PrivacyExportWorkerStoreConfig) (*PrivacyExportWorkerStore, error) {
	if pool == nil || pool.Raw() == nil || config.MaximumDuration <= 0 || config.MaximumDuration > time.Minute ||
		config.LeaseDuration < time.Second || config.LeaseDuration > time.Minute || config.JobDuration < config.LeaseDuration ||
		config.JobDuration > 30*time.Minute || config.LeaseDuration%time.Microsecond != 0 || config.JobDuration%time.Microsecond != 0 ||
		len(config.EvidenceKeys) == 0 || len(config.EvidenceKeys) > 32 {
		return nil, invalidPrivacyWorkerInput()
	}
	config.EvidenceKeys = slices.Clone(config.EvidenceKeys)
	for i, key := range config.EvidenceKeys {
		if key == (identity.PrivacyExportEvidenceKey{}) || slices.Contains(config.EvidenceKeys[:i], key) {
			return nil, invalidPrivacyWorkerInput()
		}
	}
	return &PrivacyExportWorkerStore{pool: pool, config: config}, nil
}

// PrivacyExportWorkerLease is a read-back of a committed lease. The zero value
// is invalid; even a valid lease is not evidence that it is still current.
type PrivacyExportWorkerLease struct {
	value PrivacyExportWorkerLeaseRecord
}

// PrivacyExportWorkerLeaseRecord is the immutable input for a trusted worker.
// It contains no fragment bytes or authorization to produce external effects.
type PrivacyExportWorkerLeaseRecord struct {
	Job          PrivacyExportWorkerJobKey
	ClaimID      PrivacyExportWorkerClaimID
	Generation   uint64
	LeaseUntil   time.Time
	Deadline     time.Time
	Snapshot     identity.PrivacyExportSnapshotV1
	MaximumBytes uint64
	ArtifactTTL  time.Duration
}

// Record returns committed captured state, not a current-authority read.
func (l PrivacyExportWorkerLease) Record() (PrivacyExportWorkerLeaseRecord, bool) {
	return l.value, l.value.Generation != 0
}

func (PrivacyExportWorkerLease) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("[REDACTED privacy export worker lease]"))
}

func (PrivacyExportWorkerLeaseRecord) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("[REDACTED privacy export worker lease record]"))
}

func (PrivacyExportWorkerLease) MarshalJSON() ([]byte, error) {
	return nil, invalidPrivacyWorkerInput()
}

func (PrivacyExportWorkerLeaseRecord) MarshalJSON() ([]byte, error) {
	return nil, invalidPrivacyWorkerInput()
}

// Claim atomically moves the exact queued job to running, starting generation
// one. The same still-live claim is observable without extending it. An
// expired or different claim is never replaced implicitly.
func (s *PrivacyExportWorkerStore) Claim(ctx context.Context, job PrivacyExportWorkerJobKey, claim PrivacyExportWorkerClaimID) (PrivacyExportWorkerLease, error) {
	return s.changeLease(ctx, job, claim, 0)
}

// Heartbeat renews only the still-current generation on the primary. It may
// shorten the requested extension at the original hard deadline, but never
// resets that deadline or resurrects expired authority.
func (s *PrivacyExportWorkerStore) Heartbeat(ctx context.Context, lease PrivacyExportWorkerLease) (PrivacyExportWorkerLease, error) {
	record, ok := lease.Record()
	if !ok {
		return PrivacyExportWorkerLease{}, invalidPrivacyWorkerInput()
	}
	return s.changeLease(ctx, record.Job, record.ClaimID, record.Generation)
}

func invalidPrivacyWorkerInput() error {
	return identity.InvalidInputError{Field: "privacy_export_worker"}
}

func validPrivacyWorkerClaim(job PrivacyExportWorkerJobKey, claim PrivacyExportWorkerClaimID) bool {
	_, tenantErr := identity.ParseSubjectID(string(job.TenantID))
	_, subjectErr := identity.ParseSubjectID(string(job.UserID))
	_, jobErr := identity.ParsePrivacyExportJobID(string(job.ExportID))
	_, claimErr := identity.ParseCommandID(string(claim))
	return tenantErr == nil && subjectErr == nil && jobErr == nil && claimErr == nil
}

func (s *PrivacyExportWorkerStore) changeLease(ctx context.Context, job PrivacyExportWorkerJobKey, claim PrivacyExportWorkerClaimID, renewGeneration uint64) (PrivacyExportWorkerLease, error) {
	var zero PrivacyExportWorkerLease
	if s == nil || s.pool == nil || ctx == nil || !validPrivacyWorkerClaim(job, claim) {
		return zero, invalidPrivacyWorkerInput()
	}
	bounded, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	tx, err := s.pool.Raw().BeginTx(bounded, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return zero, readFailure(bounded, err)
	}
	defer func() {
		cleanup, done := context.WithTimeout(context.Background(), s.config.MaximumDuration)
		defer done()
		_ = tx.Rollback(cleanup)
	}()
	stored, err := s.readWorkerJob(bounded, tx, job)
	if err != nil {
		return zero, err
	}
	var now time.Time
	if err := tx.QueryRow(bounded, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return zero, readFailure(bounded, err)
	}
	now = now.UTC()
	if !postgresExactTime(now) || now.UnixMicro() < stored.record.Snapshot.Record().RequestedAtMicroseconds {
		return zero, identity.UnavailableError{}
	}
	if err := bounded.Err(); err != nil {
		return zero, err
	}
	record := stored.record
	switch stored.status {
	case identity.PrivacyExportQueued:
		if renewGeneration != 0 || record.Generation != 0 {
			return zero, identity.ConflictError{}
		}
		record.ClaimID, record.Generation = claim, 1
		record.LeaseUntil = now.Add(s.config.LeaseDuration)
		record.Deadline = now.Add(s.config.JobDuration)
		if !postgresExactTime(record.Deadline) {
			return zero, identity.UnavailableError{}
		}
		changed, err := tx.Exec(bounded, claimPrivacyWorkerSQL, string(job.TenantID), string(job.UserID), string(job.ExportID), string(claim), record.LeaseUntil, record.Deadline)
		if err != nil {
			return zero, readFailure(bounded, err)
		}
		if changed.RowsAffected() != 1 {
			return zero, identity.ConflictError{}
		}
	case identity.PrivacyExportRunning:
		if record.ClaimID != claim || record.Generation == 0 || !now.Before(record.LeaseUntil) || !now.Before(record.Deadline) ||
			renewGeneration != 0 && renewGeneration != record.Generation {
			return zero, identity.ConflictError{}
		}
		if renewGeneration == 0 {
			return PrivacyExportWorkerLease{value: record}, nil
		}
		leaseUntil := now.Add(s.config.LeaseDuration)
		if leaseUntil.After(record.Deadline) {
			leaseUntil = record.Deadline
		}
		if !leaseUntil.After(record.LeaseUntil) {
			return PrivacyExportWorkerLease{value: record}, nil
		}
		changed, err := tx.Exec(bounded, heartbeatPrivacyWorkerSQL, string(job.TenantID), string(job.UserID), string(job.ExportID), leaseUntil)
		if err != nil {
			return zero, readFailure(bounded, err)
		}
		if changed.RowsAffected() != 1 {
			return zero, identity.ConflictError{}
		}
		record.LeaseUntil = leaseUntil
	default:
		return zero, identity.ForbiddenError{}
	}
	if err := tx.Commit(bounded); err != nil {
		return zero, ErrPrivacyExportWorkerOutcomeUnknown
	}
	return PrivacyExportWorkerLease{value: record}, nil
}

const claimPrivacyWorkerSQL = `UPDATE identity.privacy_export_jobs SET status='running',
 worker_claim_id=$4,worker_generation=1,worker_lease_until=$5,worker_deadline=$6
 WHERE export_id=$3 AND (tenant_id::text,user_id::text) IS NOT DISTINCT FROM ($1::text,$2::text) AND status='queued'`

// The transaction owns the exact locked job and independently checks the
// still-current generation before this statement can extend its expiry.
const heartbeatPrivacyWorkerSQL = `UPDATE identity.privacy_export_jobs SET worker_lease_until=$4
 WHERE export_id=$3 AND (tenant_id::text,user_id::text) IS NOT DISTINCT FROM ($1::text,$2::text) AND status='running'`
