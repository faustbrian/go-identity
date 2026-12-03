package postgres

import (
	"context"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

type privacyErasureAttemptFence struct {
	operation, claim                                 identity.CommandID
	export                                           identity.PrivacyExportJobID
	objectGeneration, generation, hold, privacyEpoch uint64
	manifestDigest, referenceDigest, snapshotDigest  [32]byte
	deadline, reservedAt                             time.Time
}

func (f privacyErasureAttemptFence) arguments() []any {
	var manifest any
	if f.manifestDigest != ([32]byte{}) {
		manifest = f.manifestDigest[:]
	}
	return []any{string(f.operation), string(f.export), strconv.FormatUint(f.objectGeneration, 10),
		strconv.FormatUint(f.generation, 10), strconv.FormatUint(f.hold, 10), manifest, f.referenceDigest[:],
		f.snapshotDigest[:], strconv.FormatUint(f.privacyEpoch, 10), string(f.claim), f.reservedAt}
}

// Reuse the same evidence check for the worker and the public status
// projection. A terminal state on the object is not proof by itself.
func readPrivacyErasureAttemptEvidence(ctx context.Context, tx pgx.Tx, fence privacyErasureAttemptFence, erased bool) (time.Time, error) {
	var started time.Time
	var observed *time.Time
	var evidence *string
	if err := tx.QueryRow(ctx, readExportErasureAttemptSQL, fence.arguments()...).Scan(&started, &observed, &evidence); err != nil ||
		!postgresExactTime(started) || started.Before(fence.reservedAt) || !started.Before(fence.deadline) {
		return time.Time{}, readFailure(ctx, err)
	}
	if erased {
		if observed == nil || evidence == nil || !postgresExactTime(*observed) || observed.Before(started) || (*evidence != "delete-acknowledged" && *evidence != "confirmed-absent") {
			return time.Time{}, identity.UnavailableError{}
		}
	} else if observed != nil || evidence != nil {
		return time.Time{}, identity.UnavailableError{}
	}
	return started, nil
}

const readExportErasureAttemptSQL = `SELECT started_at,observed_at,evidence FROM identity.privacy_export_erasure_attempts
 WHERE operation_id=$1 AND export_id=$2 AND object_generation=$3::numeric AND erasure_generation=$4::numeric
 AND legal_hold_version=$5::numeric AND manifest_digest IS NOT DISTINCT FROM $6 AND object_ref_digest=$7
 AND snapshot_digest=$8 AND privacy_epoch=$9::numeric AND reservation_claim_id=$10 AND reserved_at=$11`
