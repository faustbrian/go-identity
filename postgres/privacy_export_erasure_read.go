package postgres

import (
	"context"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

type privacyErasureAttemptFence struct {
	operation                          identity.CommandID
	export                             identity.PrivacyExportJobID
	objectGeneration, generation, hold uint64
	manifestDigest, referenceDigest    [32]byte
	deadline                           time.Time
}

// Reuse the same evidence check for the worker and the public status
// projection. A terminal state on the object is not proof by itself.
func readPrivacyErasureAttemptEvidence(ctx context.Context, tx pgx.Tx, fence privacyErasureAttemptFence, erased bool) (time.Time, error) {
	var started time.Time
	var observed *time.Time
	var evidence *string
	if err := tx.QueryRow(ctx, readExportErasureAttemptSQL, string(fence.operation), string(fence.export),
		strconv.FormatUint(fence.objectGeneration, 10), strconv.FormatUint(fence.generation, 10), strconv.FormatUint(fence.hold, 10),
		fence.manifestDigest[:], fence.referenceDigest[:]).Scan(&started, &observed, &evidence); err != nil || !postgresExactTime(started) || !started.Before(fence.deadline) {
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
 AND legal_hold_version=$5::numeric AND manifest_digest=$6 AND object_ref_digest=$7`
