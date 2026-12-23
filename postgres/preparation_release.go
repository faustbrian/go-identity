package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// PreparationRefusedError is a definite refusal from gated admission before the
// generation start marker. Return it from PrepareFeatureAdmission only when no
// external effect can have been committed for the consuming command. It is a
// ForbiddenError; an opted-in owner's refusal also releases its unstarted lease.
// The coordinator returns it only when that release committed, so callers can
// tell the key is usable again at once; otherwise the refusal is a plain
// ForbiddenError and the lease expires.
type PreparationRefusedError struct{}

func (PreparationRefusedError) Error() string { return "identity: preparation refused" }

// Unwrap classifies the refusal as a definite ForbiddenError.
func (PreparationRefusedError) Unwrap() error { return identity.ForbiddenError{} }

// FeatureAdmissionReleaseContributor opts an operation into releasing the
// current attempt's unstarted journal lease after a PreparationRefusedError.
// Only operations on the kernel's closed allowlist (the anonymous pre-auth
// identity.otp.send issued and suppressed operations and the selected
// identity.magic-link.request CAPTCHA operation) can be released,
// so the same idempotency key may be admitted again immediately. The release
// writes no result and never touches a started, retained or foreign lease.
type FeatureAdmissionReleaseContributor interface {
	ReleasesRefusedPreparation(identity.FeatureOperation) bool
}

// releasableOperation is the kernel's closed allowlist. An owner's opt-in
// cannot extend it; each entry needs its own review of what a refused attempt
// may have done before the start marker.
func releasableOperation(op identity.FeatureOperation) bool {
	return otpSendCaptchaOperation(op) || op == MagicLinkRequestCaptchaOperation()
}

func releasableRefusal(phase FeaturePreparationContributor, original identity.Command, err error) bool {
	var refused PreparationRefusedError
	releaser, ok := phase.(FeatureAdmissionReleaseContributor)
	spec, feature := commandFeature(original)
	return ok && feature && releasableOperation(spec.Operation) && errors.As(err, &refused) && releaser.ReleasesRefusedPreparation(spec.Operation)
}

// A failed release leaves the lease to expire and records nothing, so the
// caller keeps its original refusal either way.
func (c *Coordinator) releaseRefusedPreparation(ctx context.Context, q claimRequest, r journalReservation, owner [16]byte) (err error) {
	tx, err := c.pool.Raw().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return readFailure(ctx, err)
	}
	defer func() {
		if e := tx.Rollback(ctx); e != nil && !errors.Is(e, pgx.ErrTxClosed) {
			err = errors.Join(err, readFailure(ctx, e))
		}
	}()
	if err := releaseUnstartedPreparation(ctx, tx, q, r, owner); err != nil {
		return err
	}
	return c.commitPreparation(ctx, tx)
}

// releaseUnstartedPreparation ends this attempt's own pending lease by
// compare-and-swap on its generation and owner. Any start marker, output,
// frozen plan or other holder refuses it. No state, result or attempt changes.
func releaseUnstartedPreparation(ctx context.Context, tx pgx.Tx, q claimRequest, r journalReservation, owner [16]byte) error {
	if ctx == nil || tx == nil || r.disposition != journalOwned || r.generation == 0 || owner == ([16]byte{}) {
		return identity.InvalidInputError{Field: "command_release"}
	}
	id, _ := base64.RawURLEncoding.DecodeString(string(q.commandID))
	tag, err := tx.Exec(ctx, `WITH instant AS (SELECT clock_timestamp() AS now)
UPDATE identity.commands SET lease_until=instant.now,heartbeat_at=instant.now,updated_at=instant.now
FROM instant WHERE command_id=$1 AND tenant_id=$2 AND purpose=$3 AND state='pending' AND generation=$4::numeric AND lease_owner=$5
AND lease_until>instant.now AND preparation_started_generation IS NULL AND preparation_ciphertext IS NULL AND command_plan IS NULL`,
		id, string(q.tenant), q.purpose, strconv.FormatUint(r.generation, 10), owner[:])
	if err != nil {
		return readFailure(ctx, err)
	}
	if tag.RowsAffected() != 1 {
		return identity.ConflictError{}
	}
	return nil
}
