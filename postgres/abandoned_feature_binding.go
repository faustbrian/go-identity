package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// ErrAbandonedFeatureSettled reports that the command of exactly the
// requested feature already reached a terminal state, typically settled by
// its owner's retry or another worker after it was selected. There is
// nothing left to recover; it is neither a mismatch nor a live lease.
var ErrAbandonedFeatureSettled = errors.New("postgres: abandoned feature command already settled")

// ReadAbandonedFeatureBinding returns the retained binding of one abandoned
// command, so its owner can rebuild the recovery-only coordinator the
// original's contributors need (for example an original service-account
// caller and resolved user) before RecoverAbandonedFeatureCommand or
// RecoverUserAnonymizeOTPConsumer. It is for a trusted worker only and only
// reads, in the caller's transaction: it takes no lock and writes nothing.
//
// It refuses, with ForbiddenError, anything but a pending command of exactly
// feature whose retained scope names original and whose plan, when one is
// stored, is feature's own and consumes any OTP; such a command whose lease
// is still live is refused with InProgressError and its remaining lease, and
// one that already settled with ErrAbandonedFeatureSettled. The
// binding grants nothing: the kernel recovery that follows still only rolls
// the command back or replays a terminal stored before the call, and refuses
// to commit a new effect under the rebuilt caller.
func ReadAbandonedFeatureBinding(ctx context.Context, tx pgx.Tx, original identity.CommandID, feature FeatureRegistration) (identity.CommandBinding, error) {
	var zero identity.CommandBinding
	if ctx == nil || nilQueryDependency(tx) || feature.Operation.OperationID == "" {
		return zero, identity.InvalidInputError{Field: "abandoned_feature_binding"}
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return zero, identity.InvalidInputError{Field: "abandoned_feature_binding"}
	}
	if _, err := identity.ParseCommandID(string(original)); err != nil {
		return zero, identity.InvalidInputError{Field: "abandoned_feature_binding"}
	}
	call, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	key, _ := base64.RawURLEncoding.Strict().DecodeString(string(original))
	o, err := readRecoveryObservation(call, tx, key)
	if err != nil {
		return zero, readFailure(call, err)
	}
	if o.retired || o.state == nil {
		return zero, identity.ForbiddenError{}
	}
	b, op, err := decodeObservedScope(o.scope)
	if err != nil || op == nil || *op != feature.Operation || b.CommandID != original || string(b.TenantID) != o.tenant || b.OperationID != o.purpose {
		return zero, identity.ForbiddenError{}
	}
	if *o.state != "pending" {
		// Settled since it was selected: nothing is left to recover, and the
		// stored terminal answers any replay.
		return zero, ErrAbandonedFeatureSettled
	}
	if o.until == nil {
		return zero, identity.ForbiddenError{}
	}
	if !o.until.Before(o.now) {
		// A live lease is refused too, but distinctly, so a worker leaves
		// the command to its owner and retries after the lease.
		return zero, identity.InProgressError{CommandID: original, RetryAfter: max(o.until.Sub(o.now), time.Second)}
	}
	if len(o.plan) != 0 {
		if len(o.fingerprint) != 32 {
			return zero, identity.ForbiddenError{}
		}
		p, err := decodeFeaturePlan(b, [32]byte(o.fingerprint), o.plan)
		if err != nil || p.Feature == nil || *p.Feature != feature || p.OTP != nil && p.OTP.Mode != OTPConsume {
			return zero, identity.ForbiddenError{}
		}
	}
	return b, nil
}

// ReadCommandFeatureOperation returns the feature operation original was
// claimed under, read from its retained safe scope, so a trusted worker can
// route a pending command to the owner that recovers it even when owners
// differ only by schema. It is for a trusted worker only and only reads, in
// the caller's transaction: it takes no lock and writes nothing. A missing,
// retired or mismatched claim is refused with ForbiddenError. The operation
// grants nothing; recovery still goes through the owner's own kernel path.
func ReadCommandFeatureOperation(ctx context.Context, tx pgx.Tx, original identity.CommandID) (identity.FeatureOperation, error) {
	var zero identity.FeatureOperation
	if ctx == nil || nilQueryDependency(tx) {
		return zero, identity.InvalidInputError{Field: "command_feature_operation"}
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return zero, identity.InvalidInputError{Field: "command_feature_operation"}
	}
	if _, err := identity.ParseCommandID(string(original)); err != nil {
		return zero, identity.InvalidInputError{Field: "command_feature_operation"}
	}
	call, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	key, _ := base64.RawURLEncoding.Strict().DecodeString(string(original))
	var tenant, purpose string
	var scope []byte
	var retired bool
	err := tx.QueryRow(call, `SELECT coalesce(tenant_id::text,''),coalesce(purpose,''),safe_fields,retired FROM identity.identity_command_id_claims WHERE command_id=$1`, key).Scan(&tenant, &purpose, &scope, &retired)
	if errors.Is(err, pgx.ErrNoRows) && call.Err() == nil {
		return zero, identity.ForbiddenError{}
	}
	if err != nil {
		return zero, readFailure(call, err)
	}
	b, op, err := decodeObservedScope(scope)
	if retired || err != nil || op == nil || b.CommandID != original || string(b.TenantID) != tenant || b.OperationID != purpose || string(op.OperationID) != purpose {
		return zero, identity.ForbiddenError{}
	}
	return *op, nil
}
