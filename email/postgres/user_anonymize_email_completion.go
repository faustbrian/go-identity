package postgres

import (
	"context"
	"crypto/subtle"
	"errors"
	"math"
	"reflect"
	"slices"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/email"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// ReadUserAnonymizeEmailCompletion authenticates the retained email lifecycle
// checkpoint for the exact original anonymization scope inside the caller's
// transaction. The trusted identity owner must use the same primary as this
// contributor, hold the original pending admission lock and own the
// transaction's whole lifetime; this method never begins, commits, rolls back
// or retains it, erases nothing and signs nothing. The earlier caller deadline
// or MaximumDuration bounds the read. Absence wraps both the retryable
// kernel.ErrUserAnonymizeCompletionPending and ErrLifecycleCheckpointAbsent;
// it proves neither absent email nor completion. The checkpoint's applied or
// not-applicable acknowledgement is returned unchanged; the identity owner
// alone compares it with the original admission and event. Historical
// evidence grants no current address, verification or closure authority.
func (p *LifecycleCheckpointContributor) ReadUserAnonymizeEmailCompletion(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	var zero identity.LifecycleAcknowledgementV1
	if p == nil || p.pool == nil || p.domain == nil || nilEmailCompletionTx(tx) || !validEmailCompletionScope(ctx, scope) ||
		p.config.MaximumDuration < time.Millisecond || p.config.MaximumDuration > 5*time.Second {
		return zero, identity.InvalidInputError{Field: "email_anonymize_completion"}
	}
	call, cancel := context.WithTimeout(ctx, p.config.MaximumDuration)
	defer cancel()
	if err := call.Err(); err != nil {
		return zero, checkpointFailure(call, err)
	}
	if err := requireEmailAnonymizeStorage(call, tx); err != nil {
		return zero, err
	}
	var policy, outcome string
	var contributor, keyVersion, count int64
	var fingerprint, wire []byte
	var occurred time.Time
	err := tx.QueryRow(call, `SELECT policy_version::text,contributor_version,contract_fingerprint,retired_count,outcome,occurred_at,key_version,acknowledgement
 FROM identity_email.lifecycle_checkpoints WHERE tenant_id=$1 AND subject_id=$2 AND snapshot_id=$3 AND generation=$4::text::numeric`,
		string(scope.TenantID), string(scope.UserID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10)).Scan(
		&policy, &contributor, &fingerprint, &count, &outcome, &occurred, &keyVersion, &wire)
	if call.Err() != nil {
		return zero, checkpointFailure(call, call.Err())
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return zero, userAnonymizeCompletionPending(ErrLifecycleCheckpointAbsent)
	}
	if err != nil {
		return zero, checkpointFailure(call, err)
	}
	contract := p.config.Retirement.ConsumerContract
	if policy != strconv.FormatUint(p.config.Retirement.RetentionPolicyVersion, 10) || contributor != int64(contract.Version) ||
		subtle.ConstantTimeCompare(fingerprint, contract.Fingerprint[:]) != 1 || count < 0 || count > 128 || keyVersion < 1 || keyVersion > math.MaxUint32 {
		return zero, identity.ConflictError{}
	}
	key, ok := p.config.RetainedEvidenceKeys[uint32(keyVersion)]
	if !ok {
		return zero, identity.UnavailableError{}
	}
	ack, err := identity.ParseLifecycleAcknowledgementV1(wire, key)
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	expected := email.LifecycleCheckpointApplied
	if count == 0 {
		expected = email.LifecycleCheckpointNotApplicable
	}
	// The event schema is bound by the kernel owner, which compares it with
	// the original admission; this reader does not pin a version.
	record := ack.Record()
	if outcome != string(expected) || record.CascadeID != scope.CascadeID || record.Generation != scope.Generation || record.ConsumerID != "identity/email" ||
		record.ContractVersion != contract.Version || record.EventProfile != identity.LifecycleEventKernelLifecycleSHA256V1 ||
		record.CheckpointVersion != 1 || record.MutationVersion != 1 || string(record.Status) != outcome ||
		record.OccurredAtMicroseconds != occurred.UnixMicro() || record.EvidenceKeyVersion != uint32(keyVersion) {
		return zero, identity.UnavailableError{}
	}
	return ack, nil
}

// nilEmailCompletionTx refuses a nil or typed-nil borrowed transaction.
func nilEmailCompletionTx(tx pgx.Tx) bool {
	if tx == nil {
		return true
	}
	v := reflect.ValueOf(tx)
	nillable := []reflect.Kind{reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice}
	return slices.Contains(nillable, v.Kind()) && v.IsNil()
}

func validEmailCompletionScope(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) bool {
	user := identity.User{TenantID: scope.TenantID, ID: scope.UserID, Status: identity.StatusActive, Version: 1}
	_, err := identity.ParseCascadeID(string(scope.CascadeID))
	return ctx != nil && scope.Generation != 0 && err == nil && user.Validate(scope.TenantID) == nil
}
