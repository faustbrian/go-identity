package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizePhoneResetRequestModernInputRetirement is a provisional
// single-origin modern input disposition, never a consumer acknowledgement or receipt.
type UserAnonymizePhoneResetRequestModernInputRetirement uint8

const (
	// UserAnonymizePhoneResetRequestModernInputRetirementStaged means this
	// transaction staged permanent original-command refusal and input erasure,
	// or verified the identical immutable retirement from this same admission.
	UserAnonymizePhoneResetRequestModernInputRetirementStaged UserAnonymizePhoneResetRequestModernInputRetirement = iota + 1
	// UserAnonymizePhoneResetRequestModernInputRetirementOther means native
	// authentication proved a different recipient; this call changed nothing.
	UserAnonymizePhoneResetRequestModernInputRetirementOther
	// UserAnonymizePhoneResetRequestModernInputRetirementHeld means the live
	// hold prevented all input storage/codec inspection and left no new claim.
	UserAnonymizePhoneResetRequestModernInputRetirementHeld
)

// Format withholds input-disposition state from diagnostics.
func (UserAnonymizePhoneResetRequestModernInputRetirement) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.UserAnonymizePhoneResetRequestModernInputRetirement(redacted)"))
}

// StageUserAnonymizePhoneResetRequestModernInputRetirement permanently refuses
// one exact unclaimed modern phone reset-request command and erases its retained
// preparation input in the caller's finite primary transaction. Install the
// modern retirement migration before selecting this operation. This must be the
// first origin/root-locking operation in a fresh transaction; prior observations
// are not reservations. Roll back the outer transaction on any error.
//
// Global command-ID arbitration precedes current Password admission, root and
// hold checks, then exact tenant/recipient/profile/namespace mapping custody.
// First retirement also authenticates the complete native encrypted binding and
// recipient through the registered owner's private matcher; a database subject
// field alone is not proof. An identical same-admission retry verifies immutable
// erasure custody without reopening input. Live/foreign claims are never adopted.
// Held and Other roll back the speculative claim. Staged retains locks/effects
// until outer commit/rollback. No journal, grant, delivery, acknowledgement or
// other input family is touched. Use immutable, concurrency-safe configuration
// and native codec; use the borrowed transaction serially.
func (c *Coordinator) StageUserAnonymizePhoneResetRequestModernInputRetirement(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, selection UserAnonymizePhoneResetRequestInputSelection, original identity.CommandID, owner RequestKeyPreparationContributor) (UserAnonymizePhoneResetRequestModernInputRetirement, error) {
	invalid := identity.InvalidInputError{Field: "user_anonymize_phone_reset_request_modern_input_retirement"}
	if ctx == nil || nilQueryDependency(tx) {
		return 0, invalid
	}
	if err := ctx.Err(); err != nil {
		return 0, readFailure(ctx, err)
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return 0, invalid
	}
	shape := identity.User{TenantID: scope.TenantID, ID: scope.UserID, Status: identity.StatusActive, Version: 1}
	_, cascadeErr := identity.ParseCascadeID(string(scope.CascadeID))
	_, originalErr := identity.ParseCommandID(string(original))
	if shape.Validate(scope.TenantID) != nil || cascadeErr != nil || originalErr != nil || scope.Generation == 0 || selection.RetentionPolicyVersion == 0 || selection.Contract.Version == 0 || selection.Contract.Fingerprint == ([32]byte{}) {
		return 0, invalid
	}
	call, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	nested, err := tx.Begin(call)
	if err != nil || nilQueryDependency(nested) {
		return 0, readFailure(call, err)
	}
	closed := false
	defer func() {
		if !closed {
			// Cancellation cannot strand speculative retirement in the borrowing
			// transaction. Native rollback remains bounded and caller-owned.
			cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
			defer stop()
			_ = nested.Rollback(cleanup)
		}
	}()
	var marker []byte
	err = nested.QueryRow(call, historicalPhoneRetirementAdmissionKeySQL, string(scope.TenantID), string(scope.CascadeID),
		strconv.FormatUint(scope.Generation, 10), string(scope.UserID), strconv.FormatUint(selection.RetentionPolicyVersion, 10),
		selection.Contract.Version, selection.Contract.Fingerprint[:]).Scan(&marker)
	if errors.Is(err, pgx.ErrNoRows) && call.Err() == nil {
		return 0, identity.ConflictError{}
	}
	if err != nil || call.Err() != nil {
		return 0, readFailure(call, err)
	}
	key, _ := base64.RawURLEncoding.Strict().DecodeString(string(original))
	if len(marker) != 16 || bytes.Equal(marker, key) || bytes.Equal(marker, make([]byte, 16)) {
		return 0, identity.UnavailableError{}
	}
	inserted, err := nested.Exec(call, insertHistoricalPhoneRetirementClaimSQL, key, marker)
	if err != nil || call.Err() != nil {
		return 0, readFailure(call, err)
	}
	if inserted.RowsAffected() != 0 && inserted.RowsAffected() != 1 {
		return 0, identity.UnavailableError{}
	}
	var retired bool
	var retained []byte
	if err := nested.QueryRow(call, lockHistoricalPhoneRetirementClaimSQL, key).Scan(&retired, &retained); err != nil || call.Err() != nil {
		return 0, readFailure(call, err)
	}
	if !retired || !bytes.Equal(retained, marker) {
		return 0, identity.ConflictError{}
	}
	admission, err := LockUserAnonymizeConsumerAdmission(call, nested, scope, UserAnonymizeConsumerSelection{
		ID: passwordOutputConsumer, Contract: selection.Contract, RetentionPolicyVersion: selection.RetentionPolicyVersion,
	})
	if err != nil {
		return 0, err
	}
	if admission.CommandID != identity.CommandID(base64.RawURLEncoding.EncodeToString(marker)) {
		return 0, identity.ConflictError{}
	}
	if admission.Held {
		if err := nested.Rollback(call); err != nil {
			return 0, readFailure(call, err)
		}
		closed = true
		return UserAnonymizePhoneResetRequestModernInputRetirementHeld, nil
	}
	matcher, native := owner.(phoneResetRequestHistoricalSubjectMatcher)
	if c == nil || c.requestKeys == nil || !validRequestKeyConfig(*c.requestKeys) || !native || nilQueryDependency(matcher) {
		return 0, invalid
	}
	if err := requireModernPhoneInputRetirement(call, nested); err != nil {
		return 0, err
	}
	var actor string
	var safe, digest, prepared, namespace, input, erased []byte
	var version int64
	var present bool
	fresh := inserted.RowsAffected() == 1
	err = nested.QueryRow(call, lockModernPhoneRetirementMappingSQL, key, string(scope.TenantID), c.requestKeys.Namespace, fresh, string(scope.UserID)).
		Scan(&actor, &safe, &digest, &version, &prepared, &namespace, &input, &present, &erased)
	defer clear(input)
	if errors.Is(err, pgx.ErrNoRows) && call.Err() == nil {
		return 0, identity.ConflictError{}
	}
	if err != nil || call.Err() != nil {
		return 0, readFailure(call, err)
	}
	binding, err := c.historicalPhoneInputBinding(scope.TenantID, original, owner, actor, safe, digest, version, prepared, namespace)
	if err != nil {
		return 0, err
	}
	if !fresh {
		if present || len(input) != 0 || !bytes.Equal(erased, marker) {
			return 0, identity.ConflictError{}
		}
	} else {
		if !present || len(erased) != 0 || len(input) < 1 || len(input) > 1048576 {
			return 0, identity.ConflictError{}
		}
		matched, err := matchHistoricalPhoneInputSubject(call, matcher, binding, input, scope.UserID)
		if err != nil {
			return 0, err
		}
		if !matched {
			if err := nested.Rollback(call); err != nil {
				return 0, readFailure(call, err)
			}
			closed = true
			return UserAnonymizePhoneResetRequestModernInputRetirementOther, nil
		}
		updated, err := nested.Exec(call, eraseModernPhoneRetirementInputSQL, key, marker, string(scope.TenantID), string(scope.UserID))
		if err != nil || call.Err() != nil {
			return 0, readFailure(call, err)
		}
		if updated.RowsAffected() != 1 {
			return 0, identity.ConflictError{}
		}
	}
	if err := call.Err(); err != nil {
		return 0, readFailure(call, err)
	}
	if err := nested.Commit(call); err != nil {
		return 0, readFailure(call, err)
	}
	closed = true
	return UserAnonymizePhoneResetRequestModernInputRetirementStaged, nil
}

func requireModernPhoneInputRetirement(ctx context.Context, tx pgx.Tx) error {
	if err := requireHistoricalPhoneInputCutoff(ctx, tx); err != nil {
		return err
	}
	var ready bool
	if err := tx.QueryRow(ctx, modernPhoneRetirementStorageSQL, modernPhoneRetirementReadinessBodies()...).Scan(&ready); err != nil || !ready || ctx.Err() != nil {
		return readFailure(ctx, nil)
	}
	return nil
}

// The same global command-ID primary key bounds exact-origin mapping work.
// Recipient provenance narrows that exact row; it never replaces native codec
// authentication. Retry projects no ciphertext after prior immutable erasure.
const lockModernPhoneRetirementMappingSQL = `SELECT m.actor_id,m.safe_fields,
 m.fingerprint,m.fingerprint_key_version,m.request_preparation_identity,n.key_identity,
 CASE WHEN $4::boolean AND octet_length(m.request_preparation_ciphertext) BETWEEN 1 AND 1048576 THEN m.request_preparation_ciphertext END,
 m.request_preparation_ciphertext IS NOT NULL,m.request_preparation_erased_by
 FROM identity.request_key_mappings m JOIN identity.request_key_namespaces n USING(namespace)
 WHERE m.command_id=$1 AND m.tenant_id=$2 AND m.namespace=$3
 AND m.actor_kind='service-account' AND m.method='POST' AND m.route_id='` + phoneResetRequestOutputPurpose + `'
 AND m.phone_reset_request_preparation_subject_id=$5
 AND NOT EXISTS (SELECT 1 FROM identity.commands j WHERE (j.tenant_id,j.purpose,j.command_id)=(m.tenant_id,m.route_id,m.command_id))
 FOR UPDATE OF m FOR SHARE OF n`

const eraseModernPhoneRetirementInputSQL = `UPDATE identity.request_key_mappings
 SET request_preparation_ciphertext=NULL,request_preparation_erased_by=$2
 WHERE command_id=$1 AND tenant_id=$3 AND actor_kind='service-account' AND method='POST'
 AND route_id='` + phoneResetRequestOutputPurpose + `' AND phone_reset_request_preparation_subject_id=$4
 AND request_preparation_ciphertext IS NOT NULL AND request_preparation_erased_by IS NULL`
