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

// UserAnonymizePhoneResetRequestHistoricalInputRetirement is a provisional
// single-origin input disposition, never a consumer acknowledgement or receipt.
type UserAnonymizePhoneResetRequestHistoricalInputRetirement uint8

const (
	// UserAnonymizePhoneResetRequestHistoricalInputRetirementStaged means this
	// transaction staged permanent original-command refusal and input erasure,
	// or verified the identical immutable retirement from this same admission.
	UserAnonymizePhoneResetRequestHistoricalInputRetirementStaged UserAnonymizePhoneResetRequestHistoricalInputRetirement = iota + 1
	// UserAnonymizePhoneResetRequestHistoricalInputRetirementOther means native
	// authentication proved a different recipient; this call changed nothing.
	UserAnonymizePhoneResetRequestHistoricalInputRetirementOther
	// UserAnonymizePhoneResetRequestHistoricalInputRetirementHeld means the live
	// hold prevented all input storage/codec inspection and left no new claim.
	UserAnonymizePhoneResetRequestHistoricalInputRetirementHeld
)

// Format withholds input-disposition state from diagnostics.
func (UserAnonymizePhoneResetRequestHistoricalInputRetirement) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.UserAnonymizePhoneResetRequestHistoricalInputRetirement(redacted)"))
}

// StageUserAnonymizePhoneResetRequestHistoricalInputRetirement stages permanent
// refusal and shared input erasure for one exact authenticated historical phone
// origin. Install both historical retirement migrations first. Invoke this as
// the first origin/root-locking operation in a finite primary transaction;
// never carry locks from an earlier Match observation into it. Prior Match is
// not a reservation. The native codec must implement the same private matcher
// contract as ObserveUserAnonymizePhoneResetRequestHistoricalInput.
//
// A native nested transaction arbitrates the existing global command-ID PK
// before locking admission/root and mapping, matching original execution's
// claim-first order. Only the exact immutable admission command key is read
// beforehand, without a user lock or input access. Held, Other and errors roll
// back that nested scope. Staged releases the savepoint, retaining all locks
// and effects until the caller commits or rolls back its outer transaction.
// Roll back the outer transaction on any error, including uncertain savepoint
// closure. A lost outer commit acknowledgement is retried with the identical
// scope/original; exact retirement custody is checked without decrypting erased
// input. Live/foreign claims are never adopted or modified.
//
// No journal, grant, output, participant acknowledgement or other family is
// created, read or changed. Current holds precede input inspection even on a
// retirement retry. Configuration/codec must be immutable and concurrency-safe;
// use the borrowed transaction serially and never retain its input custody.
func (c *Coordinator) StageUserAnonymizePhoneResetRequestHistoricalInputRetirement(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, selection UserAnonymizePhoneResetRequestInputSelection, original identity.CommandID, owner RequestKeyPreparationContributor) (UserAnonymizePhoneResetRequestHistoricalInputRetirement, error) {
	invalid := identity.InvalidInputError{Field: "user_anonymize_phone_reset_request_historical_input_retirement"}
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
		return UserAnonymizePhoneResetRequestHistoricalInputRetirementHeld, nil
	}
	matcher, native := owner.(phoneResetRequestHistoricalSubjectMatcher)
	if c == nil || c.requestKeys == nil || !validRequestKeyConfig(*c.requestKeys) || !native || nilQueryDependency(matcher) {
		return 0, invalid
	}
	if err := requireHistoricalPhoneInputCutoff(call, nested); err != nil {
		return 0, err
	}
	var actor string
	var safe, digest, prepared, namespace, input, erased []byte
	var version int64
	var present bool
	fresh := inserted.RowsAffected() == 1
	err = nested.QueryRow(call, lockHistoricalPhoneRetirementMappingSQL, key, string(scope.TenantID), c.requestKeys.Namespace, fresh).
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
			return UserAnonymizePhoneResetRequestHistoricalInputRetirementOther, nil
		}
		updated, err := nested.Exec(call, eraseHistoricalPhoneRetirementInputSQL, key, marker, string(scope.TenantID))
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
	return UserAnonymizePhoneResetRequestHistoricalInputRetirementStaged, nil
}

const historicalPhoneRetirementAdmissionKeySQL = `SELECT a.command_key
 FROM identity.user_anonymize_cascades a JOIN identity.user_anonymize_consumers m USING(tenant_id,cascade_id,generation)
 WHERE a.tenant_id=$1 AND a.cascade_id=$2 AND a.generation=$3::text::numeric AND a.user_id=$4
 AND a.retention_policy_version=$5::text::numeric AND a.operation='identity.user.anonymize' AND a.state='pending'
 AND a.manifest_version='` + userAnonymizeConsumerManifestV1 + `' AND m.consumer_id='` + passwordOutputConsumer + `'
 AND m.contract_version=$6 AND m.contract_fingerprint=$7`

const insertHistoricalPhoneRetirementClaimSQL = `INSERT INTO identity.identity_command_id_claims
 (command_id,retired,phone_reset_request_preparation_retired_by) VALUES($1,true,$2) ON CONFLICT DO NOTHING`

const lockHistoricalPhoneRetirementClaimSQL = `SELECT retired,phone_reset_request_preparation_retired_by
 FROM identity.identity_command_id_claims WHERE command_id=$1 FOR UPDATE`

const lockHistoricalPhoneRetirementMappingSQL = `SELECT m.actor_id,m.safe_fields,
 m.fingerprint,m.fingerprint_key_version,m.request_preparation_identity,n.key_identity,
 CASE WHEN $4::boolean AND octet_length(m.request_preparation_ciphertext) BETWEEN 1 AND 1048576 THEN m.request_preparation_ciphertext END,
 m.request_preparation_ciphertext IS NOT NULL,m.request_preparation_erased_by
 FROM identity.request_key_mappings m JOIN identity.request_key_namespaces n USING(namespace)
 WHERE m.command_id=$1 AND m.tenant_id=$2 AND m.namespace=$3
 AND m.actor_kind='service-account' AND m.method='POST' AND m.route_id='` + phoneResetRequestOutputPurpose + `'
 AND m.phone_reset_request_preparation_subject_id IS NULL
 AND NOT EXISTS (SELECT 1 FROM identity.commands j WHERE (j.tenant_id,j.purpose,j.command_id)=(m.tenant_id,m.route_id,m.command_id))
 FOR UPDATE OF m FOR SHARE OF n`

const eraseHistoricalPhoneRetirementInputSQL = `UPDATE identity.request_key_mappings
 SET request_preparation_ciphertext=NULL,request_preparation_erased_by=$2
 WHERE command_id=$1 AND tenant_id=$3 AND actor_kind='service-account' AND method='POST'
 AND route_id='` + phoneResetRequestOutputPurpose + `' AND phone_reset_request_preparation_subject_id IS NULL
 AND request_preparation_ciphertext IS NOT NULL AND request_preparation_erased_by IS NULL`
