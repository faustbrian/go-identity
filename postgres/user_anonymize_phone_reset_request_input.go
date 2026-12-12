package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizePhoneResetRequestInputSelection supplies the trusted Password
// consumer contract and retention revision frozen at account admission.
type UserAnonymizePhoneResetRequestInputSelection struct {
	Contract               StatusConsumerContract
	RetentionPolicyVersion uint64
}

// UserAnonymizePhoneResetRequestInputStatus describes one original request-key
// input, never a Password consumer acknowledgement.
type UserAnonymizePhoneResetRequestInputStatus uint8

const (
	// UserAnonymizePhoneResetRequestInputStaged means this transaction erased
	// the input or found the identical committed marker.
	UserAnonymizePhoneResetRequestInputStaged UserAnonymizePhoneResetRequestInputStatus = iota + 1
	// UserAnonymizePhoneResetRequestInputAbsent means the admitted subject has
	// no keyed input for this original phone-reset request.
	UserAnonymizePhoneResetRequestInputAbsent
	// UserAnonymizePhoneResetRequestInputHeld means a current hold prevented
	// original input inspection or mutation.
	UserAnonymizePhoneResetRequestInputHeld
)

// UserAnonymizePhoneResetRequestInputResult remains provisional until commit.
type UserAnonymizePhoneResetRequestInputResult struct {
	Status UserAnonymizePhoneResetRequestInputStatus
}

// StageUserAnonymizePhoneResetRequestInputErasure erases only original keyed
// input for one exact committed request. It does not read or return ciphertext,
// retire the command, or change its result, generated output, or other owners.
// Install the input disposition history first. The caller owns a bounded
// primary transaction, rolls back on error, and retries the same scope and
// original command after an uncertain commit.
func StageUserAnonymizePhoneResetRequestInputErasure(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, selection UserAnonymizePhoneResetRequestInputSelection, original identity.CommandID) (UserAnonymizePhoneResetRequestInputResult, error) {
	var zero UserAnonymizePhoneResetRequestInputResult
	invalid := identity.InvalidInputError{Field: "user_anonymize_phone_reset_request_input"}
	if ctx == nil {
		return zero, invalid
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if _, ok := ctx.Deadline(); !ok || nilQueryDependency(tx) {
		return zero, invalid
	}
	if _, err := identity.ParseCommandID(string(original)); err != nil {
		return zero, invalid
	}
	key, _ := base64.RawURLEncoding.Strict().DecodeString(string(original))
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	admission, err := LockUserAnonymizeConsumerAdmission(ctx, tx, scope, UserAnonymizeConsumerSelection{
		ID: passwordOutputConsumer, Contract: selection.Contract, RetentionPolicyVersion: selection.RetentionPolicyVersion,
	})
	if err != nil {
		return zero, err
	}
	if admission.Held {
		return UserAnonymizePhoneResetRequestInputResult{Status: UserAnonymizePhoneResetRequestInputHeld}, nil
	}

	var actor string
	var prepared, erased []byte
	var hasCiphertext bool
	err = tx.QueryRow(ctx, lockUserAnonymizePhoneResetRequestInputSQL, string(scope.TenantID), key, string(scope.UserID), string(original)).
		Scan(&actor, &prepared, &hasCiphertext, &erased)
	if errors.Is(err, pgx.ErrNoRows) && ctx.Err() == nil {
		return UserAnonymizePhoneResetRequestInputResult{Status: UserAnonymizePhoneResetRequestInputAbsent}, nil
	}
	if err != nil || ctx.Err() != nil {
		return zero, readFailure(ctx, err)
	}

	binding, err := authenticatePhoneResetRequestOrigin(ctx, tx, scope, original, key)
	if err != nil {
		return zero, err
	}
	if binding.ActorKind != "service-account" || binding.ActorID != identity.ActorID(actor) {
		return zero, identity.ConflictError{}
	}
	if len(prepared) == 0 && !hasCiphertext && len(erased) == 0 {
		return UserAnonymizePhoneResetRequestInputResult{Status: UserAnonymizePhoneResetRequestInputAbsent}, nil
	}
	if !bytes.Equal(prepared, phoneResetRequestInputIdentity[:]) || hasCiphertext == (len(erased) != 0) {
		return zero, identity.ConflictError{}
	}
	marker, err := base64.RawURLEncoding.Strict().DecodeString(string(admission.CommandID))
	if err != nil || len(marker) != 16 || bytes.Equal(marker, key) {
		return zero, identity.UnavailableError{}
	}
	staged := UserAnonymizePhoneResetRequestInputResult{Status: UserAnonymizePhoneResetRequestInputStaged}
	if len(erased) != 0 {
		if !bytes.Equal(erased, marker) {
			return zero, identity.ConflictError{}
		}
		return staged, nil
	}
	update, err := tx.Exec(ctx, eraseUserAnonymizePhoneResetRequestInputSQL, string(scope.TenantID), key, prepared, marker)
	if err != nil || ctx.Err() != nil {
		return zero, readFailure(ctx, err)
	}
	if update.RowsAffected() != 1 {
		return zero, identity.ConflictError{}
	}
	return staged, nil
}

var phoneResetRequestInputRegistration = FeatureRegistration{
	Contributor: ContributorDescriptor{Owner: "identity/phone/postgres", ContractID: "identity.phone", Version: 1},
	Operation: identity.FeatureOperation{Owner: "identity/phone", OperationID: phoneResetRequestOutputPurpose,
		SchemaID: "identity.phone.password-reset-request.native-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired},
}

var phoneResetRequestInputIdentity = requestPreparationIdentity(phoneResetRequestInputRegistration)

// The mapping is owned by the initiating service account, not the reset
// subject. Retained Capability provenance selects the admitted subject.
const lockUserAnonymizePhoneResetRequestInputSQL = `SELECT m.actor_id,
 m.request_preparation_identity,m.request_preparation_ciphertext IS NOT NULL,m.request_preparation_erased_by
 FROM identity.request_key_mappings m
 WHERE m.command_id=$2 AND m.tenant_id=$1 AND m.actor_kind='service-account' AND m.method='POST'
 AND m.route_id='` + phoneResetRequestOutputPurpose + `'
 AND EXISTS (SELECT 1 FROM public.capability_identity_one_use g WHERE g.tenant_id=$1 AND g.subject_id=$3
 AND g.origin_command_id=$4 AND g.purpose='identity.phone.password-reset-complete'
 AND g.subject_id IS NOT NULL AND g.origin_command_id IS NOT NULL)
 FOR UPDATE OF m`

const eraseUserAnonymizePhoneResetRequestInputSQL = `UPDATE identity.request_key_mappings
 SET request_preparation_ciphertext=NULL,request_preparation_erased_by=$4
 WHERE tenant_id=$1 AND command_id=$2 AND route_id='` + phoneResetRequestOutputPurpose + `'
 AND method='POST' AND actor_kind='service-account' AND request_preparation_identity=$3
 AND request_preparation_ciphertext IS NOT NULL AND request_preparation_erased_by IS NULL`
