package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"slices"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizeMFARequestInputRoutes are the keyed MFA routes whose sealed
// request input identity/mfa owns on the user's own mapping.
func UserAnonymizeMFARequestInputRoutes() []string {
	return slices.Clone(userAnonymizeMFARequestInputRoutes)
}

var userAnonymizeMFARequestInputRoutes = []string{
	"identity.mfa.enable", "identity.mfa.factor-update", "identity.mfa.disable", "identity.mfa.totp-uri",
	"identity.mfa.otp-send", "identity.mfa.otp-verify", "identity.mfa.security-key-register-options",
}

const userAnonymizeMFARequestInputRoutesSQL = `'identity.mfa.enable','identity.mfa.factor-update','identity.mfa.disable','identity.mfa.totp-uri',` +
	`'identity.mfa.otp-send','identity.mfa.otp-verify','identity.mfa.security-key-register-options'`

// UserAnonymizeMFARequestInputStatus describes one keyed MFA request input,
// never an identity/mfa acknowledgement.
type UserAnonymizeMFARequestInputStatus uint8

const (
	// UserAnonymizeMFARequestInputStaged means this transaction erased the
	// input or found this cascade's own disposition.
	UserAnonymizeMFARequestInputStaged UserAnonymizeMFARequestInputStatus = iota + 1
	// UserAnonymizeMFARequestInputAbsent means the subject owns no sealed
	// input under this keyed command.
	UserAnonymizeMFARequestInputAbsent
	// UserAnonymizeMFARequestInputHeld means the current hold prevents work.
	UserAnonymizeMFARequestInputHeld
)

// UserAnonymizeMFARequestInputResult is provisional until caller commit.
type UserAnonymizeMFARequestInputResult struct {
	Status UserAnonymizeMFARequestInputStatus
}

// StageUserAnonymizeMFARequestInputErasure disposes only the sealed request
// input of one terminal keyed MFA command under the admitted user's own actor.
// The mapping, command, journal and output stay with their owners; the key
// cannot execute again. A command that is still pending keeps its input, so
// its retry can finish. The caller owns a finite primary transaction, keeps
// the admission locks through commit and rolls back on error. Install
// UserAnonymizeMFARequestInputMigrationSource first.
func StageUserAnonymizeMFARequestInputErasure(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, route string, commandID identity.CommandID, selection UserAnonymizeConsumerSelection) (UserAnonymizeMFARequestInputResult, error) {
	var zero UserAnonymizeMFARequestInputResult
	invalid := identity.InvalidInputError{Field: "user_anonymize_mfa_request_input"}
	if ctx == nil || tx == nil || selection.ID != anonymizeFactorOwner || !slices.Contains(userAnonymizeMFARequestInputRoutes, route) {
		return zero, invalid
	}
	if err := identity.CallerCause(ctx); err != nil {
		return zero, err
	}
	if _, ok := ctx.Deadline(); !ok {
		return zero, invalid
	}
	if _, err := identity.ParseCommandID(string(commandID)); err != nil {
		return zero, invalid
	}
	key, _ := base64.RawURLEncoding.DecodeString(string(commandID))
	call, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	admission, err := LockUserAnonymizeConsumerAdmission(call, tx, scope, selection)
	if err != nil {
		return zero, err
	}
	if admission.Held {
		return UserAnonymizeMFARequestInputResult{Status: UserAnonymizeMFARequestInputHeld}, nil
	}
	marker, err := base64.RawURLEncoding.DecodeString(string(admission.CommandID))
	if err != nil || len(marker) != 16 {
		return zero, identity.UnavailableError{}
	}
	var terminal, prepared, ciphertext bool
	var erased []byte
	err = tx.QueryRow(call, lockUserAnonymizeMFARequestInputSQL, string(scope.TenantID), key, string(scope.UserID), route).Scan(&terminal, &prepared, &ciphertext, &erased)
	if errors.Is(err, pgx.ErrNoRows) && identity.CallerCause(call) == nil {
		return UserAnonymizeMFARequestInputResult{Status: UserAnonymizeMFARequestInputAbsent}, nil
	}
	if err != nil || identity.CallerCause(call) != nil {
		return zero, readFailure(call, err)
	}
	if !prepared && !ciphertext && len(erased) == 0 {
		return UserAnonymizeMFARequestInputResult{Status: UserAnonymizeMFARequestInputAbsent}, nil
	}
	if !terminal || !prepared || ciphertext == (len(erased) != 0) {
		return zero, identity.ConflictError{}
	}
	staged := UserAnonymizeMFARequestInputResult{Status: UserAnonymizeMFARequestInputStaged}
	if len(erased) != 0 {
		if !bytes.Equal(erased, marker) {
			return zero, identity.ConflictError{}
		}
		return staged, nil
	}
	update, err := tx.Exec(call, eraseUserAnonymizeMFARequestInputSQL, string(scope.TenantID), key, marker, route)
	if err != nil || identity.CallerCause(call) != nil {
		return zero, readFailure(call, err)
	}
	if update.RowsAffected() != 1 {
		return zero, identity.ConflictError{}
	}
	return staged, nil
}

const lockUserAnonymizeMFARequestInputSQL = `SELECT COALESCE(c.state IN ('committed','aborted'),false),
 m.request_preparation_identity IS NOT NULL,m.request_preparation_ciphertext IS NOT NULL,m.request_preparation_erased_by
 FROM identity.request_key_mappings m
 JOIN identity.commands c ON (c.tenant_id,c.purpose,c.command_id)=(m.tenant_id,m.route_id,m.command_id)
 WHERE m.tenant_id=$1 AND m.command_id=$2 AND m.actor_id=$3 AND m.route_id=$4
 AND m.actor_kind='user' AND m.method='POST'
 FOR UPDATE OF m FOR SHARE OF c`

const eraseUserAnonymizeMFARequestInputSQL = `UPDATE identity.request_key_mappings
 SET request_preparation_ciphertext=NULL,request_preparation_erased_by=$3
 WHERE tenant_id=$1 AND command_id=$2 AND route_id=$4
 AND request_preparation_ciphertext IS NOT NULL AND request_preparation_erased_by IS NULL`

// StageUserAnonymizeMFAUnclaimedInputRetirement permanently refuses and erases
// one keyed MFA request input that was resolved but never claimed for
// execution, keyed under the admitted user's own actor. A savepoint first
// arbitrates the global command-ID claim, as execution does before its root
// lock: an existing claim means the command can start or has started, which
// is a conflict, never an erasure. The retired claim and the erased input
// commit together or not at all; the command ID can never start afterwards.
// A command ID another owner already retired, such as an expired request key,
// keeps that refusal and has only its input erased; this needs
// UserAnonymizeMFARetiredRequestInputMigrationSource. Held rolls back the
// speculative claim. Retry an uncertain outer commit with the same scope and
// original. Install UserAnonymizeMFARequestInputMigrationSource first.
func StageUserAnonymizeMFAUnclaimedInputRetirement(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, route string, original identity.CommandID, selection UserAnonymizeConsumerSelection) (UserAnonymizeMFARequestInputResult, error) {
	var zero UserAnonymizeMFARequestInputResult
	invalid := identity.InvalidInputError{Field: "user_anonymize_mfa_unclaimed_input_retirement"}
	if ctx == nil || nilQueryDependency(tx) || selection.ID != anonymizeFactorOwner || !slices.Contains(userAnonymizeMFARequestInputRoutes, route) {
		return zero, invalid
	}
	if err := identity.CallerCause(ctx); err != nil {
		return zero, err
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return zero, invalid
	}
	shape := identity.User{TenantID: scope.TenantID, ID: scope.UserID, Status: identity.StatusActive, Version: 1}
	_, cascadeErr := identity.ParseCascadeID(string(scope.CascadeID))
	if _, err := identity.ParseCommandID(string(original)); err != nil || shape.Validate(scope.TenantID) != nil || cascadeErr != nil || scope.Generation == 0 ||
		selection.RetentionPolicyVersion == 0 || selection.Contract.Version == 0 || selection.Contract.Fingerprint == ([32]byte{}) {
		return zero, invalid
	}
	call, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	nested, err := tx.Begin(call)
	if err != nil || nilQueryDependency(nested) {
		return zero, readFailure(call, err)
	}
	closed := false
	defer func() {
		if !closed {
			// Cancellation must not leave the speculative refusal in the outer
			// transaction. Native rollback has a separate bounded cleanup budget.
			//glippy:ignore context/no-background -- bounded rollback must release the speculative claim after caller cancellation
			cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
			defer stop()
			_ = nested.Rollback(cleanup)
		}
	}()
	var marker []byte
	err = nested.QueryRow(call, mfaRetirementAdmissionKeySQL, string(scope.TenantID), string(scope.CascadeID),
		strconv.FormatUint(scope.Generation, 10), string(scope.UserID), strconv.FormatUint(selection.RetentionPolicyVersion, 10),
		selection.Contract.Version, selection.Contract.Fingerprint[:]).Scan(&marker)
	if errors.Is(err, pgx.ErrNoRows) && identity.CallerCause(call) == nil {
		return zero, identity.ConflictError{}
	}
	if err != nil || identity.CallerCause(call) != nil {
		return zero, readFailure(call, err)
	}
	key, _ := base64.RawURLEncoding.DecodeString(string(original))
	if len(marker) != 16 || bytes.Equal(marker, key) || bytes.Equal(marker, make([]byte, 16)) {
		return zero, identity.UnavailableError{}
	}
	inserted, err := nested.Exec(call, insertMFARetirementClaimSQL, key, marker)
	if err != nil || identity.CallerCause(call) != nil {
		return zero, readFailure(call, err)
	}
	var retired bool
	var retained []byte
	if err := nested.QueryRow(call, lockMFARetirementClaimSQL, key).Scan(&retired, &retained); err != nil || identity.CallerCause(call) != nil {
		return zero, readFailure(call, err)
	}
	// Another owner's earlier retirement (no MFA marker) also refuses the
	// command forever; only its input is left to erase.
	foreign := len(retained) == 0
	if !retired || !foreign && !bytes.Equal(retained, marker) {
		return zero, identity.ConflictError{}
	}
	admission, err := LockUserAnonymizeConsumerAdmission(call, nested, scope, selection)
	if err != nil {
		return zero, err
	}
	if admission.CommandID != identity.CommandID(base64.RawURLEncoding.EncodeToString(marker)) {
		return zero, identity.ConflictError{}
	}
	if admission.Held {
		if err := nested.Rollback(call); err != nil {
			return zero, readFailure(call, err)
		}
		closed = true
		return UserAnonymizeMFARequestInputResult{Status: UserAnonymizeMFARequestInputHeld}, nil
	}
	var present bool
	var erased []byte
	err = nested.QueryRow(call, lockMFARetirementMappingSQL, key, string(scope.TenantID), string(scope.UserID), route).Scan(&present, &erased)
	if errors.Is(err, pgx.ErrNoRows) && identity.CallerCause(call) == nil {
		return zero, identity.ConflictError{}
	}
	if err != nil || identity.CallerCause(call) != nil {
		return zero, readFailure(call, err)
	}
	if !present {
		// Retry of this cascade's own durable disposition: the input is gone.
		if !bytes.Equal(erased, marker) {
			return zero, identity.ConflictError{}
		}
	} else if inserted.RowsAffected() == 0 && !foreign {
		return zero, identity.ConflictError{}
	} else {
		if !present || len(erased) != 0 {
			return zero, identity.ConflictError{}
		}
		updated, err := nested.Exec(call, eraseMFARetirementInputSQL, key, marker, string(scope.TenantID), route)
		if err != nil || identity.CallerCause(call) != nil {
			return zero, readFailure(call, err)
		}
		if updated.RowsAffected() != 1 {
			return zero, identity.ConflictError{}
		}
	}
	if err := nested.Commit(call); err != nil {
		return zero, readFailure(call, err)
	}
	closed = true
	return UserAnonymizeMFARequestInputResult{Status: UserAnonymizeMFARequestInputStaged}, nil
}

const mfaRetirementAdmissionKeySQL = `SELECT a.command_key
 FROM identity.user_anonymize_cascades a JOIN identity.user_anonymize_consumers m USING(tenant_id,cascade_id,generation)
 WHERE a.tenant_id=$1 AND a.cascade_id=$2 AND a.generation=$3::text::numeric AND a.user_id=$4
 AND a.retention_policy_version=$5::text::numeric AND a.operation='identity.user.anonymize' AND a.state='pending'
 AND a.manifest_version='` + userAnonymizeConsumerManifestV1 + `' AND m.consumer_id='` + anonymizeFactorOwner + `'
 AND m.contract_version=$6 AND m.contract_fingerprint=$7`

const insertMFARetirementClaimSQL = `INSERT INTO identity.identity_command_id_claims
 (command_id,retired,mfa_preparation_retired_by) VALUES($1,true,$2) ON CONFLICT DO NOTHING`

const lockMFARetirementClaimSQL = `SELECT retired,COALESCE(mfa_preparation_retired_by,''::bytea)
 FROM identity.identity_command_id_claims WHERE command_id=$1 FOR UPDATE`

// The mapping's global unique command ID bounds the lookup; no command row
// may exist, or the key was claimed for execution.
const lockMFARetirementMappingSQL = `SELECT m.request_preparation_ciphertext IS NOT NULL,COALESCE(m.request_preparation_erased_by,''::bytea)
 FROM identity.request_key_mappings m
 WHERE m.command_id=$1 AND m.tenant_id=$2 AND m.actor_id=$3 AND m.route_id=$4
 AND m.actor_kind='user' AND m.method='POST' AND m.request_preparation_identity IS NOT NULL
 AND NOT EXISTS (SELECT 1 FROM identity.commands j WHERE (j.tenant_id,j.purpose,j.command_id)=(m.tenant_id,m.route_id,m.command_id))
 FOR UPDATE OF m`

const eraseMFARetirementInputSQL = `UPDATE identity.request_key_mappings
 SET request_preparation_ciphertext=NULL,request_preparation_erased_by=$2
 WHERE command_id=$1 AND tenant_id=$3 AND route_id=$4 AND actor_kind='user' AND method='POST'
 AND request_preparation_ciphertext IS NOT NULL AND request_preparation_erased_by IS NULL`
