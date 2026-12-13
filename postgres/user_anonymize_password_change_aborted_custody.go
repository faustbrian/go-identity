package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizePasswordChangeAbortedCustodyErasure is a provisional disposition
// of exact Password custody. It is not a consumer acknowledgement.
type UserAnonymizePasswordChangeAbortedCustodyErasure uint8

const (
	// UserAnonymizePasswordChangeAbortedCustodyErasureStaged stages paired
	// erasure or verifies the same already-committed disposition.
	UserAnonymizePasswordChangeAbortedCustodyErasureStaged UserAnonymizePasswordChangeAbortedCustodyErasure = iota + 1
	// UserAnonymizePasswordChangeAbortedCustodyErasureOther proves the native
	// input belongs to a different subject, without returning that subject.
	UserAnonymizePasswordChangeAbortedCustodyErasureOther
	// UserAnonymizePasswordChangeAbortedCustodyErasureHeld reports a current
	// hold and leaves original custody untouched.
	UserAnonymizePasswordChangeAbortedCustodyErasureHeld
)

// Format withholds original custody disposition in diagnostics.
func (UserAnonymizePasswordChangeAbortedCustodyErasure) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.UserAnonymizePasswordChangeAbortedCustodyErasure(redacted)"))
}

// The original terminal transaction staged the required failure audit before
// writing this canonical receipt. Reuse its historical declaration/receipt
// validation; erasure neither remints an audit nor reopens execution authority.
func (c *Coordinator) passwordChangeAbortedCustodyBinding(observed commandObservation, tenant identity.TenantID, original identity.CommandID) (identity.CommandBinding, error) {
	invalid := identity.UnavailableError{}
	if c == nil || observed.retired || observed.tenant != string(tenant) || observed.purpose != passwordChangeOutputPurpose ||
		observed.state == nil || *observed.state != "aborted" || observed.class == nil || *observed.class != "dependency-failure" ||
		observed.plan != nil || observed.preparationProfile == nil || *observed.preparationProfile != 4 ||
		observed.fingerprintKeyVersion < 1 || observed.fingerprintKeyVersion > math.MaxUint32 {
		return identity.CommandBinding{}, invalid
	}
	if key, retained := c.keys.retained[uint32(observed.fingerprintKeyVersion)]; !retained || key == ([32]byte{}) {
		return identity.CommandBinding{}, invalid
	}
	binding, feature, err := decodeObservedScope(observed.scope)
	if err != nil || feature == nil || *feature != passwordChangeInputRegistration.Operation || binding.CommandID != original || binding.TenantID != tenant {
		return identity.CommandBinding{}, invalid
	}
	query := identity.RecoveryQuery{CommandID: original, TenantID: tenant, UserID: binding.UserID, ActorID: binding.ActorID,
		ActorKind: binding.ActorKind, OperationID: binding.OperationID, RecordID: binding.RecordID}
	receipt, receiptErr := commandReceipt(query, observed, nil)
	if !errors.As(receiptErr, new(identity.UnavailableError)) || receipt.Outcome != identity.CommitOutcomeNotCommitted ||
		receipt.Binding != binding || receipt.Feature == nil || receipt.Feature.Operation != *feature {
		return identity.CommandBinding{}, invalid
	}
	return binding, nil
}

// StageUserAnonymizePasswordChangeAbortedCustodyErasure stages paired input and
// output erasure after the exact native, unattached password change has
// settled as an audited noncommit. Install both aborted-custody migration
// phases and use the registered original Password input owner.
//
// Call first in a finite primary transaction, with no locks held from a
// prior lookup. Use that transaction serially and commit only on Staged;
// otherwise roll back. After uncertain commit, retry with identical scope
// and original. Held and Other leave no changes. This operation never
// changes the terminal receipt, opens generated output, or acknowledges
// account anonymization.
func (c *Coordinator) StageUserAnonymizePasswordChangeAbortedCustodyErasure(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, selection UserAnonymizeConsumerSelection, original identity.CommandID, owner RequestKeyPreparationContributor) (UserAnonymizePasswordChangeAbortedCustodyErasure, error) {
	invalid := identity.InvalidInputError{Field: "user_anonymize_password_change_aborted_custody"}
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
	if shape.Validate(scope.TenantID) != nil || cascadeErr != nil || originalErr != nil || scope.Generation == 0 ||
		selection.ID != passwordOutputConsumer || selection.RetentionPolicyVersion == 0 || selection.Contract.Version == 0 || selection.Contract.Fingerprint == ([32]byte{}) {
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
			cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
			defer stop()
			_ = nested.Rollback(cleanup)
		}
	}()
	key, _ := base64.RawURLEncoding.Strict().DecodeString(string(original))
	var observed commandObservation
	err = nested.QueryRow(call, lockPasswordChangeAbortedCustodyClaimSQL, key).Scan(&observed.tenant, &observed.purpose, &observed.scope,
		&observed.retired, &observed.fingerprint, &observed.fingerprintKeyVersion)
	if errors.Is(err, pgx.ErrNoRows) && call.Err() == nil {
		return 0, identity.ConflictError{}
	}
	if err != nil || call.Err() != nil {
		return 0, readFailure(call, err)
	}
	if observed.retired || observed.tenant != string(scope.TenantID) || observed.purpose != passwordChangeOutputPurpose {
		return 0, identity.ConflictError{}
	}
	admission, err := LockUserAnonymizeConsumerAdmission(call, nested, scope, selection)
	if err != nil {
		return 0, err
	}
	finishInert := func(disposition UserAnonymizePasswordChangeAbortedCustodyErasure) (UserAnonymizePasswordChangeAbortedCustodyErasure, error) {
		if err := nested.Rollback(call); err != nil {
			return 0, readFailure(call, err)
		}
		closed = true
		return disposition, nil
	}
	if admission.Held {
		return finishInert(UserAnonymizePasswordChangeAbortedCustodyErasureHeld)
	}
	matcher, native := owner.(passwordChangeUnclaimedInputSubjectMatcher)
	if c == nil || c.requestKeys == nil || !validRequestKeyConfig(*c.requestKeys) || !native || nilQueryDependency(matcher) {
		return 0, invalid
	}
	if err := requirePasswordChangeAbortedCustodyStorage(call, nested); err != nil {
		return 0, err
	}
	var resultVersion *int32
	var started, provenance, erasedCascade, erasedGeneration *string
	var outputPresent, terminalPresent, noReplacement bool
	err = nested.QueryRow(call, lockPasswordChangeAbortedCustodyJournalSQL, key, string(scope.TenantID)).Scan(
		&observed.state, &observed.until, &observed.now, &resultVersion, &observed.class, &observed.result, &observed.plan,
		&observed.preparationProfile, &observed.declaration, &started, &provenance, &outputPresent, &erasedCascade, &erasedGeneration, &terminalPresent, &noReplacement)
	observed.resultVersion = resultVersion
	if errors.Is(err, pgx.ErrNoRows) && call.Err() == nil {
		return 0, identity.ConflictError{}
	}
	if err != nil || call.Err() != nil {
		return 0, readFailure(call, err)
	}
	binding, err := c.passwordChangeAbortedCustodyBinding(observed, scope.TenantID, original)
	if err != nil || !terminalPresent || !noReplacement || started == nil {
		return 0, identity.UnavailableError{}
	}
	startedGeneration, parseErr := strconv.ParseUint(*started, 10, 64)
	if parseErr != nil || startedGeneration == 0 {
		return 0, identity.UnavailableError{}
	}
	generation := strconv.FormatUint(scope.Generation, 10)
	fresh := erasedCascade == nil && erasedGeneration == nil
	if fresh {
		if !outputPresent || provenance == nil || *provenance != *started {
			return 0, identity.ConflictError{}
		}
	} else if outputPresent || provenance != nil || erasedCascade == nil || *erasedCascade != string(scope.CascadeID) || erasedGeneration == nil || *erasedGeneration != generation {
		return 0, identity.ConflictError{}
	}
	marker, _ := base64.RawURLEncoding.Strict().DecodeString(string(admission.CommandID))
	if len(marker) != 16 || bytes.Equal(marker, key) {
		return 0, identity.ConflictError{}
	}
	var actor string
	var safe, digest, prepared, namespace, input, erased []byte
	var version int64
	var inputPresent bool
	err = nested.QueryRow(call, lockPasswordChangeAbortedCustodyMappingSQL, key, string(scope.TenantID), c.requestKeys.Namespace, fresh).
		Scan(&actor, &safe, &digest, &version, &prepared, &namespace, &input, &inputPresent, &erased)
	defer clear(input)
	if errors.Is(err, pgx.ErrNoRows) && call.Err() == nil {
		return 0, identity.ConflictError{}
	}
	if err != nil || call.Err() != nil {
		return 0, readFailure(call, err)
	}
	inputBinding, err := c.passwordChangeRetirementBinding(scope.TenantID, original, owner, actor, safe, digest, version, prepared, namespace)
	if err != nil || actor != string(binding.UserID) {
		return 0, identity.UnavailableError{}
	}
	if !fresh {
		if inputPresent || len(input) != 0 || !bytes.Equal(erased, marker) || binding.UserID != scope.UserID {
			return 0, identity.ConflictError{}
		}
	} else {
		if !inputPresent || len(erased) != 0 || len(input) < 1 || len(input) > maximumPreparationCiphertext {
			return 0, identity.ConflictError{}
		}
		matched, err := matchPasswordChangeRetirementSubject(call, matcher, inputBinding, input, scope.UserID)
		if err != nil {
			return 0, err
		}
		if !matched {
			return finishInert(UserAnonymizePasswordChangeAbortedCustodyErasureOther)
		}
		if binding.UserID != scope.UserID {
			return 0, identity.UnavailableError{}
		}
		for _, update := range []struct {
			sql  string
			args []any
		}{
			{erasePasswordChangeAbortedCustodyOutputSQL, []any{key, string(scope.TenantID), string(scope.CascadeID), generation}},
			{erasePasswordChangeRetirementInputSQL, []any{key, marker, string(scope.TenantID)}},
		} {
			tag, err := nested.Exec(call, update.sql, update.args...)
			if err != nil || call.Err() != nil {
				return 0, readFailure(call, err)
			}
			if tag.RowsAffected() != 1 {
				return 0, identity.ConflictError{}
			}
		}
	}
	if err := call.Err(); err != nil {
		return 0, readFailure(call, err)
	}
	if err := nested.Commit(call); err != nil {
		return 0, readFailure(call, err)
	}
	closed = true
	return UserAnonymizePasswordChangeAbortedCustodyErasureStaged, nil
}

const lockPasswordChangeAbortedCustodyClaimSQL = `SELECT coalesce(tenant_id::text,''),coalesce(purpose,''),
 CASE WHEN octet_length(safe_fields)<=65536 THEN safe_fields END,retired,fingerprint,coalesce(fingerprint_key_version,0)
 FROM identity.identity_command_id_claims WHERE command_id=$1 FOR UPDATE`

// Exact global original and tenant/purpose PKs bound all journal/mapping reads.
// No generated output is projected, including before its first disposition.
const lockPasswordChangeAbortedCustodyJournalSQL = `SELECT j.state,j.lease_until,clock_timestamp(),j.result_version,j.terminal_class,
 CASE WHEN octet_length(j.result)<=8388608 THEN j.result END,j.command_plan,j.preparation_profile,
 CASE WHEN octet_length(j.preparation_declaration)<=65536 THEN j.preparation_declaration END,
 j.preparation_started_generation::text,j.preparation_ciphertext_generation::text,j.preparation_ciphertext IS NOT NULL,
 j.password_change_output_erased_cascade_id,j.password_change_output_erased_generation::text,j.terminal_at IS NOT NULL,
 NOT EXISTS (SELECT 1 FROM identity_password.replacements r WHERE r.tenant_id=j.tenant_id AND r.command_id=j.command_id)
 FROM identity.commands j WHERE j.command_id=$1 AND j.tenant_id=$2 AND j.purpose='` + passwordChangeOutputPurpose + `' FOR UPDATE OF j`

const lockPasswordChangeAbortedCustodyMappingSQL = `SELECT m.actor_id,m.safe_fields,
 m.fingerprint,m.fingerprint_key_version,m.request_preparation_identity,n.key_identity,
 CASE WHEN $4::boolean AND octet_length(m.request_preparation_ciphertext) BETWEEN 1 AND 1048576 THEN m.request_preparation_ciphertext END,
 m.request_preparation_ciphertext IS NOT NULL,m.request_preparation_erased_by
 FROM identity.request_key_mappings m JOIN identity.request_key_namespaces n USING(namespace)
 WHERE m.command_id=$1 AND m.tenant_id=$2 AND m.namespace=$3
 AND m.actor_kind='user' AND m.method='POST' AND m.route_id='` + passwordChangeOutputPurpose + `'
 FOR UPDATE OF m FOR SHARE OF n`

const erasePasswordChangeAbortedCustodyOutputSQL = `UPDATE identity.commands SET preparation_ciphertext=NULL,preparation_ciphertext_generation=NULL,
 password_change_output_erased_cascade_id=$3,password_change_output_erased_generation=$4::text::numeric
 WHERE command_id=$1 AND tenant_id=$2 AND purpose='` + passwordChangeOutputPurpose + `'
 AND state='aborted' AND terminal_class='dependency-failure' AND command_plan IS NULL AND preparation_profile=4
 AND preparation_ciphertext IS NOT NULL AND password_change_output_erased_cascade_id IS NULL`
