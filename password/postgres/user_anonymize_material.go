package passwordpostgres

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	password "github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizeMaterialSelection pins trusted worker configuration to the
// original identity/password consumer contract and retention policy revision.
// No event or public request may choose these values or another consumer.
type UserAnonymizeMaterialSelection struct {
	Contract               kernel.StatusConsumerContract
	RetentionPolicyVersion uint64
}

// UserAnonymizeMaterialStatus describes provisional current-verifier work,
// never a durable acknowledgement or completed anonymization. Zero is unknown.
type UserAnonymizeMaterialStatus uint8

const (
	// UserAnonymizeMaterialStaged means the exact row is erased in this
	// transaction, either by this call or an exact committed/transactional retry.
	UserAnonymizeMaterialStaged UserAnonymizeMaterialStatus = iota + 1
	// UserAnonymizeMaterialAbsent means admitted, unheld work found no row.
	UserAnonymizeMaterialAbsent
	// UserAnonymizeMaterialHeld means the current locked hold deferred all
	// material inspection and erasure. It is not a consumer completion.
	UserAnonymizeMaterialHeld
)

// UserAnonymizeMaterialResult retains only structural identity for staged work.
// The caller must commit its native transaction before relying on any result;
// an uncertain commit requires an exact retry. History, prepared input, signed
// records, consumer acknowledgement and account terminalization are untouched.
type UserAnonymizeMaterialResult struct {
	Status       UserAnonymizeMaterialStatus
	CredentialID identity.CredentialID
	Version      uint64
}

// Format keeps pseudonymous credential identifiers out of diagnostics.
func (UserAnonymizeMaterialResult) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passwordpostgres.UserAnonymizeMaterialResult(redacted)")
}

// StageUserAnonymizeMaterialErasure borrows a caller-owned finite primary
// transaction, serially locks the exact admitted generation and current hold,
// then erases at most one current verifier. It never begins or commits work.
// Every error returns zero and requires rollback of the borrowing transaction.
// A held result stages nothing. On success retain the admission locks until the
// caller's commit/rollback; do not treat a staged result as an acknowledgement.
// Install all UserAnonymizeMaterialMigrationSource phases before enabling this
// writer. Active authentication remains usable without the optional migration.
func (r *Repository) StageUserAnonymizeMaterialErasure(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, selection UserAnonymizeMaterialSelection) (UserAnonymizeMaterialResult, error) {
	var zero UserAnonymizeMaterialResult
	if ctx == nil || !r.configuredWriter() {
		return zero, password.ErrPasswordWork
	}
	if _, finite := ctx.Deadline(); !finite {
		return zero, password.ErrPasswordWork
	}
	bounded, cancel := context.WithTimeout(ctx, r.maximumDuration)
	defer cancel()
	if err := bounded.Err(); err != nil {
		return zero, err
	}
	admission, err := kernel.LockUserAnonymizeConsumerAdmission(bounded, tx, scope, kernel.UserAnonymizeConsumerSelection{
		ID: "identity/password", Contract: selection.Contract, RetentionPolicyVersion: selection.RetentionPolicyVersion,
	})
	if err != nil {
		return zero, err
	}
	if err := bounded.Err(); err != nil {
		return zero, err
	}
	if admission.Held {
		return UserAnonymizeMaterialResult{Status: UserAnonymizeMaterialHeld}, nil
	}
	var id, version, referenceVersion, owner string
	var kind int16
	var erased bool
	var cascade, generation, retention *string
	var contractVersion *uint32
	var fingerprint []byte
	err = tx.QueryRow(bounded, lockUserAnonymizeMaterialSQL, string(scope.TenantID), string(scope.UserID)).Scan(
		&id, &version, &referenceVersion, &kind, &owner, &erased, &cascade, &generation, &contractVersion, &fingerprint, &retention,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		if err := bounded.Err(); err != nil {
			return zero, err
		}
		return UserAnonymizeMaterialResult{Status: UserAnonymizeMaterialAbsent}, nil
	}
	if err != nil {
		return zero, readerFailure(bounded)
	}
	current, err := canonicalVersion(version)
	ref := identity.CredentialRef{ID: identity.CredentialID(id), TenantID: scope.TenantID, UserID: scope.UserID,
		Kind: identity.CredentialKind(kind), Owner: owner, Version: current}
	if err != nil || version != referenceVersion || kind != int16(identity.CredentialPassword) || ref.Owner != "identity/password" ||
		(identity.CredentialAuthorityQuery{TenantID: scope.TenantID, UserID: scope.UserID, CredentialID: ref.ID}).Validate() != nil {
		return zero, password.ErrPasswordWork
	}
	result := UserAnonymizeMaterialResult{Status: UserAnonymizeMaterialStaged, CredentialID: ref.ID, Version: current}
	if erased {
		if cascade == nil || *cascade != string(scope.CascadeID) || generation == nil || *generation != strconv.FormatUint(scope.Generation, 10) ||
			contractVersion == nil || *contractVersion != selection.Contract.Version || !bytes.Equal(fingerprint, selection.Contract.Fingerprint[:]) ||
			retention == nil || *retention != strconv.FormatUint(selection.RetentionPolicyVersion, 10) {
			return zero, identity.ConflictError{}
		}
		if err := bounded.Err(); err != nil {
			return zero, err
		}
		return result, nil
	}
	if cascade != nil || generation != nil || contractVersion != nil || fingerprint != nil || retention != nil {
		return zero, password.ErrPasswordWork
	}
	tag, err := tx.Exec(bounded, eraseUserAnonymizeMaterialSQL, string(scope.TenantID), string(scope.UserID), id, version,
		string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10), selection.Contract.Version, selection.Contract.Fingerprint[:],
		strconv.FormatUint(selection.RetentionPolicyVersion, 10))
	if err != nil {
		return zero, readerFailure(bounded)
	}
	if tag.RowsAffected() != 1 {
		return zero, identity.ConflictError{}
	}
	if err := bounded.Err(); err != nil {
		return zero, err
	}
	return result, nil
}

// The primary key is exactly (tenant_id,user_id), so no scan or progress table
// is needed. Never transfer the verifier into erasure work or its diagnostics.
const lockUserAnonymizeMaterialSQL = `SELECT p.credential_id,p.version::text,c.version::text,c.kind,c.owner,
 p.encoded_hash IS NULL,p.erased_cascade_id,p.erased_generation::text,p.erased_contract_version,
 p.erased_contract_fingerprint,p.erased_retention_policy_version::text
 FROM identity_password.credentials p
 JOIN identity.credential_references c USING(tenant_id,user_id,credential_id)
 WHERE p.tenant_id=$1 AND p.user_id=$2 FOR UPDATE OF p`

const eraseUserAnonymizeMaterialSQL = `UPDATE identity_password.credentials
 SET encoded_hash=NULL,erased_cascade_id=$5,erased_generation=$6::text::numeric,
 erased_contract_version=$7,erased_contract_fingerprint=$8,erased_retention_policy_version=$9::text::numeric,
 updated_at=GREATEST(updated_at,clock_timestamp())
 WHERE tenant_id=$1 AND user_id=$2 AND credential_id=$3 AND version=$4::text::numeric
 AND encoded_hash IS NOT NULL AND erased_cascade_id IS NULL`
