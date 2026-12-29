package mfapostgres

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"slices"
	"strconv"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizeSecurityKeyVerificationPage selects 1..64 retained native
// security-key step-up proof rows. Start with an empty AfterProofID, then retain NextProofID only after
// commit. Cursors are trusted dispatch state, not evidence of earlier cleanup.
type UserAnonymizeSecurityKeyVerificationPage struct {
	AfterProofID string
	Limit        uint16
}

// Format keeps personal cursors out of diagnostics.
func (UserAnonymizeSecurityKeyVerificationPage) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.UserAnonymizeSecurityKeyVerificationPage(redacted)"))
}

// UserAnonymizeSecurityKeyVerificationPageResult describes provisional local effects.
// Held has no cursor or effects. More=false ends only this proof traversal,
// never whole-MFA cleanup. Erased counts absent signed records, not deleted
// issuance/use rows; already absent material is unchanged.
type UserAnonymizeSecurityKeyVerificationPageResult struct {
	Held, More       bool
	Examined, Erased uint16
	NextProofID      string
}

// Format keeps retained proof identity and page state out of diagnostics.
func (UserAnonymizeSecurityKeyVerificationPageResult) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.UserAnonymizeSecurityKeyVerificationPageResult(redacted)"))
}

// EraseUserAnonymizeSecurityKeyVerificationPage borrows the caller's primary
// transaction. Exact original committed anonymization admission, frozen
// identity/mfa contract and retention revision, and current legal hold are
// locked before reading any proof material. A hold leaves material untouched.
// The service's frozen original verification keys authenticate every present
// signed record against its native tuple before any erasure. Contradictions or
// missing original committed journal authority fail closed.
//
// SecurityKeyStepUpMigrationSource installs the erasable storage and its
// guard. Erasure requires already-committed original journal custody;
// terminal recovery reads that receipt, not pending verification evidence.
// The caller supplies a finite context, owns commit/rollback and retention
// policy, and must roll back every error. Only record becomes NULL; issuance,
// use markers, audit, command and referencing histories remain unchanged.
// The native subject/proof index bounds keyset work. No proof, acknowledgement,
// session, continuation erasure or whole-MFA completion is granted.
func (s *SecurityKeyActiveStepUpService) EraseUserAnonymizeSecurityKeyVerificationPage(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, selection kernel.UserAnonymizeConsumerSelection, page UserAnonymizeSecurityKeyVerificationPage) (UserAnonymizeSecurityKeyVerificationPageResult, error) {
	if s == nil || s.state == nil {
		return UserAnonymizeSecurityKeyVerificationPageResult{}, identity.InvalidInputError{Field: "user_anonymize_security_key_verification_page"}
	}
	return eraseAdmittedUserAnonymizeSecurityKeyVerificationPage(ctx, tx, scope, selection, page, s.state.config.VerificationKeys)
}

// SecurityKeyStepUpProofEraser erases retained security-key step-up proofs
// for user anonymization without a composed SecurityKeyActiveStepUpService:
// a host that deselected the step-up but retains its proof storage still
// erases every proof its users hold. It holds only the step-up's public
// verification keys, which authenticate each signed record before erasure.
type SecurityKeyStepUpProofEraser struct {
	keys map[string]ed25519.PublicKey
}

// NewSecurityKeyStepUpProofEraser takes the verification keys the step-up
// signed its proofs under: 1..32 entries, each a valid key ID with an
// Ed25519 public key. Keep every key that signed a retained proof; a proof
// whose key is missing fails erasure closed.
func NewSecurityKeyStepUpProofEraser(keys map[string]ed25519.PublicKey) (*SecurityKeyStepUpProofEraser, error) {
	if len(keys) < 1 || len(keys) > 32 {
		return nil, invalidAuthority()
	}
	owned := make(map[string]ed25519.PublicKey, len(keys))
	for id, key := range keys {
		if !factorEvidenceKeyID(id) || len(key) != ed25519.PublicKeySize {
			return nil, invalidAuthority()
		}
		owned[id] = slices.Clone(key)
	}
	return &SecurityKeyStepUpProofEraser{keys: owned}, nil
}

// EraseUserAnonymizeSecurityKeyVerificationPage has the contract of
// SecurityKeyActiveStepUpService.EraseUserAnonymizeSecurityKeyVerificationPage,
// authenticating records with the eraser's verification keys.
func (e *SecurityKeyStepUpProofEraser) EraseUserAnonymizeSecurityKeyVerificationPage(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, selection kernel.UserAnonymizeConsumerSelection, page UserAnonymizeSecurityKeyVerificationPage) (UserAnonymizeSecurityKeyVerificationPageResult, error) {
	if e == nil || len(e.keys) == 0 {
		return UserAnonymizeSecurityKeyVerificationPageResult{}, identity.InvalidInputError{Field: "user_anonymize_security_key_verification_page"}
	}
	return eraseAdmittedUserAnonymizeSecurityKeyVerificationPage(ctx, tx, scope, selection, page, e.keys)
}

func eraseAdmittedUserAnonymizeSecurityKeyVerificationPage(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, selection kernel.UserAnonymizeConsumerSelection, page UserAnonymizeSecurityKeyVerificationPage, keys map[string]ed25519.PublicKey) (UserAnonymizeSecurityKeyVerificationPageResult, error) {
	var zero UserAnonymizeSecurityKeyVerificationPageResult
	if ctx == nil || selection.ID != "identity/mfa" || page.Limit < 1 || page.Limit > 64 {
		return zero, identity.InvalidInputError{Field: "user_anonymize_security_key_verification_page"}
	}
	if page.AfterProofID != "" {
		if _, err := identity.ParseCommandID(page.AfterProofID); err != nil {
			return zero, identity.InvalidInputError{Field: "user_anonymize_security_key_verification_page"}
		}
	}
	admission, err := kernel.LockUserAnonymizeConsumerAdmission(ctx, tx, scope, selection)
	if err != nil {
		return zero, err
	}
	if admission.Held {
		return UserAnonymizeSecurityKeyVerificationPageResult{Held: true}, nil
	}
	return eraseUserAnonymizeSecurityKeyVerificationPage(ctx, tx, scope, page, keys)
}

func eraseUserAnonymizeSecurityKeyVerificationPage(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, page UserAnonymizeSecurityKeyVerificationPage, keys map[string]ed25519.PublicKey) (UserAnonymizeSecurityKeyVerificationPageResult, error) {
	var zero UserAnonymizeSecurityKeyVerificationPageResult
	rows, err := tx.Query(ctx, userAnonymizeSecurityKeyVerificationPageSQL, string(scope.TenantID), string(scope.UserID), page.AfterProofID, int32(page.Limit)+1)
	if err != nil {
		return zero, err
	}
	selected, err := readUserAnonymizeSecurityKeyVerifications(rows, scope, page, keys)
	if err != nil {
		return zero, err
	}
	result := UserAnonymizeSecurityKeyVerificationPageResult{More: len(selected) > int(page.Limit)}
	if result.More {
		selected = selected[:page.Limit]
	}
	for _, proof := range selected {
		if !proof.material {
			continue
		}
		tag, err := tx.Exec(ctx, userAnonymizeSecurityKeyVerificationEraseSQL, string(scope.TenantID), string(scope.UserID), proof.id)
		if err != nil {
			return zero, err
		}
		if tag.RowsAffected() != 1 {
			return zero, identity.ConflictError{}
		}
		result.Erased++
	}
	if err := identity.CallerCause(ctx); err != nil {
		return zero, err
	}
	result.Examined = uint16(len(selected))
	if len(selected) != 0 {
		result.NextProofID = selected[len(selected)-1].id
	}
	return result, nil
}

type userAnonymizeSecurityKeyVerificationRow struct {
	id       string
	material bool
}

func readUserAnonymizeSecurityKeyVerifications(rows pgx.Rows, scope kernel.UserAnonymizeCascadeScope, page UserAnonymizeSecurityKeyVerificationPage, keys map[string]ed25519.PublicKey) ([]userAnonymizeSecurityKeyVerificationRow, error) {
	defer rows.Close()
	selected := make([]userAnonymizeSecurityKeyVerificationRow, 0, int(page.Limit)+1)
	previous := page.AfterProofID
	for rows.Next() {
		var id, factor, enrollment, authority string
		var wire []byte
		var disposed, committed bool
		if err := rows.Scan(&id, &factor, &enrollment, &authority, &disposed, &wire, &committed); err != nil {
			clear(wire)
			return nil, err
		}
		_, idErr := identity.ParseCommandID(id)
		err := validateRetainedSecurityKeyVerification(id, string(scope.TenantID), string(scope.UserID), factor, enrollment, authority, disposed, wire, keys)
		clear(wire)
		if idErr != nil || id <= previous || !committed || err != nil || len(selected) == int(page.Limit)+1 {
			return nil, identity.UnavailableError{}
		}
		selected = append(selected, userAnonymizeSecurityKeyVerificationRow{id: id, material: !disposed})
		previous = id
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return selected, nil
}

// A disposed tuple is retained original storage, never fresh authentication.
// The schema guard permits absence only by stripping one existing original and
// makes that complete row immutable. Present originals still require signature
// verification; corrupt material must never turn into a recovery tombstone.
func validateRetainedSecurityKeyVerification(id, tenant, user, factor, enrollment, authority string, disposed bool, wire []byte, keys map[string]ed25519.PublicKey) error {
	_, factorErr := identity.ParseCommandID(factor)
	enrollmentVersion, enrollmentErr := strconv.ParseUint(enrollment, 10, 64)
	authorityVersion, authorityErr := strconv.ParseUint(authority, 10, 64)
	if factorErr != nil || enrollmentErr != nil || authorityErr != nil || enrollmentVersion == 0 || authorityVersion == 0 ||
		strconv.FormatUint(enrollmentVersion, 10) != enrollment || strconv.FormatUint(authorityVersion, 10) != authority {
		return identity.UnavailableError{}
	}
	if disposed {
		if wire != nil {
			return identity.UnavailableError{}
		}
		return nil
	}
	r, err := decodeSecurityKeyFactorVerificationRecord(auth.ProofID(id), tenant, user, wire)
	if err != nil || r.Original.CredentialID != factor || r.Original.CredentialVersion != enrollmentVersion || r.FactorAuthorityVersion != authorityVersion {
		return identity.UnavailableError{}
	}
	frame, err := r.Original.SigningBytes()
	if err != nil {
		return identity.UnavailableError{}
	}
	defer clear(frame)
	key := keys[r.Original.KeyID]
	if len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, frame, r.Original.Signature) {
		return identity.UnavailableError{}
	}
	return nil
}

// Full-key lower and subject-prefix upper bounds preserve the complete native
// index order, including for dense subjects among unrelated tenant history.
// Materialize the bounded locked page before the LATERAL LIMIT 1 journal check.
// A scalar EXISTS permits a hashed full-journal subplan on sparse subjects;
// these two bounds keep normal planner work tied to selected originals instead.
// Malformed/pending rows remain visible so validation cannot skip history.
const userAnonymizeSecurityKeyVerificationPageSQL = `WITH selected AS MATERIALIZED (
 SELECT v.* FROM identity_mfa.security_key_factor_verifications v
 WHERE v.tenant_id=$1 AND v.user_id=$2
 AND (v.tenant_id,v.user_id,v.proof_id)>($1::text COLLATE "C",$2::text COLLATE "C",$3::text COLLATE "C")
 AND (v.tenant_id,v.user_id)<=($1::text COLLATE "C",$2::text COLLATE "C")
 ORDER BY v.tenant_id,v.user_id,v.proof_id LIMIT $4::integer FOR UPDATE OF v
)
 SELECT v.proof_id,v.factor_id,v.enrollment_version::text,v.factor_authority_version::text,
 v.record IS NULL,CASE WHEN octet_length(v.record) BETWEEN 1 AND 32768 THEN v.record END,
 COALESCE(original.committed,false)
 FROM selected v LEFT JOIN LATERAL (
 SELECT true committed FROM identity.commands j
 JOIN identity.identity_command_id_claims c ON (c.tenant_id,c.purpose,c.command_id)=(j.tenant_id,j.purpose,j.command_id)
 WHERE (j.tenant_id,j.purpose,j.command_id)=(v.tenant_id,v.purpose,v.command_id)
 AND j.state='committed' AND NOT c.retired LIMIT 1
 ) original ON true
 ORDER BY v.tenant_id,v.user_id,v.proof_id`

const userAnonymizeSecurityKeyVerificationEraseSQL = `UPDATE identity_mfa.security_key_factor_verifications SET record=NULL
 WHERE tenant_id=$1 AND user_id=$2 AND proof_id=$3 AND record IS NOT NULL`
