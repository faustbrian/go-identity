package mfapostgres

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizeContinuationScopePage selects at most 64 retained scopes.
// Start with an empty After and advance from NextAfter only after commit.
// A cursor is trusted dispatch state, not evidence of earlier cleanup.
type UserAnonymizeContinuationScopePage struct {
	After mfa.ContinuationID
	Limit uint16
}

func (UserAnonymizeContinuationScopePage) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "mfapostgres.UserAnonymizeContinuationScopePage(redacted)")
}

// UserAnonymizeContinuationScopePageResult is provisional until the caller
// commits. Held has no progress. More=false ends only this scope traversal.
type UserAnonymizeContinuationScopePageResult struct {
	NextAfter  mfa.ContinuationID
	Held, More bool
	Erased     uint16
}

func (UserAnonymizeContinuationScopePageResult) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "mfapostgres.UserAnonymizeContinuationScopePageResult(redacted)")
}

// EraseUserAnonymizeContinuationScopePage borrows a primary transaction. It
// validates the frozen MFA consumer admission and current hold before reading
// any scope. Only canonical scoped records with exact committed original
// custody may be erased; a contradictory record fails the page. Immutable
// lineage, attempt/send/use history and terminal outcomes are preserved.
//
// Install both optional migrations and compatible history readers first. The
// caller supplies a finite context, owns commit/rollback, and must roll back
// on any error. Retrying an uncertain commit from the last confirmed cursor
// resumes at retained material. This grants no authority or acknowledgement.
func EraseUserAnonymizeContinuationScopePage(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, selection kernel.UserAnonymizeConsumerSelection, page UserAnonymizeContinuationScopePage) (UserAnonymizeContinuationScopePageResult, error) {
	var zero UserAnonymizeContinuationScopePageResult
	invalid := identity.InvalidInputError{Field: "user_anonymize_continuation_scope_page"}
	if ctx == nil || selection.ID != "identity/mfa" || page.Limit < 1 || page.Limit > 64 {
		return zero, invalid
	}
	if _, ok := ctx.Deadline(); !ok {
		return zero, invalid
	}
	if page.After != "" {
		if _, err := identity.ParseCommandID(string(page.After)); err != nil {
			return zero, invalid
		}
	}
	bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	admission, err := kernel.LockUserAnonymizeConsumerAdmission(bounded, tx, scope, selection)
	if err != nil {
		return zero, err
	}
	if admission.Held {
		return UserAnonymizeContinuationScopePageResult{Held: true}, nil
	}
	return eraseUserAnonymizeContinuationScopes(bounded, tx, scope, page)
}

func eraseUserAnonymizeContinuationScopes(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, page UserAnonymizeContinuationScopePage) (UserAnonymizeContinuationScopePageResult, error) {
	var zero UserAnonymizeContinuationScopePageResult
	var indexReady bool
	err := tx.QueryRow(ctx, continuationScopeErasureReadySQL).Scan(&indexReady)
	if err != nil {
		return zero, err
	}
	if !indexReady {
		return zero, identity.UnavailableError{}
	}
	rows, err := tx.Query(ctx, continuationScopeErasurePageSQL, string(scope.TenantID), string(scope.UserID), string(page.After), int32(page.Limit)+1)
	if err != nil {
		return zero, err
	}
	selected, err := readContinuationScopesForErasure(rows, scope, page)
	if err != nil {
		return zero, err
	}
	result := UserAnonymizeContinuationScopePageResult{More: len(selected) > int(page.Limit)}
	if result.More {
		selected = selected[:page.Limit]
	}
	generation := strconv.FormatUint(scope.Generation, 10)
	for _, row := range selected {
		var digest []byte
		if row.primaryWitness != ([32]byte{}) {
			digest = row.primaryWitness[:]
		}
		tag, err := tx.Exec(ctx, continuationScopeErasureUpdateSQL,
			string(scope.TenantID), string(scope.UserID), string(row.id), string(scope.CascadeID), generation, digest)
		if err != nil {
			return zero, err
		}
		if tag.RowsAffected() != 1 {
			return zero, identity.ConflictError{}
		}
		result.Erased++
		result.NextAfter = row.id
	}
	if err := identity.CallerCause(ctx); err != nil {
		return zero, err
	}
	return result, nil
}

type continuationScopeErasureRow struct {
	id             mfa.ContinuationID
	primaryWitness [32]byte
}

func readContinuationScopesForErasure(rows pgx.Rows, scope kernel.UserAnonymizeCascadeScope, page UserAnonymizeContinuationScopePage) ([]continuationScopeErasureRow, error) {
	defer rows.Close()
	selected := make([]continuationScopeErasureRow, 0, int(page.Limit)+1)
	after := string(page.After)
	for rows.Next() {
		var id, source, purpose string
		var parent, digest, wire []byte
		var maximum int32
		var issued, expires time.Time
		var committed bool
		if err := rows.Scan(&id, &source, &purpose, &parent, &digest, &wire, &maximum, &issued, &expires, &committed); err != nil {
			clear(wire)
			return nil, err
		}
		primary, err := validateContinuationScopeForErasure(scope, id, source, purpose, parent, digest, wire, maximum, issued, expires)
		clear(wire)
		if err != nil || !committed || id <= after || len(selected) == int(page.Limit)+1 {
			return nil, identity.UnavailableError{}
		}
		selected = append(selected, continuationScopeErasureRow{id: mfa.ContinuationID(id), primaryWitness: primary})
		after = id
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return selected, nil
}

func validateContinuationScopeForErasure(scope kernel.UserAnonymizeCascadeScope, id, source, purpose string, parent, digest, wire []byte, maximum int32, issued, expires time.Time) ([32]byte, error) {
	var zero [32]byte
	invalid := identity.UnavailableError{}
	if maximum < 1 || maximum > 100 || len(parent) != 16 || len(digest) != 32 {
		return zero, invalid
	}
	c, err := decodeContinuationScope(wire, [32]byte(digest), mfa.Pending, 1, uint32(maximum))
	if err != nil {
		return zero, invalid
	}
	s, err := c.Bindings()
	if err != nil || string(s.ID) != id || string(s.SourcePreAuthID) != source || s.TenantID != scope.TenantID ||
		string(s.SubjectID) != string(scope.UserID) || s.MaxAttempts != uint32(maximum) ||
		!s.IssuedAt.Equal(issued) || !s.ExpiresAt.Equal(expires) {
		return zero, invalid
	}
	original := base64.RawURLEncoding.EncodeToString(parent)
	switch purpose {
	case "identity.password.signin", "identity.username.signin", "identity.phone.password-signin":
		if legacyPrimaryContinuationOrigin(s) && string(s.PrimaryProofID) == original && s.PrimaryProofExpiresAt.Equal(expires) {
			return continuationPrimaryHistoryDigest(s.PrimaryProofDigest, s.PolicyVersion, s.FactorVersion), nil
		}
	case "identity.magic-link.consume":
		if legacyPrimaryContinuationOrigin(s) {
			return zero, nil
		}
	case "identity.email.verification-signin":
		if s.VerificationCommandID != "" && s.PasskeyCommandID == "" && s.OAuthCommandID == "" {
			return zero, nil
		}
	case "identity.passkey.signin-verify":
		if string(s.PasskeyCommandID) == original {
			return zero, nil
		}
	case oauthSigninPurpose:
		if string(s.OAuthCommandID) == original {
			return zero, nil
		}
	}
	return zero, invalid
}

// Preserve the original live verifier's primary, policy and factor checks
// without retaining the canonical scope or even the original primary digest.
func continuationPrimaryHistoryDigest(primary [32]byte, policyVersion, factorVersion uint64) [32]byte {
	const domain = "identity.mfa.continuation-primary-history.v1"
	var material [len(domain) + 32 + 16]byte
	cursor := copy(material[:], domain)
	cursor += copy(material[cursor:], primary[:])
	binary.BigEndian.PutUint64(material[cursor:], policyVersion)
	binary.BigEndian.PutUint64(material[cursor+8:], factorVersion)
	return sha256.Sum256(material[:])
}

const continuationScopeErasureReadySQL = `SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_index
 WHERE indexrelid=pg_catalog.to_regclass('identity_mfa.mfa_continuation_scope_by_user')
 AND indrelid=pg_catalog.to_regclass('identity_mfa.continuations') AND indisvalid AND indisready)`

// Bound the index scan by the full lower key and subject prefix, then read
// original journals by point. A malformed original remains in the selected
// page and causes failure rather than disappearing behind a join/filter.
const continuationScopeErasurePageSQL = `WITH selected AS MATERIALIZED (
 SELECT c.* FROM identity_mfa.continuations c
 WHERE c.tenant_id=$1 AND c.user_id=$2 AND c.original_scope IS NOT NULL
 AND (c.tenant_id,c.user_id,c.continuation_id)>($1::text COLLATE "C",$2::text COLLATE "C",$3::text COLLATE "C")
 AND (c.tenant_id,c.user_id)<=($1::text COLLATE "C",$2::text COLLATE "C")
 ORDER BY c.tenant_id,c.user_id,c.continuation_id LIMIT $4::integer FOR UPDATE OF c
)
 SELECT c.continuation_id,c.source_preauth_id,c.origin_purpose,c.origin_command_id,c.scope_digest,
 CASE WHEN octet_length(c.original_scope) BETWEEN 1 AND 8192 THEN c.original_scope END,
 c.max_attempts,c.issued_at,c.expires_at,COALESCE(journal.committed,false)
 FROM selected c LEFT JOIN LATERAL (
 SELECT true committed FROM identity.commands j
 JOIN identity.identity_command_id_claims k ON (k.tenant_id,k.purpose,k.command_id)=(j.tenant_id,j.purpose,j.command_id)
 WHERE (j.tenant_id,j.purpose,j.command_id)=(c.tenant_id,c.origin_purpose,c.origin_command_id)
 AND ` + continuationOriginLiveSQL + ` AND NOT k.retired AND k.fingerprint=c.origin_fingerprint AND j.generation=c.origin_generation
 LIMIT 1
 ) journal ON true
 ORDER BY c.tenant_id,c.user_id,c.continuation_id`

const continuationScopeErasureUpdateSQL = `UPDATE identity_mfa.continuations
 SET original_scope=NULL,scope_erased_cascade_id=$4,scope_erased_generation=$5::text::numeric,scope_erased_primary_digest=$6
 WHERE tenant_id=$1 AND user_id=$2 AND continuation_id=$3 AND original_scope IS NOT NULL`
