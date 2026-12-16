package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizePasswordChangeOutputMappingCursor is an opaque in-process
// position, not output custody or authority. Begin with its zero value after
// restart or reconfiguration. No digest or serialized continuation is exposed.
type UserAnonymizePasswordChangeOutputMappingCursor struct {
	// Like RequestKeyConfig's private key closure, this prevents recursive
	// diagnostic reflection from exposing the underlying lookup position.
	position func() passwordChangeOutputMappingPosition
}

type passwordChangeOutputMappingPosition struct {
	scope     UserAnonymizeCascadeScope
	selection UserAnonymizePasswordChangeOutputSelection
	command   identity.CommandID
	config    *RequestKeyConfig
	namespace [32]byte
	after     [32]byte
}

func (UserAnonymizePasswordChangeOutputMappingCursor) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.UserAnonymizePasswordChangeOutputMappingCursor(redacted)"))
}

func (UserAnonymizePasswordChangeOutputMappingCursor) MarshalJSON() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}

func (UserAnonymizePasswordChangeOutputMappingCursor) MarshalText() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}

// UserAnonymizePasswordChangeOutputMappingCandidates contains only original
// IDs qualified by the current native preparation identity in one raw mapping
// page. More means the raw page filled its bound, not that another candidate
// exists. A page may be empty with More true. Held exposes no IDs or position.
// Exhaustion is never output absence, inventory completeness or clearance.
type UserAnonymizePasswordChangeOutputMappingCandidates struct {
	Originals []identity.CommandID
	Next      UserAnonymizePasswordChangeOutputMappingCursor
	More      bool
	Held      bool
}

func (UserAnonymizePasswordChangeOutputMappingCandidates) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.UserAnonymizePasswordChangeOutputMappingCandidates(redacted)"))
}

func (UserAnonymizePasswordChangeOutputMappingCandidates) MarshalJSON() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}

// ListUserAnonymizePasswordChangeOutputMappingCandidates reads at most limit
// raw mappings (1..32) in one explicitly configured namespace's exact
// tenant/subject-user/POST/password-change primary-key prefix. Qualification
// follows the raw bound; unprepared historical mappings still consume page
// positions. Native Password preparation authenticates actor==session subject
// before retaining its immutable mapping (password/postgres/change_keyed_phase.go).
// Supported input disposal preserves that binding and preparation identity.
// No retained input, generated output, claim or journal is read here.
//
// The caller supplies trusted pending scope/selection and owns a finite primary
// transaction. Fresh pending consumer admission and legal holds precede every
// lookup. No original claim, mapping or journal locks are taken. Close this
// transaction before calling StageUserAnonymizePasswordChangeOutputLegacyAttribution
// for each candidate in a fresh transaction; that existing operation retains
// claim-before-root lock order and alone qualifies actual original custody.
// A hint can be unclaimed, attached, disposed or otherwise unavailable there.
//
// The cursor is bound to this exact admission, selection and immutable native
// configuration instance. Reconfiguration requires restarting from zero. It
// cannot be persisted or used as replay, disposal or acknowledgement authority.
// This catalog covers neither unmapped legacy output nor other namespaces or
// historical preparation identities. It supplies no completeness witness,
// migration, erasure, backfill, default installation or Password clearance.
func (c *Coordinator) ListUserAnonymizePasswordChangeOutputMappingCandidates(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, selection UserAnonymizePasswordChangeOutputSelection, after UserAnonymizePasswordChangeOutputMappingCursor, limit int) (UserAnonymizePasswordChangeOutputMappingCandidates, error) {
	var zero UserAnonymizePasswordChangeOutputMappingCandidates
	invalid := identity.InvalidInputError{Field: "user_anonymize_password_change_output_mapping_candidates"}
	if ctx != nil && ctx.Err() != nil {
		return zero, ctx.Err()
	}
	if ctx == nil || nilQueryDependency(tx) || limit < 1 || limit > 32 {
		return zero, invalid
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return zero, invalid
	}
	call, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	admission, err := LockUserAnonymizeConsumerAdmission(call, tx, scope, UserAnonymizeConsumerSelection{
		ID: passwordOutputConsumer, Contract: selection.Contract, RetentionPolicyVersion: selection.RetentionPolicyVersion,
	})
	if err != nil {
		return zero, err
	}
	if err := call.Err(); err != nil {
		return zero, readFailure(call, err)
	}
	if admission.Held {
		return UserAnonymizePasswordChangeOutputMappingCandidates{Held: true}, nil
	}
	if c == nil || c.requestKeys == nil || !validRequestKeyConfig(*c.requestKeys) {
		return zero, invalid
	}
	namespace := c.requestNamespaceIdentity()
	cursor := []byte{}
	if after.position != nil {
		prior := after.position()
		if prior.scope != scope || prior.selection != selection || prior.command != admission.CommandID ||
			prior.config != c.requestKeys || prior.namespace != namespace {
			return zero, invalid
		}
		cursor = prior.after[:]
	}
	var installed []byte
	if err := tx.QueryRow(call, passwordChangeOutputMappingNamespaceSQL, c.requestKeys.Namespace).Scan(&installed); err != nil || call.Err() != nil {
		return zero, readFailure(call, err)
	}
	if !bytes.Equal(installed, namespace[:]) {
		return zero, identity.UnavailableError{}
	}
	rows, err := tx.Query(call, listPasswordChangeOutputMappingCandidatesSQL,
		c.requestKeys.Namespace, string(scope.TenantID), string(scope.UserID), cursor, int32(limit), passwordChangeInputPreparationIdentity[:])
	if err != nil {
		return zero, readFailure(call, err)
	}
	defer rows.Close()
	var out UserAnonymizePasswordChangeOutputMappingCandidates
	var last [32]byte
	examined := 0
	for rows.Next() {
		var digest, original []byte
		if err := rows.Scan(&digest, &original); err != nil {
			return zero, readFailure(call, err)
		}
		if len(digest) != len(last) || examined >= limit {
			return zero, identity.UnavailableError{}
		}
		copy(last[:], digest)
		clear(digest)
		examined++
		if original == nil {
			continue
		}
		id, err := identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(original))
		if err != nil {
			return zero, identity.UnavailableError{}
		}
		out.Originals = append(out.Originals, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil || call.Err() != nil {
		return zero, readFailure(call, err)
	}
	if examined == limit {
		out.More = true
		position := passwordChangeOutputMappingPosition{scope: scope, selection: selection, command: admission.CommandID,
			config: c.requestKeys, namespace: namespace, after: last}
		out.Next.position = func() passwordChangeOutputMappingPosition { return position }
	}
	return out, nil
}

const passwordChangeOutputMappingNamespaceSQL = `SELECT key_identity
 FROM identity.request_key_namespaces WHERE namespace=$1`

// The immutable mapping PK supplies all six equality columns and digest order.
// MATERIALIZED makes the raw bound precede preparation qualification; do not
// use the live-input index, whose predicate loses supported disposed inputs.
const listPasswordChangeOutputMappingCandidatesSQL = `WITH page AS MATERIALIZED (
 SELECT key_digest,command_id,request_preparation_identity
 FROM identity.request_key_mappings
 WHERE namespace=$1 AND tenant_id=$2 AND actor_id=$3
 AND actor_kind='user' AND method='POST' AND route_id='` + passwordChangeOutputPurpose + `'
 AND key_digest>$4
 ORDER BY namespace,tenant_id,actor_id,actor_kind,method,route_id,key_digest LIMIT $5
)
SELECT key_digest,CASE WHEN request_preparation_identity=$6 THEN command_id END
 FROM page ORDER BY key_digest`
