package postgres

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizePasswordChangeUnclaimedInputCandidates contains only original
// command identifiers authenticated in one bounded snapshot. More may be true
// with no originals; NextAfter then points past the last examined mapping.
// Exhaustion is not Password clearance. A hold returns no IDs or cursor.
type UserAnonymizePasswordChangeUnclaimedInputCandidates struct {
	Originals []identity.CommandID
	NextAfter identity.CommandID
	More      bool
	Held      bool
}

func (UserAnonymizePasswordChangeUnclaimedInputCandidates) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "postgres.UserAnonymizePasswordChangeUnclaimedInputCandidates(redacted)")
}

// ListUserAnonymizePasswordChangeUnclaimedInputCandidates inspects at most
// limit+1 retained mappings for the exact pending Password admission. Begin
// with an empty cursor and request 1..16 entries. The exact registered Password
// owner authenticates eligible custody; ambiguous storage fails the entire
// page. Install the input observation and retirement histories first. Close
// this borrowed finite primary transaction before retiring any ID: retirement
// acquires its original claim before the subject locks. Discovery does not
// mutate a mapping, reserve a command, or grant permission to retire it.
func (c *Coordinator) ListUserAnonymizePasswordChangeUnclaimedInputCandidates(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, selection UserAnonymizeConsumerSelection, after identity.CommandID, limit int, owner RequestKeyPreparationContributor) (UserAnonymizePasswordChangeUnclaimedInputCandidates, error) {
	var zero UserAnonymizePasswordChangeUnclaimedInputCandidates
	invalid := identity.InvalidInputError{Field: "user_anonymize_password_change_unclaimed_input_discovery"}
	if ctx == nil || nilQueryDependency(tx) || selection.ID != passwordOutputConsumer || limit < 1 || limit > 16 {
		return zero, invalid
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return zero, invalid
	}
	cursor := []byte{}
	if after != "" {
		if _, err := identity.ParseCommandID(string(after)); err != nil {
			return zero, invalid
		}
		cursor, _ = base64.RawURLEncoding.Strict().DecodeString(string(after))
	}
	if err := ctx.Err(); err != nil {
		return zero, readFailure(ctx, err)
	}
	call, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	admission, err := LockUserAnonymizeConsumerAdmission(call, tx, scope, selection)
	if err != nil {
		return zero, err
	}
	if err := call.Err(); err != nil {
		return zero, readFailure(call, err)
	}
	if admission.Held {
		return UserAnonymizePasswordChangeUnclaimedInputCandidates{Held: true}, nil
	}
	matcher, native := owner.(passwordChangeUnclaimedInputSubjectMatcher)
	request := RequestKeyScope{TenantID: scope.TenantID, ActorID: identity.ActorID(scope.UserID), ActorKind: authorization.SubjectUser, Method: "POST", RouteID: passwordChangeOutputPurpose}
	if c == nil || c.requestKeys == nil || !validRequestKeyConfig(*c.requestKeys) || !native || nilQueryDependency(matcher) || c.validateRequestPreparation(request, passwordChangeInputRegistration, owner) != nil {
		return zero, invalid
	}
	if err := requireUserAnonymizePasswordChangeInputObservationStorage(call, tx); err != nil {
		return zero, err
	}
	if err := requirePasswordChangeInputRetirement(call, tx); err != nil {
		return zero, err
	}
	rows, err := tx.Query(call, listPasswordChangeUnclaimedInputCandidatesSQL, string(scope.TenantID), string(scope.UserID), cursor, limit+1, c.requestKeys.Namespace)
	if err != nil {
		return zero, readFailure(call, err)
	}
	defer rows.Close()
	var out UserAnonymizePasswordChangeUnclaimedInputCandidates
	var last identity.CommandID
	for i := 0; rows.Next(); i++ {
		if i == limit {
			out.NextAfter, out.More = last, true
			break
		}
		original, eligible, err := c.passwordChangeUnclaimedInputCandidate(call, rows, scope, owner, matcher)
		if err != nil {
			return zero, err
		}
		last = original
		if eligible {
			out.Originals = append(out.Originals, original)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil || call.Err() != nil {
		return zero, readFailure(call, err)
	}
	return out, nil
}

func (c *Coordinator) passwordChangeUnclaimedInputCandidate(ctx context.Context, row pgx.Rows, scope UserAnonymizeCascadeScope, owner RequestKeyPreparationContributor, matcher passwordChangeUnclaimedInputSubjectMatcher) (identity.CommandID, bool, error) {
	var raw, safe, digest, prepared, namespace, input []byte
	var selectedNamespace, consistent, unclaimed bool
	var version int64
	err := row.Scan(&raw, &selectedNamespace, &consistent, &unclaimed, &safe, &digest, &version, &prepared, &namespace, &input)
	defer clear(input)
	if err != nil {
		return "", false, readFailure(ctx, err)
	}
	original, err := identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(raw))
	if err != nil || !selectedNamespace || !consistent {
		return "", false, identity.UnavailableError{}
	}
	if !unclaimed {
		return original, false, nil
	}
	binding, err := c.passwordChangeRetirementBinding(scope.TenantID, original, owner, string(scope.UserID), safe, digest, version, prepared, namespace)
	if err != nil {
		return "", false, err
	}
	if len(input) == 0 {
		return "", false, identity.UnavailableError{}
	}
	matched, err := matchPasswordChangeRetirementSubject(ctx, matcher, binding, input, scope.UserID)
	if err != nil || !matched {
		return "", false, readFailure(ctx, err)
	}
	return original, true, nil
}

// The two tuple bounds share tenant and actor and cover only that prefix in
// the live-input index. Ordering by the complete key gives the global command
// index no shortcut through neighboring accounts. Probe claims only after the
// page is bounded, and never project sealed input for a claim.
const listPasswordChangeUnclaimedInputCandidatesSQL = `WITH page AS MATERIALIZED (
 SELECT command_id,tenant_id,actor_id,namespace,safe_fields,fingerprint,fingerprint_key_version,
 request_preparation_identity,request_preparation_ciphertext,request_preparation_erased_by
 FROM identity.request_key_mappings
 WHERE actor_kind='user' AND method='POST'
 AND route_id='` + passwordChangeOutputPurpose + `' AND request_preparation_ciphertext IS NOT NULL
 AND (tenant_id,actor_id,command_id)>($1,$2,$3)
 AND (tenant_id,actor_id,command_id)<=($1,$2,pg_catalog.decode('ffffffffffffffffffffffffffffffff','hex'))
 ORDER BY tenant_id,actor_id,command_id LIMIT $4
)
SELECT m.command_id,m.namespace=$5 AND m.tenant_id=$1 AND m.actor_id=$2,
 m.request_preparation_erased_by IS NULL AND CASE WHEN c.command_id IS NULL THEN j.command_id IS NULL
  ELSE COALESCE(NOT c.retired AND c.tenant_id=$1 AND c.purpose='` + passwordChangeOutputPurpose + `',false) END,
 c.command_id IS NULL AND j.command_id IS NULL,
 CASE WHEN octet_length(m.safe_fields) BETWEEN 1 AND 65536 THEN m.safe_fields END,
 m.fingerprint,m.fingerprint_key_version,m.request_preparation_identity,n.key_identity,
 CASE WHEN c.command_id IS NULL AND j.command_id IS NULL AND m.namespace=$5
  AND octet_length(m.request_preparation_ciphertext) BETWEEN 1 AND 1048576 THEN m.request_preparation_ciphertext END
 FROM page m
 LEFT JOIN LATERAL (SELECT c.command_id,c.retired,c.tenant_id,c.purpose FROM identity.identity_command_id_claims c WHERE c.command_id=m.command_id LIMIT 1) c ON true
 LEFT JOIN LATERAL (SELECT j.command_id FROM identity.commands j WHERE (j.tenant_id,j.purpose,j.command_id)=($1,'` + passwordChangeOutputPurpose + `',m.command_id) LIMIT 1) j ON true
 LEFT JOIN LATERAL (SELECT n.key_identity FROM identity.request_key_namespaces n WHERE n.namespace=m.namespace LIMIT 1) n ON true
 ORDER BY m.command_id`
