package postgres

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"strconv"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizePasswordChangeAbortedCustodyCandidates contains only original
// command identifiers authenticated in one bounded snapshot. More may be true
// without candidates; NextAfter then advances past examined same-actor inputs,
// not eligible custody. Exhaustion is not Password clearance or acknowledgement.
// A current hold returns no identifiers or cursor.
type UserAnonymizePasswordChangeAbortedCustodyCandidates struct {
	Originals []identity.CommandID
	NextAfter identity.CommandID
	More      bool
	Held      bool
}

func (UserAnonymizePasswordChangeAbortedCustodyCandidates) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "postgres.UserAnonymizePasswordChangeAbortedCustodyCandidates(redacted)")
}

// ListUserAnonymizePasswordChangeAbortedCustodyCandidates discovers retained
// native profile-4 password changes settled as audited, unattached dependency
// failures under the exact pending Password admission. Begin with an empty
// cursor and request 1..16 entries. At most limit+1 same-actor live mappings
// are inspected; lookahead is not authenticated. Both input-observation and
// aborted-custody migration histories must be installed. Ambiguous custody or
// unavailable authentication withholds the entire page.
//
// The caller owns a finite primary transaction, uses it serially and closes
// it before calling StageUserAnonymizePasswordChangeAbortedCustodyErasure in a
// fresh transaction. Admission holds the root; discovery takes no original
// claim or journal locks, preserving the eraser's claim-before-root order.
// Immutable native metadata is read from one MVCC statement snapshot. This
// operation neither changes state nor grants erasure authority, and never
// reads generated output bytes. The exact registered Password input owner
// authenticates the borrowed original sealed input without retaining it.
func (c *Coordinator) ListUserAnonymizePasswordChangeAbortedCustodyCandidates(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, selection UserAnonymizeConsumerSelection, after identity.CommandID, limit int, owner RequestKeyPreparationContributor) (UserAnonymizePasswordChangeAbortedCustodyCandidates, error) {
	var zero UserAnonymizePasswordChangeAbortedCustodyCandidates
	invalid := identity.InvalidInputError{Field: "user_anonymize_password_change_aborted_custody_discovery"}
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
		return UserAnonymizePasswordChangeAbortedCustodyCandidates{Held: true}, nil
	}
	matcher, native := owner.(passwordChangeUnclaimedInputSubjectMatcher)
	request := RequestKeyScope{TenantID: scope.TenantID, ActorID: identity.ActorID(scope.UserID), ActorKind: authorization.SubjectUser, Method: "POST", RouteID: passwordChangeOutputPurpose}
	if c == nil || c.requestKeys == nil || !validRequestKeyConfig(*c.requestKeys) || !native || nilQueryDependency(matcher) || c.validateRequestPreparation(request, passwordChangeInputRegistration, owner) != nil {
		return zero, invalid
	}
	if err := requireUserAnonymizePasswordChangeInputObservationStorage(call, tx); err != nil {
		return zero, err
	}
	if err := requirePasswordChangeAbortedCustodyStorage(call, tx); err != nil {
		return zero, err
	}
	rows, err := tx.Query(call, listPasswordChangeAbortedCustodyCandidatesSQL, string(scope.TenantID), string(scope.UserID), cursor, limit+1, c.requestKeys.Namespace)
	if err != nil {
		return zero, readFailure(call, err)
	}
	defer rows.Close()
	var out UserAnonymizePasswordChangeAbortedCustodyCandidates
	var last identity.CommandID
	for index := 0; rows.Next(); index++ {
		if index == limit {
			out.NextAfter, out.More = last, true
			break
		}
		original, eligible, err := c.passwordChangeAbortedCustodyCandidate(call, rows, scope, owner, matcher)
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

func (c *Coordinator) passwordChangeAbortedCustodyCandidate(ctx context.Context, row pgx.Rows, scope UserAnonymizeCascadeScope, owner RequestKeyPreparationContributor, matcher passwordChangeUnclaimedInputSubjectMatcher) (identity.CommandID, bool, error) {
	var raw, safe, digest, prepared, namespace, input []byte
	var selectedNamespace, consistent, candidate, outputPresent, terminalPresent, noReplacement bool
	var version int64
	var observed commandObservation
	var started, provenance, erasedCascade, erasedGeneration *string
	err := row.Scan(&raw, &selectedNamespace, &consistent, &candidate, &safe, &digest, &version, &prepared, &namespace, &input,
		&observed.tenant, &observed.purpose, &observed.scope, &observed.retired, &observed.fingerprint, &observed.fingerprintKeyVersion,
		&observed.state, &observed.until, &observed.now, &observed.resultVersion, &observed.class, &observed.result, &observed.plan,
		&observed.preparationProfile, &observed.declaration, &started, &provenance, &outputPresent, &erasedCascade, &erasedGeneration, &terminalPresent, &noReplacement)
	defer clear(input)
	if err != nil {
		return "", false, readFailure(ctx, err)
	}
	original, err := identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(raw))
	if err != nil || !selectedNamespace || !consistent {
		return "", false, identity.UnavailableError{}
	}
	if !candidate {
		return original, false, nil
	}
	binding, err := c.passwordChangeAbortedCustodyBinding(observed, scope.TenantID, original)
	if err != nil || binding.UserID != scope.UserID || !terminalPresent || !noReplacement || !outputPresent || started == nil || provenance == nil || *provenance != *started || erasedCascade != nil || erasedGeneration != nil {
		return "", false, identity.UnavailableError{}
	}
	if generation, err := strconv.ParseUint(*started, 10, 64); err != nil || generation == 0 {
		return "", false, identity.UnavailableError{}
	}
	inputBinding, err := c.passwordChangeRetirementBinding(scope.TenantID, original, owner, string(scope.UserID), safe, digest, version, prepared, namespace)
	if err != nil {
		return "", false, err
	}
	if len(input) < 1 || len(input) > maximumPreparationCiphertext {
		return "", false, identity.UnavailableError{}
	}
	matched, err := matchPasswordChangeRetirementSubject(ctx, matcher, inputBinding, input, scope.UserID)
	if err != nil || !matched {
		return "", false, readFailure(ctx, err)
	}
	return original, true, nil
}

// Bound the existing tenant/actor live-input range before exact immutable
// claim/journal probes. Never lock originals after admission or project
// generated output. Unclaimed, pending, committed and other preparation
// profiles remain skipped inputs, not evidence that Password is clear.
const listPasswordChangeAbortedCustodyCandidatesSQL = `WITH page AS MATERIALIZED (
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
 coalesce(j.native_negative,false),
 CASE WHEN octet_length(m.safe_fields) BETWEEN 1 AND 65536 THEN m.safe_fields END,
 m.fingerprint,m.fingerprint_key_version,m.request_preparation_identity,n.key_identity,
 CASE WHEN j.native_negative
 AND c.tenant_id=$1 AND c.purpose='` + passwordChangeOutputPurpose + `' AND NOT c.retired AND m.namespace=$5
 AND octet_length(m.request_preparation_ciphertext) BETWEEN 1 AND 1048576 THEN m.request_preparation_ciphertext END,
 coalesce(c.tenant_id::text,''),coalesce(c.purpose,''),
 CASE WHEN j.native_negative AND octet_length(c.safe_fields)<=65536 THEN c.safe_fields END,coalesce(c.retired,false),c.fingerprint,coalesce(c.fingerprint_key_version,0),
 j.state,j.lease_until,clock_timestamp(),j.result_version,j.terminal_class,
 CASE WHEN j.native_negative AND octet_length(j.result)<=8388608 THEN j.result END,
 CASE WHEN j.command_plan IS NOT NULL THEN pg_catalog.decode('00','hex') END,j.preparation_profile,
 CASE WHEN j.native_negative AND octet_length(j.preparation_declaration)<=65536 THEN j.preparation_declaration END,
 j.preparation_started_generation::text,j.preparation_ciphertext_generation::text,coalesce(j.output_present,false),
 j.password_change_output_erased_cascade_id,j.password_change_output_erased_generation::text,j.terminal_at IS NOT NULL,
 r.command_id IS NULL
 FROM page m
 LEFT JOIN LATERAL (SELECT c.command_id,c.tenant_id,c.purpose,c.safe_fields,c.retired,c.fingerprint,c.fingerprint_key_version
 FROM identity.identity_command_id_claims c WHERE c.command_id=m.command_id LIMIT 1) c ON true
 LEFT JOIN LATERAL (SELECT j.command_id,j.state,j.lease_until,j.result_version,j.terminal_class,j.result,j.command_plan,j.preparation_profile,
 j.preparation_declaration,j.preparation_started_generation,j.preparation_ciphertext_generation,
 j.preparation_ciphertext IS NOT NULL AS output_present,j.password_change_output_erased_cascade_id,
 j.password_change_output_erased_generation,j.terminal_at,
 j.state='aborted' AND j.terminal_class='dependency-failure' AND j.command_plan IS NULL AND j.preparation_profile=4 AS native_negative
 FROM identity.commands j
 WHERE (j.tenant_id,j.purpose,j.command_id)=($1,'` + passwordChangeOutputPurpose + `',m.command_id) LIMIT 1) j ON true
 LEFT JOIN LATERAL (SELECT n.key_identity FROM identity.request_key_namespaces n WHERE n.namespace=m.namespace LIMIT 1) n ON true
 LEFT JOIN LATERAL (SELECT r.command_id FROM identity_password.replacements r WHERE r.tenant_id=$1 AND r.command_id=m.command_id LIMIT 1) r ON true
 ORDER BY m.command_id`
