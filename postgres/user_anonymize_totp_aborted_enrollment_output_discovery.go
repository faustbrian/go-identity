package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	identity "github.com/faustbrian/go-identity"
)

// UserAnonymizeTOTPAbortedEnrollmentOutputCandidates contains only original
// command identifiers authenticated in one bounded snapshot. More may be true
// without candidates; NextAfter then advances past examined same-actor inputs,
// not eligible output. A current hold returns no identifiers or cursor.
// Exhaustion covers only this attached-denied profile, not pending, unattached
// or mixed enrollment custody, MFA clearance or acknowledgement.
type UserAnonymizeTOTPAbortedEnrollmentOutputCandidates struct {
	Originals []identity.CommandID
	NextAfter identity.CommandID
	More      bool
	Held      bool
}

// Format keeps original identities and traversal state out of diagnostics.
func (UserAnonymizeTOTPAbortedEnrollmentOutputCandidates) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "postgres.UserAnonymizeTOTPAbortedEnrollmentOutputCandidates(redacted)")
}

// ListUserAnonymizeTOTPAbortedEnrollmentOutputCandidates discovers generated
// output of native TOTP enrollments with attached, audited denied receipts
// under the exact pending MFA admission. Begin with an empty after cursor and
// request 1..16 entries. At most limit+1 mappings in the configured namespace,
// tenant, user, POST and enrollment route are selected before matching. The
// cursor is an original command, resolved only through that same mapping scope;
// missing or foreign cursors fail closed. Lookahead is not authenticated.
//
// Install both aborted-enrollment output migration phases before use. The
// caller owns a finite primary transaction, uses it serially and closes it
// before invoking StageUserAnonymizeTOTPAbortedEnrollmentOutputErasure in a
// fresh transaction. Admission holds the root; discovery takes no original
// claim, mapping or journal locks, preserving the eraser's claim-before-root
// order. Original metadata is observed in one MVCC page statement. No state
// changes or generated output bytes are read. Only the exact registered native
// owner authenticates borrowed sealed input; it must not retain the input.
//
// Unclaimed, pending and unattached mappings can advance progress without
// becoming candidates. Incompatible attached-denied custody, other methods
// or unavailable authentication withhold the entire page, never prove absence.
// Returned originals are hints, not authority to erase or acknowledge MFA.
func (c *Coordinator) ListUserAnonymizeTOTPAbortedEnrollmentOutputCandidates(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, selection UserAnonymizeConsumerSelection, after identity.CommandID, limit int, owner RequestKeyPreparationContributor) (UserAnonymizeTOTPAbortedEnrollmentOutputCandidates, error) {
	var zero UserAnonymizeTOTPAbortedEnrollmentOutputCandidates
	invalid := identity.InvalidInputError{Field: "user_anonymize_totp_aborted_enrollment_output_discovery"}
	if ctx == nil || nilQueryDependency(tx) || selection.ID != anonymizeFactorOwner || limit < 1 || limit > 16 {
		return zero, invalid
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return zero, invalid
	}
	var key []byte
	if after != "" {
		if _, err := identity.ParseCommandID(string(after)); err != nil {
			return zero, invalid
		}
		key, _ = base64.RawURLEncoding.Strict().DecodeString(string(after))
	}
	if err := ctx.Err(); err != nil {
		return zero, readFailure(ctx, err)
	}
	matcher, native := owner.(totpEnrollmentCustodyMatcher)
	feature := FeatureRegistration{Contributor: ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}, Operation: totpEnrollmentOutputOperation()}
	if c == nil || c.requestKeys == nil || !validRequestKeyConfig(*c.requestKeys) || !native || nilQueryDependency(matcher) {
		return zero, invalid
	}
	request := RequestKeyScope{TenantID: scope.TenantID, ActorID: identity.ActorID(scope.UserID), ActorKind: "user", Method: "POST", RouteID: totpEnrollmentOutputPurpose}
	if c.validateRequestPreparation(request, feature, owner) != nil {
		return zero, invalid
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
		return UserAnonymizeTOTPAbortedEnrollmentOutputCandidates{Held: true}, nil
	}
	if err := requireTOTPAbortedEnrollmentOutputStorage(call, tx); err != nil {
		return zero, err
	}
	cursor := []byte{}
	if after != "" {
		err := tx.QueryRow(call, resolveTOTPAbortedEnrollmentOutputCursorSQL, key, c.requestKeys.Namespace, string(scope.TenantID), string(scope.UserID)).Scan(&cursor)
		if errors.Is(err, pgx.ErrNoRows) && call.Err() == nil {
			return zero, invalid
		}
		if err != nil || len(cursor) != 32 || call.Err() != nil {
			return zero, readFailure(call, err)
		}
	}
	defer clear(cursor)
	rows, err := tx.Query(call, listTOTPAbortedEnrollmentOutputCandidatesSQL, c.requestKeys.Namespace, string(scope.TenantID), string(scope.UserID), cursor, int32(limit)+1)
	if err != nil {
		return zero, readFailure(call, err)
	}
	defer rows.Close()
	var out UserAnonymizeTOTPAbortedEnrollmentOutputCandidates
	var last identity.CommandID
	for index := 0; rows.Next(); index++ {
		if index == limit {
			out.NextAfter, out.More = last, true
			break
		}
		original, eligible, err := c.totpAbortedEnrollmentOutputCandidate(call, rows, scope, owner, matcher)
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

func (c *Coordinator) totpAbortedEnrollmentOutputCandidate(ctx context.Context, row pgx.Rows, scope UserAnonymizeCascadeScope, owner RequestKeyPreparationContributor, matcher totpEnrollmentCustodyMatcher) (identity.CommandID, bool, error) {
	var raw, safe, digest, prepared, namespace, input []byte
	var consistent, candidate, output, terminal, noFactor, inputPresent, inputErased bool
	var version int64
	var observed commandObservation
	var started, provenance, erasedCascade, erasedGeneration, current *string
	err := row.Scan(&raw, &consistent, &candidate, &safe, &digest, &version, &prepared, &namespace, &input, &inputPresent, &inputErased,
		&observed.tenant, &observed.purpose, &observed.scope, &observed.retired, &observed.fingerprint, &observed.fingerprintKeyVersion,
		&observed.state, &observed.until, &observed.now, &observed.resultVersion, &observed.class, &observed.result, &observed.plan,
		&observed.preparationProfile, &observed.declaration, &started, &provenance, &output, &erasedCascade, &erasedGeneration, &terminal, &noFactor, &current)
	defer clear(input)
	if err != nil {
		return "", false, readFailure(ctx, err)
	}
	original, err := identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(raw))
	if err != nil || !consistent {
		return "", false, identity.UnavailableError{}
	}
	if !candidate {
		return original, false, nil
	}
	binding, err := c.validateTOTPAbortedEnrollmentOutput(scope, original, observed)
	if err != nil || !terminal || !noFactor || started == nil || current == nil {
		return "", false, identity.UnavailableError{}
	}
	start, startErr := strconv.ParseUint(*started, 10, 64)
	generation, generationErr := strconv.ParseUint(*current, 10, 64)
	if startErr != nil || start == 0 || generationErr != nil || generation < start {
		return "", false, identity.UnavailableError{}
	}
	inputBinding, err := c.totpAbortedEnrollmentInputBinding(scope.TenantID, original, owner, string(binding.ActorID), safe, digest, version, prepared, namespace)
	if err != nil || !inputPresent || inputErased || len(input) < 1 || len(input) > maximumPreparationCiphertext {
		return "", false, identity.UnavailableError{}
	}
	if err := matchTOTPAbortedEnrollmentCustody(ctx, matcher, inputBinding, input, binding); err != nil {
		return "", false, err
	}
	if erasedCascade != nil || erasedGeneration != nil {
		if output || provenance != nil || erasedCascade == nil || *erasedCascade != string(scope.CascadeID) || erasedGeneration == nil || *erasedGeneration != strconv.FormatUint(scope.Generation, 10) {
			return "", false, identity.UnavailableError{}
		}
		return original, false, nil
	}
	if !output || provenance == nil || *provenance != *started {
		return "", false, identity.UnavailableError{}
	}
	return original, true, nil
}

const resolveTOTPAbortedEnrollmentOutputCursorSQL = `SELECT key_digest FROM identity.request_key_mappings
 WHERE command_id=$1 AND namespace=$2 AND tenant_id=$3 AND actor_id=$4
 AND actor_kind='user' AND method='POST' AND route_id='` + totpEnrollmentOutputPurpose + `'`

// The existing mapping primary key bounds all inputs before immutable point
// joins or method authentication. Do not filter by state or material presence:
// sparse matches must not scan an unbounded same-actor mapping history.
const listTOTPAbortedEnrollmentOutputCandidatesSQL = `WITH page AS MATERIALIZED (
 SELECT command_id,tenant_id,actor_id,namespace,key_digest,safe_fields,fingerprint,fingerprint_key_version,
 request_preparation_identity,request_preparation_ciphertext,to_jsonb(m)->>'request_preparation_erased_by' AS input_erased
 FROM identity.request_key_mappings m
 WHERE namespace=$1 AND tenant_id=$2 AND actor_id=$3 AND actor_kind='user' AND method='POST'
 AND route_id='` + totpEnrollmentOutputPurpose + `' AND key_digest>$4::bytea
 ORDER BY key_digest LIMIT $5::integer
)
SELECT m.command_id,CASE WHEN c.command_id IS NULL THEN j.command_id IS NULL
 ELSE COALESCE(NOT c.retired AND c.tenant_id=$2 AND c.purpose='` + totpEnrollmentOutputPurpose + `',false) END,
 coalesce(j.native_negative,false),
 CASE WHEN j.native_negative AND octet_length(m.safe_fields)<=65536 THEN m.safe_fields END,
 m.fingerprint,m.fingerprint_key_version,m.request_preparation_identity,n.key_identity,
 CASE WHEN j.native_negative AND octet_length(m.request_preparation_ciphertext) BETWEEN 1 AND 1048576 THEN m.request_preparation_ciphertext END,
 m.request_preparation_ciphertext IS NOT NULL,m.input_erased IS NOT NULL,
 coalesce(c.tenant_id::text,''),coalesce(c.purpose,''),
 CASE WHEN j.native_negative AND octet_length(c.safe_fields)<=65536 THEN c.safe_fields END,coalesce(c.retired,false),c.fingerprint,coalesce(c.fingerprint_key_version,0),
 j.state,j.lease_until,clock_timestamp(),j.result_version,j.terminal_class,
 CASE WHEN j.native_negative AND octet_length(j.result)<=8388608 THEN j.result END,
 CASE WHEN j.native_negative AND octet_length(j.command_plan)<=65536 THEN j.command_plan END,j.preparation_profile,
 CASE WHEN j.native_negative AND octet_length(j.preparation_declaration)<=65536 THEN j.preparation_declaration END,
 j.preparation_started_generation::text,j.preparation_ciphertext_generation::text,coalesce(j.output_present,false),
 j.totp_aborted_enrollment_output_erased_cascade_id,j.totp_aborted_enrollment_output_erased_generation::text,
 j.terminal_at IS NOT NULL,f.command_id IS NULL,j.generation::text
 FROM page m
 LEFT JOIN LATERAL (SELECT c.command_id,c.tenant_id,c.purpose,c.safe_fields,c.retired,c.fingerprint,c.fingerprint_key_version
 FROM identity.identity_command_id_claims c WHERE c.command_id=m.command_id LIMIT 1) c ON true
 LEFT JOIN LATERAL (SELECT j.command_id,j.state,j.lease_until,j.result_version,j.terminal_class,j.result,j.command_plan,j.preparation_profile,
 j.preparation_declaration,j.preparation_started_generation,j.preparation_ciphertext_generation,
 j.preparation_ciphertext IS NOT NULL AS output_present,j.totp_aborted_enrollment_output_erased_cascade_id,
 j.totp_aborted_enrollment_output_erased_generation,j.terminal_at,j.generation,
 j.state='aborted' AND j.terminal_class='denied' AND j.command_plan IS NOT NULL AS native_negative
 FROM identity.commands j WHERE (j.tenant_id,j.purpose,j.command_id)=($2,'` + totpEnrollmentOutputPurpose + `',m.command_id) LIMIT 1) j ON true
 LEFT JOIN LATERAL (SELECT n.key_identity FROM identity.request_key_namespaces n WHERE n.namespace=m.namespace LIMIT 1) n ON true
 LEFT JOIN LATERAL (SELECT f.created_command_id AS command_id FROM identity_mfa.totp_factors f
 WHERE (f.tenant_id,f.created_purpose,f.created_command_id)=($2,'` + totpEnrollmentOutputPurpose + `',m.command_id) LIMIT 1) f ON true
 ORDER BY m.key_digest`
