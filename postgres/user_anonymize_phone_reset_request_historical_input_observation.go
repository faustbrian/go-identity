package postgres

import (
	"context"
	"crypto/hmac"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizePhoneResetRequestHistoricalInputObservation attributes one exact
// historical input only. It is not a disposition, cleanup acknowledgement,
// execution grant, command outcome or family-clearance result.
type UserAnonymizePhoneResetRequestHistoricalInputObservation uint8

const (
	// UserAnonymizePhoneResetRequestHistoricalInputMatch means the native owner
	// authenticated the original input and proved the admitted subject matches.
	UserAnonymizePhoneResetRequestHistoricalInputMatch UserAnonymizePhoneResetRequestHistoricalInputObservation = iota + 1
	// UserAnonymizePhoneResetRequestHistoricalInputOther means the native owner
	// authenticated the original input and proved a different valid recipient.
	UserAnonymizePhoneResetRequestHistoricalInputOther
	// UserAnonymizePhoneResetRequestHistoricalInputHeld prevents all input
	// storage, configuration and cryptographic inspection after admission.
	UserAnonymizePhoneResetRequestHistoricalInputHeld
)

// Format keeps subject-attribution results out of diagnostic formatting.
func (UserAnonymizePhoneResetRequestHistoricalInputObservation) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.UserAnonymizePhoneResetRequestHistoricalInputObservation(redacted)"))
}

// The registered native owner authenticates the complete preparation binding
// and its immutable configuration. False with no error proves another valid
// recipient; malformed, missing, unavailable or unauthenticated input must fail.
// This pure bounded codec operation cannot generate, mutate, disclose input or
// return a subject/grant. Its borrowed ciphertext must not be retained.
type phoneResetRequestHistoricalSubjectMatcher interface {
	MatchPhonePasswordResetRequestKeySubject(context.Context, RequestKeyPreparationBinding, []byte, identity.UserID) (bool, error)
}

// ObserveUserAnonymizePhoneResetRequestHistoricalInput privately attributes one
// original, unclaimed pre-cutoff native phone request-key input to the admitted
// Password cleanup subject. The exact registered owner must implement
// MatchPhonePasswordResetRequestKeySubject with the pure authenticated codec
// contract above. No possession/current-caller encrypted-query API is used or
// granted to the cleanup caller. Missing/foreign/provenanced/erased/claimed input
// is a typed failure, never Other or absence.
//
// The caller owns a finite primary transaction, retains its admission and row
// locks through commit/rollback, and rolls back on error. Current holds return
// Held before input storage or cryptographic inspection. The installed enabled
// native cutoff and shared request-preparation disposition history are required:
// historical mappings carry no invented timestamp.
// This read does not fence later command admission, create custody, retire,
// erase, mutate, clear a family, or produce a receipt. Results are provisional
// observations only. Coordinator configuration and the native codec must be
// immutable/concurrency-safe; use the borrowed transaction serially.
func (c *Coordinator) ObserveUserAnonymizePhoneResetRequestHistoricalInput(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, selection UserAnonymizePhoneResetRequestInputSelection, original identity.CommandID, owner RequestKeyPreparationContributor) (UserAnonymizePhoneResetRequestHistoricalInputObservation, error) {
	invalid := identity.InvalidInputError{Field: "user_anonymize_phone_reset_request_historical_input"}
	if ctx == nil || nilQueryDependency(tx) {
		return 0, invalid
	}
	if err := ctx.Err(); err != nil {
		return 0, readFailure(ctx, err)
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return 0, invalid
	}
	if _, err := identity.ParseCommandID(string(original)); err != nil {
		return 0, invalid
	}
	call, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	admission, err := LockUserAnonymizeConsumerAdmission(call, tx, scope, UserAnonymizeConsumerSelection{
		ID: passwordOutputConsumer, Contract: selection.Contract, RetentionPolicyVersion: selection.RetentionPolicyVersion,
	})
	if err != nil {
		return 0, err
	}
	if err := call.Err(); err != nil {
		return 0, readFailure(call, err)
	}
	if admission.Held {
		return UserAnonymizePhoneResetRequestHistoricalInputHeld, nil
	}

	matcher, native := owner.(phoneResetRequestHistoricalSubjectMatcher)
	if c == nil || c.requestKeys == nil || !validRequestKeyConfig(*c.requestKeys) || !native || nilQueryDependency(matcher) {
		return 0, invalid
	}
	if err := requireHistoricalPhoneInputCutoff(call, tx); err != nil {
		return 0, err
	}
	storage, err := readHistoricalPhoneInputStorage(call, tx)
	if err != nil {
		return 0, err
	}
	return c.observeHistoricalPhoneInput(call, tx, scope, original, owner, matcher, storage)
}

func (c *Coordinator) observeHistoricalPhoneInput(call context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, original identity.CommandID, owner RequestKeyPreparationContributor, matcher phoneResetRequestHistoricalSubjectMatcher, storage historicalPhoneInputStorage) (UserAnonymizePhoneResetRequestHistoricalInputObservation, error) {
	key, _ := base64.RawURLEncoding.Strict().DecodeString(string(original))
	var actor string
	var safe, digest, prepared, namespace, input []byte
	var version int64
	err := tx.QueryRow(call, storage.observationSQL(), key, string(scope.TenantID), c.requestKeys.Namespace).
		Scan(&actor, &safe, &digest, &version, &prepared, &namespace, &input)
	defer clear(input)
	if errors.Is(err, pgx.ErrNoRows) && call.Err() == nil {
		return 0, identity.ConflictError{}
	}
	if err != nil || call.Err() != nil {
		return 0, readFailure(call, err)
	}
	if len(input) < 1 || len(input) > 1048576 {
		return 0, identity.UnavailableError{}
	}
	binding, err := c.historicalPhoneInputBinding(scope.TenantID, original, owner, actor, safe, digest, version, prepared, namespace)
	if err != nil {
		return 0, err
	}
	matched, err := matchHistoricalPhoneInputSubject(call, matcher, binding, input, scope.UserID)
	if err != nil {
		return 0, err
	}
	if matched {
		return UserAnonymizePhoneResetRequestHistoricalInputMatch, nil
	}
	return UserAnonymizePhoneResetRequestHistoricalInputOther, nil
}

func (c *Coordinator) historicalPhoneInputBinding(tenant identity.TenantID, original identity.CommandID, owner RequestKeyPreparationContributor, actor string, safe, digest []byte, version int64, prepared, namespace []byte) (RequestKeyPreparationBinding, error) {
	var zero RequestKeyPreparationBinding
	requestScope := RequestKeyScope{TenantID: tenant, ActorID: identity.ActorID(actor), ActorKind: authorization.SubjectServiceAccount, Method: "POST", RouteID: phoneResetRequestOutputPurpose}
	if !validRequestKeyScope(requestScope) || c.validateRequestPreparation(requestScope, phoneResetRequestInputRegistration, owner) != nil {
		return zero, identity.InvalidInputError{Field: "user_anonymize_phone_reset_request_historical_input"}
	}
	expectedNamespace := c.requestNamespaceIdentity()
	if version < 1 || version > math.MaxUint32 || len(digest) != 32 || !hmac.Equal(prepared, phoneResetRequestInputIdentity[:]) || !hmac.Equal(namespace, expectedNamespace[:]) {
		return zero, identity.UnavailableError{}
	}
	if retained, ok := c.keys.retained[uint32(version)]; !ok || retained == ([32]byte{}) {
		return zero, identity.UnavailableError{}
	}
	policy, err := preparationRequestPolicy(requestScope, safe)
	if err != nil {
		return zero, err
	}
	return RequestKeyPreparationBinding{Namespace: c.requestKeys.Namespace, Scope: requestScope,
		Admission: RequestKeyAdmission{CommandID: original, FingerprintKeyVersion: uint32(version)},
		Feature:   phoneResetRequestInputRegistration, PolicyVersion: policy, IntentDigest: [32]byte(digest)}, nil
}

func matchHistoricalPhoneInputSubject(ctx context.Context, owner phoneResetRequestHistoricalSubjectMatcher, binding RequestKeyPreparationBinding, input []byte, subject identity.UserID) (matched bool, err error) {
	defer func() {
		if recover() != nil {
			matched, err = false, identity.UnavailableError{}
		}
	}()
	matched, err = owner.MatchPhonePasswordResetRequestKeySubject(ctx, binding, input, subject)
	if err != nil || ctx.Err() != nil {
		return false, readFailure(ctx, nil)
	}
	return matched, nil
}

func requireHistoricalPhoneInputCutoff(ctx context.Context, tx pgx.Tx) error {
	// Compare the native trigger/function installed by the existing cutoff, not
	// a new watermark or an inference from the current wall clock. Compare the
	// native deparser's complete expression, preserving case-sensitive literals.
	// The suppression expansion replaces only the function body; either the
	// original or the suppression-aware body is the installed cutoff.
	for _, body := range historicalPhoneCutoffBodies() {
		var ready bool
		if err := tx.QueryRow(ctx, userAnonymizePhoneResetRequestHistoricalInputStorageSQL,
			historicalPhoneCutoffDefinition(), body).Scan(&ready); err != nil || ctx.Err() != nil {
			return readFailure(ctx, nil)
		}
		if ready {
			return nil
		}
	}
	return readFailure(ctx, nil)
}

func historicalPhoneCutoffBody() string {
	_, body, _ := strings.Cut(phoneResetRequestPreparationProvenanceCutoffSQL, "AS $$")
	body, _, _ = strings.Cut(body, "$$;")
	return body
}

func historicalPhoneCutoffDefinition() string {
	return "CREATE TRIGGER request_key_mapping_phone_reset_preparation_cutoff AFTER INSERT ON identity.request_key_mappings FOR EACH ROW WHEN (((new.method = 'POST'::text) AND ((new.route_id)::text = '" + phoneResetRequestOutputPurpose +
		"'::text) AND (new.request_preparation_identity = decode('" + hex.EncodeToString(phoneResetRequestInputIdentity[:]) + "'::text, 'hex'::text)) AND (new.phone_reset_request_preparation_subject_id IS NULL))) EXECUTE FUNCTION identity.guard_phone_reset_request_preparation_provenance_cutoff()"
}

const userAnonymizePhoneResetRequestHistoricalInputStorageSQL = `SELECT EXISTS (
 SELECT 1 FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_proc p ON p.oid=t.tgfoid
 JOIN pg_catalog.pg_class r ON r.oid=t.tgrelid
 WHERE t.tgrelid=pg_catalog.to_regclass('identity.request_key_mappings')
 AND t.tgname='request_key_mapping_phone_reset_preparation_cutoff'
 AND t.tgfoid=pg_catalog.to_regprocedure('identity.guard_phone_reset_request_preparation_provenance_cutoff()')
 AND t.tgtype=5 AND NOT t.tgisinternal AND t.tgenabled IN ('O','A')
 AND r.relkind='r' AND NOT r.relrowsecurity AND NOT r.relforcerowsecurity
 AND p.prosrc=$2 AND NOT p.prosecdef AND p.proconfig=ARRAY['search_path=pg_catalog']::text[]
 AND pg_catalog.pg_get_triggerdef(t.oid)=$1
) AND NOT EXISTS (
 SELECT 1 FROM unnest(ARRAY['identity.request_key_namespaces','identity.identity_command_id_claims','identity.commands']) required(name)
 WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class r WHERE r.oid=pg_catalog.to_regclass(required.name)
  AND r.relkind='r' AND NOT r.relrowsecurity AND NOT r.relforcerowsecurity)
)`

// The global command-ID unique key bounds mapping work independently of tenant
// density. The command PK bounds its additional consistency check; its FK also
// precludes a native journal without the global claim. No result or generated
// output is read. A row lock preserves original custody, not claim absence.
const userAnonymizePhoneResetRequestHistoricalInputObservationSQL = `SELECT m.actor_id,m.safe_fields,
 m.fingerprint,m.fingerprint_key_version,m.request_preparation_identity,n.key_identity,
 CASE WHEN octet_length(m.request_preparation_ciphertext) BETWEEN 1 AND 1048576 THEN m.request_preparation_ciphertext END
 FROM identity.request_key_mappings m
 JOIN identity.request_key_namespaces n USING(namespace)
 LEFT JOIN identity.identity_command_id_claims c ON c.command_id=m.command_id
 LEFT JOIN identity.commands j ON (j.tenant_id,j.purpose,j.command_id)=(m.tenant_id,m.route_id,m.command_id)
 WHERE m.command_id=$1 AND m.tenant_id=$2 AND m.namespace=$3
 AND m.actor_kind='service-account' AND m.method='POST' AND m.route_id='` + phoneResetRequestOutputPurpose + `'
 AND m.phone_reset_request_preparation_subject_id IS NULL AND m.request_preparation_erased_by IS NULL
 AND c.command_id IS NULL AND j.command_id IS NULL
 FOR SHARE OF m,n`
