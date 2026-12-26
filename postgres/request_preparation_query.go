package postgres

import (
	"bytes"
	"context"
	"crypto/hmac"
	"encoding/base64"
	"errors"
	"math"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// QueryRequestPreparation reads only original encrypted input from an enrolled
// immutable request-key mapping. It does not need a password, initiating key,
// generated output or committed command. The exact registered input owner and
// current CommandQueryPolicy must admit the request. Namespace/key/feature and
// original actor/tenant/route and configured POST or canonical request method
// must match; retained fingerprint keys remain required. Existing claims must
// match full query scope and journal. Retired, foreign or corrupt claims fail
// closed. Pending preparation
// may precede the final command plan; reading input does not approve that plan.
//
// A mapping may precede its journal. In that case actor/tenant/route identify the
// mapping, but subject/flow/record cannot be checked until its native ciphertext
// is authenticated. The owner MUST authenticate every returned binding field,
// compare the decrypted original scope with q, and check original possession
// and current disclosure authority before returning any result to its caller.
// Encrypted input is not a receipt, proof of rollback or execution permission.
// QueryCommand and RecoverFeatureCommand remain the sole outcome/reconciliation
// owners; a missing journal never establishes NotCommitted.
//
// No input preparation, generation, participant, takeover or mutation runs.
// Input bytes are caller-owned; clear them after use and never log/serialize
// them. Earlier deadlines win over MaximumDuration. Errors return zero custody
// and stay redacted. The pool remains borrowed; immutable configuration permits
// concurrent calls. QueryPreparedFeature retains its committed-output contract.
func (c *Coordinator) QueryRequestPreparation(ctx context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext, feature FeatureRegistration, owner RequestKeyPreparationContributor) (RequestKeyPreparationBinding, []byte, error) {
	return c.queryRequestPreparation(ctx, q, caller, feature, feature, owner, false)
}

// QueryExecutedRequestPreparation is QueryRequestPreparation for a mapping
// prepared under feature whose command journaled as executed instead: another
// registration of the same contributor and operation ID, such as a send that
// executed in its record-free suppressed form. The mapping is authenticated
// under feature and the journal claim, its scope and plan under executed. The
// claim must exist; a mapping without one is refused. Every duty of
// QueryRequestPreparation's owner applies unchanged.
func (c *Coordinator) QueryExecutedRequestPreparation(ctx context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext, feature, executed FeatureRegistration, owner RequestKeyPreparationContributor) (RequestKeyPreparationBinding, []byte, error) {
	if executed.Contributor != feature.Contributor || executed.Operation.OperationID != feature.Operation.OperationID {
		return RequestKeyPreparationBinding{}, nil, invalidPreparation()
	}
	return c.queryRequestPreparation(ctx, q, caller, feature, executed, owner, false)
}

func (c *Coordinator) queryRequestPreparation(ctx context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext, feature, executed FeatureRegistration, owner RequestKeyPreparationContributor, allowExpiry bool) (RequestKeyPreparationBinding, []byte, error) {
	zero := RequestKeyPreparationBinding{}
	scope := c.requestPreparationScope(q)
	if ctx == nil || c == nil || c.pool == nil || c.pool.Raw() == nil || c.commandRead == nil || c.requestKeys == nil || !validRequestKeyConfig(*c.requestKeys) || c.queryPolicy == nil || !validCommandQueryPolicy(*c.queryPolicy) || c.maximumDuration <= 0 || c.maximumDuration > time.Minute || !validRequestKeyScope(scope) || c.validateRequestPreparation(scope, feature, owner) != nil || executed != feature && c.validateRequestPreparation(scope, executed, owner) != nil {
		return zero, nil, invalidPreparation()
	}
	if _, err := identity.ParseCommandID(string(q.CommandID)); err != nil || !validQuerySubject(q) || q.RecordID != "" && !queryScopeText(q.RecordID) {
		return zero, nil, invalidPreparation()
	}
	ctx, stop := context.WithTimeout(ctx, c.maximumDuration)
	defer stop()
	if err := ctx.Err(); err != nil {
		return zero, nil, readFailure(ctx, err)
	}
	allowed, policyErr := c.authorizeCommandQuery(ctx, q, caller)
	// Denied and missing requests take the same primary observation shape. No
	// policy callback runs in a transaction or after input has been disclosed.
	// The observation and the mapping read share one read-only snapshot. A
	// same-key original that commits its claim between two separate reads made
	// the mapping read find no row, which surfaced as ErrUserAbsent instead of
	// the mapped-only original that recovery reports as unknown.
	snapshot, err := c.beginPreparationSnapshot(ctx)
	if err != nil {
		return zero, nil, readFailure(ctx, err)
	}
	//glippy:ignore callee-drops-context -- rollback must still run after the caller's context is cancelled; rollbackList bounds it with its own timeout
	defer rollbackList(snapshot, c.maximumDuration)
	// The observation is pinned to this snapshot on purpose, so the
	// commandRead injection seam does not apply on this path; the commandRead
	// gate above only confirms that a query policy is configured.
	observed, observeErr := readCommandFrom(ctx, snapshot, q.CommandID)
	missing := errors.Is(observeErr, pgx.ErrNoRows)
	if c.preparationObserved != nil {
		c.preparationObserved(ctx)
	}
	binding, input, err := c.readRequestPreparationMode(ctx, snapshot, q, feature, executed, observed, missing, allowExpiry)
	if ctx.Err() != nil || observeErr != nil && !missing {
		clear(input)
		return zero, nil, readFailure(ctx, observeErr)
	}
	if policyErr != nil || !allowed {
		clear(input)
		if policyErr != nil {
			return zero, nil, identity.UnavailableError{}
		}
		return zero, nil, identity.ForbiddenError{}
	}
	if executed != feature && missing {
		// Only a journaled claim can show the alternate executed form.
		clear(input)
		return zero, nil, identity.ForbiddenError{}
	}
	return binding, input, err
}

// Both original-actor recovery and confirmation use this single immutable
// custody reader after their distinct policy checks. It grants no disclosure,
// receipt or generation authority by itself.
func (c *Coordinator) readRequestPreparation(ctx context.Context, q identity.RecoveryQuery, feature FeatureRegistration, observed commandObservation, missing bool) (RequestKeyPreparationBinding, []byte, error) {
	return c.readRequestPreparationMode(ctx, c.pool.Raw(), q, feature, feature, observed, missing, false)
}

// preparationReader is the snapshot that every read of one preparation query
// shares.
type preparationReader interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

// beginPreparationSnapshot opens the read-only REPEATABLE READ transaction
// that holds one preparation query's command observation and mapping read, so
// a concurrent claim or journal change is seen by both or by neither.
func (c *Coordinator) beginPreparationSnapshot(ctx context.Context) (pgx.Tx, error) {
	return c.pool.Raw().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
}

func (c *Coordinator) readRequestPreparationMode(ctx context.Context, reader preparationReader, q identity.RecoveryQuery, feature, executed FeatureRegistration, observed commandObservation, missing, allowExpiry bool) (RequestKeyPreparationBinding, []byte, error) {
	zero := RequestKeyPreparationBinding{}
	scope := c.requestPreparationScope(q)
	id, _ := base64.RawURLEncoding.DecodeString(string(q.CommandID))
	var safe, digest, identityDigest, namespace, input []byte
	var keyVersion int64
	var profile int16
	var method string
	mappedOnly := missing || allowExpiry && observed.retired
	missingClaimSQL := "c.command_id IS NULL"
	if allowExpiry {
		// The optional schema is reached only by the explicit expiry API.
		// Actual classification still requires the exact authenticated origin
		// digest under the global claim lock, never this input observation.
		missingClaimSQL = "(c.command_id IS NULL OR (c.retired AND octet_length(c.request_key_expiry_fingerprint)=32))"
	}
	// Missing claims and fully attached plans need no generated-output schema.
	// Ordinary request-key consumers need not install that optional profile.
	profileSQL := "0::smallint"
	if !mappedOnly && len(observed.plan) == 0 {
		profileSQL = "coalesce(j.preparation_profile,0)"
	}
	err := reader.QueryRow(ctx, `SELECT r.safe_fields,r.fingerprint,r.fingerprint_key_version,r.request_preparation_identity,n.key_identity,r.method,
CASE WHEN octet_length(r.request_preparation_ciphertext) BETWEEN 1 AND 1048576 THEN r.request_preparation_ciphertext END,`+profileSQL+`
FROM identity.request_key_mappings r JOIN identity.request_key_namespaces n USING(namespace)
LEFT JOIN identity.identity_command_id_claims c ON c.command_id=r.command_id
LEFT JOIN identity.commands j ON j.command_id=c.command_id AND j.tenant_id=c.tenant_id AND j.purpose=c.purpose
WHERE r.command_id=$1 AND r.namespace=$2 AND r.tenant_id=$3 AND r.actor_id=$4 AND r.actor_kind=$5 AND r.route_id=$6
AND (($7::boolean AND `+missingClaimSQL+`) OR (NOT $7 AND c.command_id IS NOT NULL AND NOT c.retired AND c.safe_fields=$8 AND c.fingerprint=$9))`, id, c.requestKeys.Namespace, string(scope.TenantID), string(scope.ActorID), string(scope.ActorKind), scope.RouteID, mappedOnly, observed.scope, observed.fingerprint).Scan(&safe, &digest, &keyVersion, &identityDigest, &namespace, &method, &input, &profile)
	defer clear(input)
	if err != nil {
		return zero, nil, readFailure(ctx, err)
	}
	if !mappedOnly {
		if err := requestPreparationClaimScope(q, executed, observed, profile); err != nil {
			return zero, nil, err
		}
	}
	expectedIdentity := requestPreparationIdentity(feature)
	expectedNamespace := c.requestNamespaceIdentity()
	if method != scope.Method || keyVersion < 1 || keyVersion > math.MaxUint32 || len(digest) != 32 || len(input) == 0 || !hmac.Equal(identityDigest, expectedIdentity[:]) || !hmac.Equal(namespace, expectedNamespace[:]) {
		return zero, nil, identity.UnavailableError{}
	}
	if key, ok := c.keys.retained[uint32(keyVersion)]; !ok || key == ([32]byte{}) {
		return zero, nil, identity.UnavailableError{}
	}
	policy, err := preparationRequestPolicy(scope, safe)
	if err != nil {
		return zero, nil, err
	}
	binding := RequestKeyPreparationBinding{Namespace: c.requestKeys.Namespace, Scope: scope, Admission: RequestKeyAdmission{CommandID: q.CommandID, FingerprintKeyVersion: uint32(keyVersion)}, Feature: feature, PolicyVersion: policy, IntentDigest: [32]byte(digest)}
	return binding, bytes.Clone(input), nil
}

func (c *Coordinator) requestPreparationScope(q identity.RecoveryQuery) RequestKeyScope {
	method := "POST"
	if c != nil && c.canonicalRequestMethod != "" {
		method = c.canonicalRequestMethod
	}
	return RequestKeyScope{TenantID: q.TenantID, ActorID: q.ActorID, ActorKind: q.ActorKind, Method: method, RouteID: q.OperationID}
}

func requestPreparationClaimScope(q identity.RecoveryQuery, feature FeatureRegistration, observed commandObservation, profile int16) error {
	b, op, err := decodeObservedScope(observed.scope)
	if err != nil || op == nil || len(observed.fingerprint) != 32 {
		return identity.UnavailableError{}
	}
	if observed.retired || observed.tenant != string(q.TenantID) || observed.purpose != q.OperationID || *op != feature.Operation || b.CommandID != q.CommandID || b.TenantID != q.TenantID || b.UserID != q.UserID || b.AnonymousFlowID != q.AnonymousFlowID || b.ActorID != q.ActorID || b.ActorKind != q.ActorKind || b.OperationID != q.OperationID || b.RecordID != q.RecordID || b.LinkMode != q.LinkMode {
		return identity.ForbiddenError{}
	}
	if len(observed.plan) == 0 {
		// The original generation is acknowledged before final output/plan.
		// This arm reads custody only; it cannot become an outcome observation.
		if profile < 1 || profile > 4 || observed.state == nil || *observed.state != "pending" || observed.until == nil || !postgresExactTime(*observed.until) || !postgresExactTime(observed.now) || observed.resultVersion != nil || observed.class != nil || observed.result != nil {
			return identity.UnavailableError{}
		}
		return nil
	}
	receipt, receiptErr := commandReceipt(q, observed, nil)
	if receipt.Outcome == identity.CommitOutcomeInvalid {
		return receiptErr
	}
	plan, err := decodeFeaturePlan(b, [32]byte(observed.fingerprint), observed.plan)
	if err != nil || plan.Feature == nil || *plan.Feature != feature {
		return identity.ForbiddenError{}
	}
	return nil
}
