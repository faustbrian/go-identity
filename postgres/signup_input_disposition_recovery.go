package postgres

import (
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

// ReadSignupKeyWithoutInput identifies a candidate for committed recovery by an
// exact original signup key and fingerprint, without selecting input for
// execution or assigning a command. Missing input alone is not disposition;
// QueryDisposedSignupInput and original-browser verification still must succeed.
func (c *Coordinator) ReadSignupKeyWithoutInput(ctx context.Context, scope RequestKeyScope, key identity.IdempotencyKey, intent identity.RequestIntent, caller authorization.DecisionContext, feature FeatureRegistration, owner RequestKeyPreparationContributor) (identity.CommandID, error) {
	if scope.Method != "POST" || scope.RouteID != signupOutputPurpose || feature != signupInputFeatureRegistration {
		return "", invalidPreparation()
	}
	binding, wire, found, err := c.readAuthorizedPreparedRequestKeyMode(ctx, scope, key, intent, caller, feature, nil, func() error {
		return c.validateRequestPreparation(scope, feature, owner)
	}, readCorrelation)
	defer clear(wire)
	if err != nil {
		return "", err
	}
	if !found || len(wire) > 0 {
		return "", identity.ForbiddenError{}
	}
	return binding.Admission.CommandID, nil
}

// QueryDisposedSignupInput reads only the sealed browser proof for the exact
// original committed password signup input with the durable disposition admitted by
// UserAnonymizeSignupInputMigrationSource. It requires the same original query
// scope, current CommandQueryPolicy and registered input owner as
// QueryRequestPreparation. It never treats a missing input as disposition proof.
// Intact or unenrolled input yields no proof; denied, corrupt or unverifiable
// custody returns an error. Neither outcome grants execution or disclosure.
//
// The native password owner must separately authenticate possession of the
// original browser using the proof before returning any result. This read
// never selects the original input, issues credentials or reconciles work.
// The caller owns and clears the sealed proof. Earlier deadlines apply.
func (c *Coordinator) QueryDisposedSignupInput(ctx context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext, feature FeatureRegistration, owner RequestKeyPreparationContributor) (binding RequestKeyPreparationBinding, proof []byte, err error) {
	zero := RequestKeyPreparationBinding{}
	scope := c.requestPreparationScope(q)
	if ctx == nil || c == nil || c.pool == nil || c.pool.Raw() == nil || c.commandRead == nil || c.requestKeys == nil ||
		!validRequestKeyConfig(*c.requestKeys) || c.queryPolicy == nil || !validCommandQueryPolicy(*c.queryPolicy) ||
		c.maximumDuration <= 0 || c.maximumDuration > time.Minute || !validRequestKeyScope(scope) || scope.Method != "POST" ||
		q.OperationID != signupOutputPurpose || q.UserID != "" || q.AnonymousFlowID == "" || q.RecordID != "" || q.LinkMode != 0 ||
		c.validateRequestPreparation(scope, feature, owner) != nil || requestPreparationIdentity(feature) != signupInputPreparationIdentity {
		return zero, nil, invalidPreparation()
	}
	if _, err := identity.ParseCommandID(string(q.CommandID)); err != nil || !validQuerySubject(q) {
		return zero, nil, invalidPreparation()
	}
	ctx, stop := context.WithTimeout(ctx, c.maximumDuration)
	defer stop()
	defer func() {
		if recover() != nil {
			err = identity.UnavailableError{}
		}
		if ctx.Err() != nil {
			err = readFailure(ctx, ctx.Err())
		}
		if err != nil {
			binding = zero
			clear(proof)
			proof = nil
		}
	}()
	if ctx.Err() != nil {
		return zero, nil, readFailure(ctx, ctx.Err())
	}
	allowed, policyErr := c.authorizeCommandQuery(ctx, q, caller)
	// Like QueryRequestPreparation, denied and missing valid queries perform
	// the same original-command observation before any custody is disclosed.
	observed, observeErr := c.commandRead(ctx, q.CommandID)
	if observeErr != nil && !errors.Is(observeErr, pgx.ErrNoRows) || ctx.Err() != nil {
		return zero, nil, readFailure(ctx, observeErr)
	}
	if policyErr != nil {
		return zero, nil, identity.UnavailableError{}
	}
	if !allowed {
		return zero, nil, identity.ForbiddenError{}
	}
	if errors.Is(observeErr, pgx.ErrNoRows) {
		return zero, nil, identity.ForbiddenError{}
	}
	if err := requestPreparationClaimScope(q, feature, observed, 0); err != nil {
		return zero, nil, err
	}
	receipt, receiptErr := commandReceipt(q, observed, nil)
	if receiptErr != nil {
		return zero, nil, receiptErr
	}
	if receipt.Outcome != identity.CommitOutcomeCommitted {
		return zero, nil, identity.ForbiddenError{}
	}
	if observed.fingerprintKeyVersion < 1 || observed.fingerprintKeyVersion > math.MaxUint32 {
		return zero, nil, identity.UnavailableError{}
	}
	if key, ok := c.keys.retained[uint32(observed.fingerprintKeyVersion)]; !ok || key == ([32]byte{}) {
		return zero, nil, identity.UnavailableError{}
	}
	id, _ := base64.RawURLEncoding.DecodeString(string(q.CommandID))
	var evidence signupInputDispositionEvidence
	err = c.pool.Raw().QueryRow(ctx, querySignupInputDispositionSQL,
		id, c.requestKeys.Namespace, string(scope.TenantID), string(scope.ActorID), string(scope.ActorKind), scope.RouteID,
		observed.scope, observed.fingerprint, observed.fingerprintKeyVersion, observed.plan, observed.result,
	).Scan(&evidence.safe, &evidence.digest, &evidence.keyVersion, &evidence.preparation, &evidence.namespace,
		&evidence.ciphertext, &evidence.marker, &evidence.admitted, &evidence.proof)
	if errors.Is(err, pgx.ErrNoRows) && ctx.Err() == nil {
		return zero, nil, identity.ForbiddenError{}
	}
	if err != nil {
		clear(evidence.proof)
		return zero, nil, readFailure(ctx, err)
	}
	disposed, err := c.validateSignupInputDispositionEvidence(scope, evidence)
	if err != nil || !disposed {
		clear(evidence.proof)
		return zero, nil, err
	}
	policy, err := preparationRequestPolicy(scope, evidence.safe)
	if err != nil {
		clear(evidence.proof)
		return zero, nil, err
	}
	return RequestKeyPreparationBinding{Namespace: c.requestKeys.Namespace, Scope: scope, Feature: feature,
		Admission:     RequestKeyAdmission{CommandID: q.CommandID, FingerprintKeyVersion: uint32(evidence.keyVersion)},
		PolicyVersion: policy, IntentDigest: [32]byte(evidence.digest)}, evidence.proof, nil
}

type signupInputDispositionEvidence struct {
	safe, digest, preparation, namespace, marker, proof []byte
	keyVersion                                          int64
	ciphertext, admitted                                bool
}

func (c *Coordinator) validateSignupInputDispositionEvidence(scope RequestKeyScope, evidence signupInputDispositionEvidence) (bool, error) {
	expectedNamespace := c.requestNamespaceIdentity()
	if evidence.keyVersion < 1 || evidence.keyVersion > math.MaxUint32 || len(evidence.digest) != 32 ||
		!hmac.Equal(evidence.namespace, expectedNamespace[:]) {
		return false, identity.UnavailableError{}
	}
	if key, ok := c.keys.retained[uint32(evidence.keyVersion)]; !ok || key == ([32]byte{}) {
		return false, identity.UnavailableError{}
	}
	if _, err := preparationRequestPolicy(scope, evidence.safe); err != nil {
		return false, err
	}
	if len(evidence.preparation) == 0 && !evidence.ciphertext && len(evidence.marker) == 0 {
		if len(evidence.proof) == 0 {
			return false, nil
		}
		return false, identity.UnavailableError{}
	}
	if !hmac.Equal(evidence.preparation, signupInputPreparationIdentity[:]) {
		return false, identity.UnavailableError{}
	}
	if len(evidence.marker) == 0 && evidence.ciphertext {
		if len(evidence.proof) == 0 {
			return false, nil
		}
		return false, identity.UnavailableError{}
	}
	if len(evidence.marker) != 16 || evidence.ciphertext || !evidence.admitted || len(evidence.proof) == 0 || len(evidence.proof) > maximumSignupDispositionProof {
		return false, identity.UnavailableError{}
	}
	return true, nil
}

// The immutable mapping marker was guarded against its exact positive signup
// registration and committed anonymization admission. Recheck that durable
// relationship, not today's hold, user version or cascade state: later lawful
// lifecycle progress cannot change which input was disposed. Claim and plan
// comparisons fence the preliminary observation without reading ciphertext.
const querySignupInputDispositionSQL = `SELECT
 r.safe_fields,r.fingerprint,r.fingerprint_key_version,r.request_preparation_identity,n.key_identity,
 r.request_preparation_ciphertext IS NOT NULL,r.request_preparation_erased_by,
 EXISTS(SELECT 1 FROM identity.registration_bindings b
  JOIN identity.user_anonymize_cascades a ON (a.tenant_id,a.user_id)=(b.tenant_id,b.user_id)
  JOIN identity.user_anonymize_consumers m ON (m.tenant_id,m.cascade_id,m.generation)=(a.tenant_id,a.cascade_id,a.generation)
  JOIN identity.commands o ON (o.tenant_id,o.purpose,o.command_id)=(a.tenant_id,a.operation,a.command_key)
  WHERE (b.tenant_id,b.purpose,b.command_id)=(r.tenant_id,r.route_id,r.command_id)
  AND b.user_id IS NOT NULL AND b.identifier_id IS NOT NULL AND b.credential_id IS NOT NULL
  AND a.command_key=r.request_preparation_erased_by AND a.operation='identity.user.anonymize'
  AND a.manifest_version='` + userAnonymizeConsumerManifestV1 + `' AND m.consumer_id='` + passwordOutputConsumer + `'
  AND o.state='committed' AND o.terminal_class='committed'),
 CASE WHEN octet_length(r.signup_input_recovery_ciphertext) BETWEEN 1 AND 4096 THEN r.signup_input_recovery_ciphertext END
 FROM identity.request_key_mappings r
 JOIN identity.request_key_namespaces n USING(namespace)
 JOIN identity.identity_command_id_claims c ON (c.command_id,c.tenant_id,c.purpose)=(r.command_id,r.tenant_id,r.route_id)
 JOIN identity.commands j ON (j.command_id,j.tenant_id,j.purpose)=(c.command_id,c.tenant_id,c.purpose)
 WHERE r.command_id=$1 AND r.namespace=$2 AND r.tenant_id=$3 AND r.actor_id=$4 AND r.actor_kind=$5 AND r.route_id=$6
 AND r.method='POST' AND NOT c.retired AND c.safe_fields=$7 AND c.fingerprint=$8 AND c.fingerprint_key_version=$9
 AND j.command_plan=$10 AND j.result=$11 AND j.result_version=1 AND j.state='committed' AND j.terminal_class='committed'`
