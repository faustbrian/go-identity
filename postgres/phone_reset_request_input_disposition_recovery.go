package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// QueryDisposedPhoneResetRequestByKey returns only the original committed
// metadata for an exact, currently authorized keyed phone reset whose input was
// disposed under the original subject's Password admission. Caller must have
// trusted request-admission scope. The native request intent must cover the
// original browser custody and complete request. Missing ciphertext alone
// proves nothing. This path does not allocate, open input, or recover pending
// work, and cannot deliver SMS or create another grant.
func (c *Coordinator) QueryDisposedPhoneResetRequestByKey(ctx context.Context, scope RequestKeyScope, key identity.IdempotencyKey, intent identity.RequestIntent, caller authorization.DecisionContext, feature FeatureRegistration, owner RequestKeyPreparationContributor) (CommandRecord, error) {
	var zero CommandRecord
	if ctx == nil || c == nil || c.maximumDuration <= 0 || c.maximumDuration > time.Minute ||
		scope.Method != "POST" || scope.RouteID != phoneResetRequestOutputPurpose ||
		scope.ActorKind != authorization.SubjectServiceAccount || feature != phoneResetRequestInputRegistration {
		return zero, invalidPreparation()
	}
	ctx, cancel := context.WithTimeout(ctx, c.maximumDuration)
	defer cancel()
	mapping, wire, found, err := c.readAuthorizedPreparedRequestKeyMode(ctx, scope, key, intent, caller, feature, nil, func() error {
		return c.validateRequestPreparation(scope, feature, owner)
	}, readCorrelation)
	retainedInput := len(wire) != 0
	clear(wire)
	if err != nil {
		return zero, err
	}
	if !found || retainedInput {
		return zero, identity.ConflictError{}
	}
	commandID := mapping.Admission.CommandID
	raw, err := base64.RawURLEncoding.Strict().DecodeString(string(commandID))
	if err != nil || len(raw) != 16 {
		return zero, identity.UnavailableError{}
	}
	var user string
	err = c.pool.Raw().QueryRow(ctx, queryPhoneResetRequestInputDispositionSQL, string(scope.TenantID), raw,
		mapping.Namespace, phoneResetRequestInputIdentity[:], mapping.IntentDigest[:],
		int64(mapping.Admission.FingerprintKeyVersion), string(scope.ActorID)).Scan(&user)
	if errors.Is(err, pgx.ErrNoRows) && ctx.Err() == nil {
		return zero, identity.ConflictError{}
	}
	if err != nil || ctx.Err() != nil {
		return zero, readFailure(ctx, err)
	}
	q := identity.RecoveryQuery{
		CommandID: commandID, TenantID: scope.TenantID, UserID: identity.UserID(user), RecordID: string(commandID),
		ActorID: scope.ActorID, ActorKind: scope.ActorKind, OperationID: scope.RouteID,
	}
	current := caller.Clone()
	current.Request.Resource = authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(user)}
	result, err := c.queryCommandReceiptChecked(ctx, q, current, func(observed commandObservation) error {
		return requestPreparationClaimScope(q, feature, observed, 0)
	})
	if err != nil {
		return zero, err
	}
	if result.Outcome != identity.CommitOutcomeCommitted || result.Feature == nil || result.Feature.Operation != feature.Operation {
		return zero, identity.ConflictError{}
	}
	return commandRecord(result), nil
}

// The mapping lookup is by globally unique command. The disposition marker
// must name the actual committed anonymization admission, not merely a
// ciphertext-free row. Its retained subject must later match the original
// request's exact committed journal under current command-query policy.
const queryPhoneResetRequestInputDispositionSQL = `SELECT a.user_id
 FROM identity.request_key_mappings m
 JOIN identity.user_anonymize_cascades a ON a.tenant_id=m.tenant_id
 AND a.operation='identity.user.anonymize' AND a.command_key=m.request_preparation_erased_by
 JOIN identity.user_anonymize_consumers n ON (n.tenant_id,n.cascade_id,n.generation)=(a.tenant_id,a.cascade_id,a.generation)
 JOIN identity.commands o ON (o.tenant_id,o.purpose,o.command_id)=(a.tenant_id,a.operation,a.command_key)
 WHERE m.tenant_id=$1 AND m.command_id=$2 AND m.namespace=$3
 AND m.request_preparation_identity=$4 AND m.fingerprint=$5 AND m.fingerprint_key_version=$6
 AND m.actor_id=$7 AND m.actor_kind='service-account' AND m.method='POST' AND m.route_id='` + phoneResetRequestOutputPurpose + `'
 AND m.request_preparation_ciphertext IS NULL AND m.request_preparation_erased_by IS NOT NULL
 AND a.manifest_version='` + userAnonymizeConsumerManifestV1 + `' AND n.consumer_id='` + passwordOutputConsumer + `'
 AND o.state='committed' AND o.terminal_class='committed'`
