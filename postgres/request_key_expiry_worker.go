package postgres

import (
	"context"
	"encoding/base64"
	"strings"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// ExpirableRequestKey names one mapped origin whose command never started:
// its tenant, user actor and command ID, read from the mapping itself.
type ExpirableRequestKey struct {
	TenantID  identity.TenantID
	ActorID   identity.ActorID
	CommandID identity.CommandID
}

// ExpirableRequestKeyPage is one page of SelectExpirableRequestKeys. Keep
// Next for the following call while More is true.
type ExpirableRequestKeyPage struct {
	Keys []ExpirableRequestKey
	Next ExpirableRequestKey
	More bool
}

// SelectExpirableRequestKeys reads, for a trusted worker, at most limit
// (1..64) mappings of feature's route in this coordinator's request-key
// namespace after the cursor, ordered by tenant and command ID, that still hold a sealed
// input and have no command claim. It reads only; ExpireAbandonedRequestKey
// decides each one after its deadline.
func (c *Coordinator) SelectExpirableRequestKeys(ctx context.Context, feature FeatureRegistration, after ExpirableRequestKey, limit int) (ExpirableRequestKeyPage, error) {
	if c == nil || ctx == nil || c.pool == nil || c.requestKeys == nil || limit < 1 || limit > 64 || feature.Operation.OperationID == "" || c.maximumDuration <= 0 || c.maximumDuration > time.Minute {
		return ExpirableRequestKeyPage{}, identity.InvalidInputError{Field: "expirable_request_keys"}
	}
	var tenant *string
	var cursor []byte
	if after != (ExpirableRequestKey{}) {
		if _, err := identity.ParseCommandID(string(after.CommandID)); err != nil || after.TenantID == "" {
			return ExpirableRequestKeyPage{}, identity.InvalidInputError{Field: "expirable_request_keys"}
		}
		value := string(after.TenantID)
		tenant = &value
		cursor, _ = base64.RawURLEncoding.DecodeString(string(after.CommandID))
	}
	call, cancel := context.WithTimeout(ctx, c.maximumDuration)
	defer cancel()
	statement, ok := selectExpirableRequestKeysSQL(feature.Operation.OperationID)
	if !ok {
		return ExpirableRequestKeyPage{}, identity.InvalidInputError{Field: "expirable_request_keys"}
	}
	rows, err := c.pool.Raw().Query(call, statement, c.requestKeys.Namespace, tenant, cursor, limit+1)
	if err != nil {
		return ExpirableRequestKeyPage{}, readFailure(call, err)
	}
	defer rows.Close()
	var page ExpirableRequestKeyPage
	for rows.Next() {
		var tenant, actor string
		var id []byte
		if err := rows.Scan(&tenant, &actor, &id); err != nil {
			return ExpirableRequestKeyPage{}, readFailure(call, err)
		}
		if len(page.Keys) == limit {
			page.More = true
			break
		}
		key := ExpirableRequestKey{TenantID: identity.TenantID(tenant), ActorID: identity.ActorID(actor), CommandID: identity.CommandID(base64.RawURLEncoding.EncodeToString(id))}
		page.Keys = append(page.Keys, key)
		page.Next = key
	}
	if err := rows.Err(); err != nil {
		return ExpirableRequestKeyPage{}, readFailure(call, err)
	}
	return page, nil
}

// selectExpirableRequestKeysSQL puts the route in as a literal, so every plan
// can prove a route-qualified partial index's predicate, such as the
// retained admin password set input index. Only lower-case identifier route
// IDs are accepted, so the literal needs no quoting.
func selectExpirableRequestKeysSQL(route string) (string, bool) {
	if len(route) < 1 || len(route) > 128 || strings.IndexFunc(route, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '.' && r != '-' && r != '_'
	}) >= 0 {
		return "", false
	}
	return `SELECT r.tenant_id,r.actor_id,r.command_id FROM identity.request_key_mappings r
 WHERE r.route_id='` + route + `' AND r.request_preparation_ciphertext IS NOT NULL
 AND r.namespace=$1 AND r.actor_kind='user' AND r.method='POST' AND r.request_preparation_erased_by IS NULL
 AND ($2::text IS NULL OR (r.tenant_id::text,r.command_id)>($2::text,$3::bytea))
 AND NOT EXISTS (SELECT 1 FROM identity.identity_command_id_claims c WHERE c.command_id=r.command_id)
 ORDER BY r.tenant_id,r.command_id LIMIT $4`, true
}

// ExpireAbandonedRequestKey resolves, for a trusted worker, one key from
// SelectExpirableRequestKeys whose command never started. Before its
// immutable preparation deadline it answers InProgressError and changes
// nothing. After it, it commits the same permanent fence as
// ExpirePreparedFeatureCommand (erasing the sealed input with it under
// EraseExpiredRequestInputs) and answers NotCommitted; a lost commit
// acknowledgement or rollback answers UnknownCommitError, and a retry
// re-reads the outcome. A command that started meanwhile answers an
// InProgress result and stays with its ordinary recovery owner. A codec's
// typed refusal, such as an input without a deadline, is returned as is. No caller or query policy is
// involved: the key, its exact binding and its deadline come from the
// mapping and the authenticated native codec.
func (c *Coordinator) ExpireAbandonedRequestKey(ctx context.Context, key ExpirableRequestKey, feature FeatureRegistration, owner RequestKeyExpiryContributor) (identity.CommandResult, error) {
	if c == nil || ctx == nil || c.pool == nil || c.requestKeys == nil || owner == nil || c.maximumDuration <= 0 || c.maximumDuration > time.Minute {
		return identity.CommandResult{}, coordinatorError()
	}
	if _, err := identity.ParseCommandID(string(key.CommandID)); err != nil || key.TenantID == "" || key.ActorID == "" {
		return identity.CommandResult{}, identity.InvalidInputError{Field: "expirable_request_key"}
	}
	ctx, stop := context.WithTimeout(ctx, c.maximumDuration)
	defer stop()
	q := identity.RecoveryQuery{CommandID: key.CommandID, TenantID: key.TenantID, ActorID: key.ActorID, ActorKind: authorization.SubjectUser, OperationID: feature.Operation.OperationID}
	if err := c.validateRequestPreparation(c.requestPreparationScope(q), feature, owner); err != nil {
		return identity.CommandResult{}, err
	}
	input, wire, err := c.readRequestPreparationMode(ctx, c.pool.Raw(), q, feature, feature, commandObservation{}, true, true)
	defer clear(wire)
	if err != nil {
		return identity.CommandResult{}, err
	}
	original, deadline, err := restoreRequestKeyExpiry(ctx, owner, input, wire)
	if err != nil {
		return identity.CommandResult{}, err
	}
	unknown := featureOutcome(original, &feature.Operation, identity.CommitOutcomeUnknown, 0)
	if original.CommandID != input.Admission.CommandID || original.TenantID != input.Scope.TenantID || original.ActorID != input.Scope.ActorID || original.ActorKind != input.Scope.ActorKind || original.OperationID != input.Scope.RouteID || original.SchemaID != feature.Operation.SchemaID || original.SchemaVersion != feature.Operation.SchemaVersion || unknown.Validate() != nil {
		return identity.CommandResult{}, identity.ForbiddenError{}
	}
	exclusive, err := requestKeyExpiryDeadline(deadline)
	if err != nil {
		return identity.CommandResult{}, err
	}
	// Before the deadline the key is live: say so, so an unknown fence
	// outcome below is never mistaken for it.
	var now time.Time
	if err := c.pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return identity.CommandResult{}, readFailure(ctx, err)
	}
	if now.Before(exclusive) {
		return identity.CommandResult{}, identity.InProgressError{CommandID: original.CommandID, RetryAfter: exclusive.Sub(now)}
	}
	return c.fenceExpiredRequestKey(ctx, input, original, deadline, exclusive, wire, feature, unknown, func() (identity.CommandResult, error) {
		return featureOutcome(original, &feature.Operation, identity.CommitOutcomeInProgress, 0), nil
	})
}
