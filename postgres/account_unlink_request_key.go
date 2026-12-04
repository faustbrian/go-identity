package postgres

import (
	"bytes"
	"context"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

const accountUnlinkRequestKeyOperation = "identity.account.unlink"

// ResolveAccountUnlinkKey adopts the exact enlisted unlink owner's encrypted
// original inputs in the existing request-key store. The caller must be a
// currently authenticated self user. The owner performs bounded original
// admission before sealing inputs for a new key. This method does not admit
// execution or recover a result; the native unlink Work remains authoritative.
// It returns owned ciphertext, which callers must authenticate and clear.
func (o *AccountUnlinkUnitOfWork) ResolveAccountUnlinkKey(ctx context.Context, key identity.IdempotencyKey, intent identity.RequestIntent, caller authorization.DecisionContext) (RequestKeyPreparationBinding, []byte, error) {
	scope, feature, owner, err := o.accountUnlinkRequestKey(caller)
	if err != nil {
		return RequestKeyPreparationBinding{}, nil, err
	}
	prep := &requestKeyPreparation{owner: owner, feature: feature, identity: requestPreparationIdentity(feature)}
	defer func() {
		clear(prep.ciphertext)
		clear(prep.storedCiphertext)
	}()
	if _, err := o.coordinator.resolveRequestKey(ctx, scope, key, intent, caller, prep); err != nil {
		return RequestKeyPreparationBinding{}, nil, err
	}
	return prep.binding, bytes.Clone(prep.storedCiphertext), nil
}

// ReadAccountUnlinkKey locates only the exact existing mapping, with no
// allocation or original-input callback. A new authenticated session may use
// it to find a prior command, not to assume its original mutation authority.
// False with no error means authorized absence, not a command outcome.
func (o *AccountUnlinkUnitOfWork) ReadAccountUnlinkKey(ctx context.Context, key identity.IdempotencyKey, intent identity.RequestIntent, caller authorization.DecisionContext) (RequestKeyPreparationBinding, []byte, bool, error) {
	scope, feature, _, err := o.accountUnlinkRequestKey(caller)
	if err != nil {
		return RequestKeyPreparationBinding{}, nil, false, err
	}
	return o.coordinator.readAuthorizedPreparedRequestKey(ctx, scope, key, intent, caller, feature, nil, nil)
}

func (o *AccountUnlinkUnitOfWork) accountUnlinkRequestKey(caller authorization.DecisionContext) (RequestKeyScope, FeatureRegistration, requestKeyPreparer, error) {
	if o == nil || o.coordinator == nil || o.coordinator.requestKeys == nil || o.repository == nil || o.provider == nil {
		return RequestKeyScope{}, FeatureRegistration{}, nil, invalidRequestKey()
	}
	owner, ok := o.provider.(requestKeyPreparer)
	if !ok || o.provider.Descriptor() != accountUnlinkOwnerDescriptor() {
		return RequestKeyScope{}, FeatureRegistration{}, nil, invalidRequestKey()
	}
	r := caller.Request
	scope := RequestKeyScope{TenantID: identity.TenantID(r.Tenant), ActorID: identity.ActorID(r.Subject.ID), ActorKind: r.Subject.Kind, Method: "POST", RouteID: accountUnlinkRequestKeyOperation}
	if !validRequestKeyScope(scope) || r.Subject.Kind != authorization.SubjectUser || r.Action != accountUnlinkRequestKeyOperation ||
		r.Resource.Type != "identity.request-admission" || r.Resource.ID != accountUnlinkRequestKeyOperation {
		return RequestKeyScope{}, FeatureRegistration{}, nil, identity.ForbiddenError{}
	}
	// This identifies the typed custody encoding, not a generic feature
	// execution registration. Compare against the same immutable identity on read.
	feature := FeatureRegistration{Contributor: accountUnlinkOwnerDescriptor(), Operation: identity.FeatureOperation{
		Owner: "identity", OperationID: accountUnlinkRequestKeyOperation, SchemaID: "identity-account-unlink-key", SchemaVersion: 1,
	}}
	return scope, feature, owner, nil
}
