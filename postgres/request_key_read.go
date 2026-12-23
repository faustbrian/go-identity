package postgres

import (
	"bytes"
	"context"
	"crypto/hmac"
	"encoding/base64"
	"errors"
	"slices"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// ReadPreparedRequestKey observes an existing original-input mapping by its
// initiating key under current exact request-admission policy and the retained
// intent fingerprint key. The native registered owner must authenticate the
// ciphertext and its complete binding before using any source projection.
// Found=false,nil means authorized absence only. Conflicting, corrupt, retired
// or unverifiable mappings return no custody and must not select a new source.
// No transaction, allocation, preparation callback, entropy, journal effect or
// takeover occurs; this observation grants no execution or result authority.
// Returned bytes are caller-owned and must be cleared after use. Pool/inputs
// remain borrowed; concurrent calls honor cancellation and MaximumDuration.
func (c *Coordinator) ReadPreparedRequestKey(ctx context.Context, scope RequestKeyScope, key identity.IdempotencyKey, intent identity.RequestIntent, caller authorization.DecisionContext, feature FeatureRegistration, owner RequestKeyPreparationContributor) (binding RequestKeyPreparationBinding, wire []byte, found bool, err error) {
	return c.readPreparedRequestKey(ctx, scope, key, intent, caller, feature, owner, nil)
}

func (c *Coordinator) readPreparedRequestKey(ctx context.Context, scope RequestKeyScope, key identity.IdempotencyKey, intent identity.RequestIntent, caller authorization.DecisionContext, feature FeatureRegistration, owner RequestKeyPreparationContributor, canonicalLookup *[32]byte) (RequestKeyPreparationBinding, []byte, bool, error) {
	return c.readAuthorizedPreparedRequestKey(ctx, scope, key, intent, caller, feature, canonicalLookup, func() error {
		return c.validateRequestPreparation(scope, feature, owner)
	})
}

// The registered generic feature and typed owner entry points validate their
// exact owner before selecting this shared immutable read.
func (c *Coordinator) readAuthorizedPreparedRequestKey(ctx context.Context, scope RequestKeyScope, key identity.IdempotencyKey, intent identity.RequestIntent, caller authorization.DecisionContext, feature FeatureRegistration, canonicalLookup *[32]byte, validateFeature func() error) (binding RequestKeyPreparationBinding, wire []byte, found bool, err error) {
	return c.readAuthorizedPreparedRequestKeyMode(ctx, scope, key, intent, caller, feature, canonicalLookup, validateFeature, readPrepared)
}

// requestKeyReadMode selects which mapping shape a read accepts.
type requestKeyReadMode uint8

const (
	// readPrepared requires the feature's preparation identity and ciphertext.
	readPrepared requestKeyReadMode = iota
	// readCorrelation requires the preparation identity; ciphertext may be gone.
	readCorrelation
	// readPlain requires a ResolveRequestKey mapping: no preparation identity
	// and no ciphertext. feature is unused.
	readPlain
)

func (c *Coordinator) readAuthorizedPreparedRequestKeyMode(ctx context.Context, scope RequestKeyScope, key identity.IdempotencyKey, intent identity.RequestIntent, caller authorization.DecisionContext, feature FeatureRegistration, canonicalLookup *[32]byte, validateFeature func() error, mode requestKeyReadMode) (binding RequestKeyPreparationBinding, wire []byte, found bool, err error) {
	defer func() {
		if recover() != nil {
			err = identity.UnavailableError{}
		}
		if ctx != nil && ctx.Err() != nil {
			err = ctx.Err()
		}
		if err != nil {
			clear(wire)
			wire = nil
			binding = RequestKeyPreparationBinding{}
		}
	}()
	if ctx == nil || c == nil || c.pool == nil || c.pool.Raw() == nil || c.requestKeys == nil || !validRequestKeyConfig(*c.requestKeys) || !validRequestKeyScope(scope) || c.maximumDuration <= 0 || c.keys.current == 0 {
		return binding, nil, false, invalidRequestKey()
	}
	if validateFeature != nil && validateFeature() != nil {
		return binding, nil, false, invalidRequestKey()
	}
	lookupKey := c.requestKeys.lookupKey()
	defer clear(lookupKey[:])
	if !c.acceptsRequestKeyScope(scope, canonicalLookup != nil) {
		return binding, nil, false, invalidRequestKey()
	}
	var lookup [32]byte
	if canonicalLookup != nil {
		lookup = *canonicalLookup
	} else {
		lookup, err = key.Digest(lookupKey)
		if err != nil {
			return binding, nil, false, invalidRequestKey()
		}
	}
	fields, valid := intent.Fields()
	if !valid {
		return binding, nil, false, invalidRequestKey()
	}
	w, stop := context.WithTimeout(ctx, c.maximumDuration)
	defer stop()
	if w.Err() != nil {
		return binding, nil, false, readFailure(w, w.Err())
	}
	defer func() {
		if w.Err() != nil {
			err = readFailure(w, w.Err())
		}
	}()
	allowed, err := authorizeRequestKey(w, scope, caller, c.requestKeys)
	if err != nil {
		return binding, nil, false, err
	}
	if !allowed {
		return binding, nil, false, identity.ForbiddenError{}
	}
	var raw, digest, safe, preparation, namespace []byte
	var version int64
	var retired bool
	var claimTenant, claimPurpose *string
	// Preparation columns are an opt-in migration. A plain read must work
	// without them, yet still see a prepared mapping, so it reads only a
	// presence marker through the row's JSON form, built once.
	preparationColumns, preparationJoin := `r.request_preparation_identity,
CASE WHEN octet_length(r.request_preparation_ciphertext) BETWEEN 1 AND 1048576 THEN r.request_preparation_ciphertext END`, ""
	if mode == readPlain {
		preparationColumns = `CASE WHEN p.row->>'request_preparation_identity' IS NOT NULL OR p.row->>'request_preparation_ciphertext' IS NOT NULL THEN '\x01'::bytea END,NULL::bytea`
		preparationJoin = `
CROSS JOIN LATERAL (SELECT to_jsonb(r) AS row) p`
	}
	err = c.pool.Raw().QueryRow(w, `SELECT r.command_id,r.fingerprint,r.fingerprint_key_version,
CASE WHEN octet_length(r.safe_fields) BETWEEN 1 AND 65536 THEN r.safe_fields END,
`+preparationColumns+`,
n.key_identity,coalesce(c.retired,false),c.tenant_id,c.purpose
FROM identity.request_key_mappings r`+preparationJoin+`
LEFT JOIN identity.request_key_namespaces n USING(namespace)
LEFT JOIN identity.identity_command_id_claims c ON c.command_id=r.command_id
WHERE r.namespace=$1 AND r.tenant_id=$2 AND r.actor_id=$3 AND r.actor_kind=$4 AND r.method=$5 AND r.route_id=$6 AND r.key_digest=$7`, c.requestKeys.Namespace, string(scope.TenantID), string(scope.ActorID), string(scope.ActorKind), scope.Method, scope.RouteID, lookup[:]).Scan(&raw, &digest, &version, &safe, &preparation, &wire, &namespace, &retired, &claimTenant, &claimPurpose)
	if errors.Is(err, pgx.ErrNoRows) {
		// A missing key must not hide an installed namespace bound to another
		// lookup key. A genuinely unused namespace remains read-only absence.
		err = c.pool.Raw().QueryRow(w, `SELECT key_identity FROM identity.request_key_namespaces WHERE namespace=$1`, c.requestKeys.Namespace).Scan(&namespace)
		if errors.Is(err, pgx.ErrNoRows) {
			return binding, nil, false, nil
		}
		if err != nil {
			return binding, nil, false, readFailure(w, err)
		}
		expected := c.requestNamespaceIdentity()
		if !hmac.Equal(namespace, expected[:]) {
			return binding, nil, false, identity.ConflictError{}
		}
		return binding, nil, false, nil
	}
	if err != nil {
		return binding, nil, false, readFailure(w, err)
	}
	found = true
	if len(raw) != 16 || len(digest) != 32 || version < 1 || version > 4294967295 || len(safe) == 0 || len(safe) > 65536 || mode == readPrepared && len(wire) == 0 || len(wire) > maximumPreparationCiphertext {
		return binding, wire, true, identity.UnavailableError{}
	}
	id, err := identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(raw))
	if err != nil {
		return binding, wire, true, identity.UnavailableError{}
	}
	if retired || claimTenant != nil && (*claimTenant != string(scope.TenantID) || claimPurpose == nil || *claimPurpose != scope.RouteID) {
		return binding, wire, true, identity.ForbiddenError{}
	}
	namespaceIdentity := c.requestNamespaceIdentity()
	if !hmac.Equal(namespace, namespaceIdentity[:]) {
		return binding, wire, true, identity.ConflictError{}
	}
	if mode == readPlain {
		if len(preparation) != 0 || len(wire) != 0 {
			return binding, wire, true, identity.ConflictError{}
		}
	} else if preparationIdentity := requestPreparationIdentity(feature); !hmac.Equal(preparation, preparationIdentity[:]) {
		return binding, wire, true, identity.ConflictError{}
	}
	retained, ok := c.keys.retained[uint32(version)]
	if !ok || retained == ([32]byte{}) {
		return binding, wire, true, identity.UnavailableError{}
	}
	expected, expectedSafe, err := requestIntentFingerprint(scope, fields, c.requestKeys.Policy.PolicyVersion, retained)
	if err != nil {
		return binding, wire, true, err
	}
	if !hmac.Equal(digest, expected[:]) || !bytes.Equal(safe, expectedSafe) {
		return binding, wire, true, identity.ConflictError{}
	}
	return c.requestPreparationBinding(scope, RequestKeyAdmission{CommandID: id, FingerprintKeyVersion: uint32(version)}, feature, expected), wire, true, nil
}

// ReadCommittedPreparedRequestKey reports whether key maps, under the exact
// intent and current request-admission policy, to a command whose journal
// record is committed for the same scope as one of executed. executed lists
// every feature operation the owner may journal for this key's feature, such
// as a suppressed no-op variant; it defaults to feature.Operation. A committed journal
// record is immutable: replaying the original request only returns it and
// never executes the command again. Every other state (absent, pending,
// refused, aborted, retired or unreadable) reports false, so a transport that
// skips a budget on true can never let a skipped call perform new work.
//
// Like ReadPreparedRequestKey it reads only: no transaction, preparation,
// journal write or result disclosure. True grants no execution authority; the
// native owner still authenticates and replays the original request itself.
// Errors report false. Conflicting intent returns the read's conflict error.
func (c *Coordinator) ReadCommittedPreparedRequestKey(ctx context.Context, scope RequestKeyScope, key identity.IdempotencyKey, intent identity.RequestIntent, caller authorization.DecisionContext, feature FeatureRegistration, owner RequestKeyPreparationContributor, executed ...identity.FeatureOperation) (bool, error) {
	if len(executed) == 0 {
		executed = []identity.FeatureOperation{feature.Operation}
	}
	binding, wire, found, err := c.readPreparedRequestKey(ctx, scope, key, intent, caller, feature, owner, nil)
	clear(wire)
	if err != nil || !found {
		return false, err
	}
	return c.committedRequestKeyCommand(ctx, scope, binding.Admission.CommandID, executed)
}

// ReadCommittedRequestKey is ReadCommittedPreparedRequestKey for a key that
// ResolveRequestKey correlated without preparation. A prepared mapping under
// the same key conflicts. executed must name every feature operation the
// owner may journal for the key; with none it reports false.
func (c *Coordinator) ReadCommittedRequestKey(ctx context.Context, scope RequestKeyScope, key identity.IdempotencyKey, intent identity.RequestIntent, caller authorization.DecisionContext, executed ...identity.FeatureOperation) (bool, error) {
	if len(executed) == 0 {
		return false, invalidRequestKey()
	}
	binding, wire, found, err := c.readAuthorizedPreparedRequestKeyMode(ctx, scope, key, intent, caller, FeatureRegistration{}, nil, nil, readPlain)
	clear(wire)
	if err != nil || !found {
		return false, err
	}
	return c.committedRequestKeyCommand(ctx, scope, binding.Admission.CommandID, executed)
}

// committedRequestKeyCommand reports whether id's journal record is committed
// for scope as one of executed.
func (c *Coordinator) committedRequestKeyCommand(ctx context.Context, scope RequestKeyScope, id identity.CommandID, executed []identity.FeatureOperation) (bool, error) {
	if c.commandRead == nil || c.maximumDuration <= 0 || c.maximumDuration > time.Minute {
		return false, coordinatorError()
	}
	bounded, cancel := context.WithTimeout(ctx, c.maximumDuration)
	defer cancel()
	observed, err := c.commandRead(bounded, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil || bounded.Err() != nil {
		return false, readFailure(bounded, err)
	}
	if observed.retired || observed.tenant != string(scope.TenantID) || observed.purpose != scope.RouteID || observed.state == nil || *observed.state != "committed" {
		return false, nil
	}
	recorded, operation, err := decodeObservedScope(observed.scope)
	if err != nil || operation == nil || !slices.Contains(executed, *operation) || recorded.CommandID != id ||
		recorded.TenantID != scope.TenantID || recorded.ActorID != scope.ActorID || recorded.ActorKind != scope.ActorKind || recorded.OperationID != scope.RouteID {
		return false, nil
	}
	q := identity.RecoveryQuery{CommandID: recorded.CommandID, TenantID: recorded.TenantID, UserID: recorded.UserID, AnonymousFlowID: recorded.AnonymousFlowID, ActorID: recorded.ActorID, ActorKind: recorded.ActorKind, OperationID: recorded.OperationID, RecordID: recorded.RecordID, LinkMode: recorded.LinkMode}
	result, err := commandReceipt(q, observed, nil)
	return err == nil && result.Outcome == identity.CommitOutcomeCommitted, nil
}
