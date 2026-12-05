package postgres

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// UserAnonymizeKeyRequest selects the original target and reason for a keyed
// anonymization. PolicyID comes from trusted backend configuration. The
// service selects retention and observes legal hold, never the caller.
type UserAnonymizeKeyRequest struct {
	IdempotencyKey identity.IdempotencyKey
	UserID         identity.UserID
	Reason         identity.PolicyReason
	PolicyID       string
}

// Format withholds the request key and the administrative target.
func (UserAnonymizeKeyRequest) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("postgres.UserAnonymizeKeyRequest(redacted)"))
}

// ResolveUserAnonymizeKey freezes one original command for an authenticated
// administrator, target and request key. It checks current target and separate
// key-admission policy before returning custody. A matching retry returns the
// original observed versions even after the target changes; different intent
// with the same scoped key conflicts. Unknown acknowledgement returns no
// command. It never issues a password proof, opens a command, or changes the
// target. Use Recover to check its outcome before requesting an effect again.
// Install RequestKeyPreparationMigrationSource after RequestKeyMigrationSource.
func (s *UserAnonymizeService[Authentication]) ResolveUserAnonymizeKey(ctx context.Context, input UserAnonymizeKeyRequest, caller authorization.DecisionContext) (identity.Command, error) {
	if ctx == nil || s == nil || s.owner == nil || s.owner.repository == nil || s.owner.coordinator == nil ||
		input.IdempotencyKey == (identity.IdempotencyKey{}) || !queryScopeText(input.PolicyID) || !queryScopeText(string(input.UserID)) ||
		len(input.Reason) == 0 || len(input.Reason) > 512 {
		return identity.Command{}, invalidRequestKey()
	}
	c := s.owner.coordinator
	if c.admissionPolicy == nil || c.requestKeys == nil || c.maximumDuration <= 0 {
		return identity.Command{}, identity.UnavailableError{}
	}
	r := caller.Request
	scope := RequestKeyScope{TenantID: identity.TenantID(r.Tenant), ActorID: identity.ActorID(r.Subject.ID), ActorKind: r.Subject.Kind, Method: "POST", RouteID: identity.UserAnonymizeOperation}
	if !boundedQueryCaller(caller) || !validRequestKeyScope(scope) || scope.ActorKind != authorization.SubjectUser || scope.ActorID == identity.ActorID(input.UserID) ||
		r.Action != authorization.Action(scope.RouteID) || r.Resource.Type != "identity.user" || r.Resource.ID != authorization.ResourceID(input.UserID) ||
		caller.PolicyRevision != authorization.Revision(c.admissionPolicy.PolicyVersion) {
		return identity.Command{}, identity.ForbiddenError{}
	}
	intent, err := identity.NewRequestIntent([]identity.FeatureField{
		{Name: "anonymize.target", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(input.UserID)}},
		{Name: "anonymize.reason", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(input.Reason)}},
		{Name: "anonymize.policy", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: input.PolicyID}},
		{Name: "anonymize.policy-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: c.admissionPolicy.PolicyVersion}},
		{Name: "anonymize.retention-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: s.owner.retention}},
		{Name: "anonymize.manifest", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: s.manifest[:]}},
	})
	if err != nil {
		return identity.Command{}, err
	}
	work, cancel := context.WithTimeout(ctx, c.maximumDuration)
	defer cancel()
	binding := identity.CommandBinding{TenantID: scope.TenantID, UserID: input.UserID, ActorID: scope.ActorID, ActorKind: scope.ActorKind,
		OperationID: identity.UserAnonymizeOperation, SchemaID: identity.UserAnonymizeSchema, SchemaVersion: 1,
		PolicyID: input.PolicyID, PolicyVersion: c.admissionPolicy.PolicyVersion}
	allowed, err := authorizeCommandObservation(work, creationRecoveryQuery(binding), caller, c.admissionPolicy, true)
	if work.Err() != nil {
		return identity.Command{}, readFailure(work, work.Err())
	}
	if err != nil {
		return identity.Command{}, err
	}
	if !allowed {
		return identity.Command{}, identity.ForbiddenError{}
	}
	keyCaller := caller.Clone()
	// This separate policy owns key admission; the caller's revision was
	// already checked against the exact target policy above.
	keyCaller.PolicyRevision = authorization.Revision(c.requestKeys.Policy.PolicyVersion)
	keyCaller.Request.Resource = authorization.Resource{Type: "identity.request-admission", ID: authorization.ResourceID(scope.RouteID)}
	feature := FeatureRegistration{Contributor: s.owner.repository.Descriptor(), Operation: identity.FeatureOperation{
		Owner: "identity", OperationID: identity.UserAnonymizeOperation, SchemaID: "identity-user-anonymize-key", SchemaVersion: 1,
	}}
	owner := &userAnonymizeKeyPreparation[Authentication]{service: s, binding: binding, reason: input.Reason, caller: caller}
	prepared := &requestKeyPreparation{owner: owner, feature: feature, identity: requestPreparationIdentity(feature)}
	defer func() {
		clear(prepared.ciphertext)
		clear(prepared.storedCiphertext)
	}()
	admission, err := c.resolveRequestKey(work, scope, input.IdempotencyKey, intent, keyCaller, prepared)
	if err != nil {
		var unavailable identity.UnavailableError
		if owner.rejected != nil && work.Err() == nil && errors.As(err, &unavailable) {
			return identity.Command{}, owner.rejected
		}
		return identity.Command{}, err
	}
	if work.Err() != nil {
		return identity.Command{}, readFailure(work, work.Err())
	}
	binding.CommandID, binding.CorrelationID = admission.CommandID, string(admission.CommandID)
	spec := identity.UserAnonymizeCommandSpec{Binding: binding, Reason: input.Reason, RetentionPolicyVersion: s.owner.retention, ConsumerManifestSHA256: s.manifest}
	return openAnonymizePreparation(c.keys.retained[admission.FingerprintKeyVersion], prepared.binding, prepared.storedCiphertext, spec)
}

type userAnonymizeKeyPreparation[A any] struct {
	service  *UserAnonymizeService[A]
	binding  identity.CommandBinding
	reason   identity.PolicyReason
	caller   authorization.DecisionContext
	rejected error
}

func (p *userAnonymizeKeyPreparation[A]) PrepareRequestKey(ctx context.Context, b RequestKeyPreparationBinding, _ identity.RequestIntent) ([]byte, error) {
	binding := p.binding
	binding.CommandID, binding.CorrelationID = b.Admission.CommandID, string(b.Admission.CommandID)
	command, err := p.service.Prepare(ctx, binding, p.reason, p.caller)
	if err != nil {
		p.rejected = err
		return nil, err
	}
	spec, ok := command.UserAnonymize()
	if !ok || spec.Binding != binding {
		return nil, identity.UnavailableError{}
	}
	key := p.service.owner.coordinator.keys.retained[b.Admission.FingerprintKeyVersion]
	aead, err := requestPreparationCipher(key, b.Admission.CommandID, anonymizePreparationDomain)
	if err != nil {
		return nil, err
	}
	// These are the only primary observations. The rest of the original intent
	// is authenticated by the coordinator's scoped request fingerprint.
	var data [anonymizePreparationBytes]byte
	binary.BigEndian.PutUint64(data[:8], spec.ExpectedUserVersion)
	binary.BigEndian.PutUint64(data[8:16], spec.ExpectedAuthorityVersion)
	binary.BigEndian.PutUint64(data[16:24], spec.ExpectedPrivacyEpoch)
	binary.BigEndian.PutUint64(data[24:], spec.ExpectedLegalHoldVersion)
	return aead.Seal(nil, nil, data[:], requestPreparationAAD(b)), nil
}

const (
	anonymizePreparationDomain = "golib.identity.user-anonymize-versions.v1\x00"
	anonymizePreparationBytes  = 32
)

func openAnonymizePreparation(key [32]byte, b RequestKeyPreparationBinding, sealed []byte, original identity.UserAnonymizeCommandSpec) (identity.Command, error) {
	aead, err := requestPreparationCipher(key, b.Admission.CommandID, anonymizePreparationDomain)
	if err != nil || len(sealed) != anonymizePreparationBytes+aead.Overhead() {
		return identity.Command{}, identity.UnavailableError{}
	}
	data, err := aead.Open(nil, nil, sealed, requestPreparationAAD(b))
	if err != nil || len(data) != anonymizePreparationBytes {
		return identity.Command{}, identity.UnavailableError{}
	}
	defer clear(data)
	original.ExpectedUserVersion = binary.BigEndian.Uint64(data[:8])
	original.ExpectedAuthorityVersion = binary.BigEndian.Uint64(data[8:16])
	original.ExpectedPrivacyEpoch = binary.BigEndian.Uint64(data[16:24])
	original.ExpectedLegalHoldVersion = binary.BigEndian.Uint64(data[24:])
	command, err := identity.NewUserAnonymizeCommand(original)
	if err != nil {
		return identity.Command{}, identity.UnavailableError{}
	}
	return command, nil
}
