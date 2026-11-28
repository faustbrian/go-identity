package impersonationpostgres

import (
	"fmt"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
	"github.com/faustbrian/go-identity/session"
)

// KeyedRequestInput correlates one pending grant request. RequiredApprovals
// must equal the selected policy; the caller cannot choose a weaker quorum.
// Network is evidence of this attempt, not part of the original grant intent.
type KeyedRequestInput struct {
	Authentication    Authentication
	Target            identity.UserID
	Scope             impersonation.Scope
	Reason            impersonation.Reason
	Duration          time.Duration
	RequiredApprovals int
	Network           string
	Key               identity.IdempotencyKey
}

func (KeyedRequestInput) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("impersonation.KeyedRequestInput(redacted)"))
}

func (KeyedRequestInput) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }
func (KeyedRequestInput) MarshalText() ([]byte, error) { return nil, session.ErrSecretSerialization }

func keyedRequestIntent(configurationID string, policy impersonation.Policy, input KeyedRequestInput) (identity.RequestIntent, error) {
	if input.RequiredApprovals < 1 || input.RequiredApprovals != policy.RequiredApprovals() {
		return identity.RequestIntent{}, impersonation.ErrInvalidInput
	}
	return keyedGrantIntent(configurationID, policy, input.Target, input.Scope, input.Reason, input.Duration)
}

func keyedGrantIntent(configurationID string, policy impersonation.Policy, target identity.UserID, scope impersonation.Scope, reasonValue impersonation.Reason, duration time.Duration) (identity.RequestIntent, error) {
	permissions := scope.Permissions()
	if !validStorageID(configurationID) || !validStorageID(string(target)) || len(permissions) == 0 ||
		reasonValue.StorageText() == "" || duration < time.Second || duration > impersonation.MaximumDuration || policy.Version() == 0 {
		return identity.RequestIntent{}, impersonation.ErrInvalidInput
	}
	reason := reasonValue.Digest()
	fields := make([]identity.FeatureField, 0, 6+len(permissions))
	fields = append(fields,
		identity.FeatureField{Name: "impersonation.configuration-id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: configurationID}},
		identity.FeatureField{Name: "impersonation.policy-id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: policy.ID()}},
		identity.FeatureField{Name: "impersonation.target-id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(target)}},
		identity.FeatureField{Name: "impersonation.request-reason", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: reason[:]}},
		identity.FeatureField{Name: "impersonation.duration-ns", Value: identity.FeatureValue{Kind: identity.FeatureInt64, Int64: int64(duration)}},
		identity.FeatureField{Name: "impersonation.required-approvals", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: uint64(policy.RequiredApprovals())}},
	)
	// Scope already sorts and copies exactly once. Ordinals provide a bounded
	// injective encoding even when permission text contains punctuation.
	for i, permission := range permissions {
		fields = append(fields, identity.FeatureField{
			Name: "impersonation.permission.p" + strconv.Itoa(i), Value: identity.FeatureValue{Kind: identity.FeatureText, Text: permission},
		})
	}
	return identity.NewRequestIntent(fields)
}
