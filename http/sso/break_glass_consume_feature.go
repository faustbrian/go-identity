package ssohttp

import identityhttp "github.com/faustbrian/go-identity/http"

// NewBreakGlassConsumeFeature explicitly selects only the original-grant
// recovery consume endpoint. Omission leaves it unavailable. Bootstrap,
// issuance, ordinary authentication and policy mutation are not selected.
// All credential and command custody remains with the native owner.
func NewBreakGlassConsumeFeature(c BreakGlassConsumeConfig) (identityhttp.Feature, error) {
	handler, err := NewBreakGlassConsumeHandler(c)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
		Owner: "sso", OperationID: breakGlassConsumeOperation, Handler: handler,
		CSRF:                   identityhttp.CSRFPolicy{Mode: identityhttp.CSRFExactOrigin, RefererFallback: identityhttp.RefererFallbackDeny},
		MaximumSerializedBytes: 4096,
	})
	if err != nil {
		return identityhttp.Feature{}, err
	}
	op.Wire = breakGlassConsumeWire()
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "sso", Operations: []identityhttp.OperationDescriptor{op}})
}
