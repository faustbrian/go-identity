package ssohttp

import identityhttp "github.com/faustbrian/go-identity/http"

// NewBreakGlassIssueFeature explicitly selects only the keyed original-cookie
// browser issuance route and its reveal-once wire. The raw native-backed handler
// retains current session, original stored synchronizer, exact HTTPS origin,
// shared administrative admission and disclosure controls. No consume, recovery
// session or policy-update route is selected; the direct/rotate API is unchanged.
// Dependencies remain caller-owned for the feature's lifetime.
func NewBreakGlassIssueFeature(c BreakGlassIssueConfig) (identityhttp.Feature, error) {
	handler, err := NewBreakGlassIssueHandler(c)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	cookie, err := c.Cookie.DeletionAttributes()
	if err != nil {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
		Owner: "sso", OperationID: breakGlassIssueOperation, Handler: handler,
		// #nosec G101 -- CSRF header name and policy, not a credential.
		CSRF: identityhttp.CSRFPolicy{
			Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token",
			RefererFallback: identityhttp.RefererFallbackDeny,
		},
		MaximumSerializedBytes: 4096,
	})
	if err != nil {
		return identityhttp.Feature{}, err
	}
	op.Wire = breakGlassIssueWire(cookie.Name)
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "sso", Operations: []identityhttp.OperationDescriptor{op}})
}
