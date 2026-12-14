package passwordhttp

import identityhttp "github.com/faustbrian/go-identity/http"

// NewFirstPasswordFeature explicitly selects only the original Email OTP
// bearer-only keyed first-password operation and its exact wire contract.
// Omission exposes neither route nor metadata. Construction performs no IO;
// missing native owners or incompatible policy return no partial feature.
// This standalone contribution has the identity/password owner: do not combine
// it with another independently selected contribution under the same owner.
// Other password operations, cookie authentication, OAuth and reset/admin proof
// variants are not selected. Borrowed native owners must outlive requests.
func NewFirstPasswordFeature(c FirstPasswordConfig) (identityhttp.Feature, error) {
	return NewFirstPasswordFeatureWithMiddleware(c, nil)
}

// NewFirstPasswordFeatureWithMiddleware preserves the strict handler's typed
// bounded stages and original custody. Hooks cannot replace the original input
// or grant current source/action authority; the native owner retains all
// password screening, OTP consumption and durable transaction responsibilities.
func NewFirstPasswordFeatureWithMiddleware(c FirstPasswordConfig, middleware []identityhttp.MiddlewareDescriptor) (identityhttp.Feature, error) {
	h, err := NewFirstPasswordHandlerWithMiddleware(c, middleware)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
		Owner: "identity/password", OperationID: "identity.password.set", Handler: h,
		CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone}, MaximumSerializedBytes: 16384,
	})
	if err != nil {
		return identityhttp.Feature{}, err
	}
	op.Wire = firstPasswordWire(c)
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/password", Operations: []identityhttp.OperationDescriptor{op}})
}
