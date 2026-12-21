package anonymoushttp

import (
	"net/http"

	identityhttp "github.com/faustbrian/go-identity/http"
)

// NewUpgradeHandlerWithDisplayNameTransfer selects the existing upgrade route
// plus exactly profile.display_name with disposition keep_source. It requires a
// separately selected native owner that supports this decision; the transport
// grants no transfer authority. Existing cookie/proof/CSRF, rate, deadline and
// reveal-once rules are unchanged. No replacement display value is accepted.
// NewUpgradeHandler remains KeepTarget-only and keeps its original JSON shape.
func NewUpgradeHandlerWithDisplayNameTransfer(c UpgradeConfig) (http.Handler, error) {
	return newUpgradeHandler(c, true)
}

// NewUpgradeFeatureWithDisplayNameTransfer contributes only the selected
// upgrade route, its existing canonical custody contract and exact selected
// request schema. Other anonymous routes can be composed independently through
// NewFeature or NewFeatureWithSigninCaptcha; no sibling behavior is selected.
// Before registration, aggregate their Operations into one identityhttp.Feature
// with ID identity/anonymous. Registering both features separately fails because
// FeatureServices rejects their duplicate feature ID.
func NewUpgradeFeatureWithDisplayNameTransfer(c UpgradeConfig) (identityhttp.Feature, error) {
	return newFeature(FeatureConfig{Upgrade: &c}, nil, nil, true)
}
