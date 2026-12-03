package reference

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

// PrivacyExportCancelHTTPConfig opts in to cancellation alone. The native
// owner and shared secret limiter remain caller-owned.
type PrivacyExportCancelHTTPConfig struct {
	Network         identityhttp.NetworkConfig
	Origin          identityhttp.Origin
	Cookie          session.CookiePolicy
	Rate            *identityhttp.KeyedSecretRateLimiter
	MaximumDuration time.Duration
	Owner           *sessionpg.PrivacyExportCanceller
}

// NewPrivacyExportCancelHTTPFeature selects only the owner-authenticated
// cancellation POST. It never schedules a runtime worker or touches storage.
func NewPrivacyExportCancelHTTPFeature(c PrivacyExportCancelHTTPConfig) (identityhttp.Feature, error) {
	op, err := privacyExportCancelOperation(c)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity", Operations: []identityhttp.OperationDescriptor{op}})
}

func privacyExportCancelOperation(c PrivacyExportCancelHTTPConfig) (identityhttp.OperationDescriptor, error) {
	if !c.Owner.MatchesBrowser(string(c.Origin)) {
		return identityhttp.OperationDescriptor{}, identity.InvalidInputError{Field: "reference_privacy_export_cancel_http"}
	}
	return sessionhttp.NewPrivacyExportCancelOperation(sessionhttp.PrivacyExportCancelConfig{
		Network: c.Network, Origin: c.Origin, Cookie: c.Cookie, Rate: c.Rate, MaximumDuration: c.MaximumDuration,
		Cancel: func(ctx context.Context, input sessionhttp.PrivacyExportCancelInput, admit sessionhttp.PrivacyExportStatusAdmit) (identity.PrivacyExportCancelResult, error) {
			return c.Owner.CancelAdmitted(ctx, sessionpg.PrivacyExportCancellationRequest{
				Source: input.Source, CSRF: input.CSRF, Origin: input.Origin, Intent: input.Intent,
			}, admit)
		},
	})
}
