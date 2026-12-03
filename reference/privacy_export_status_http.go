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

// PrivacyExportStatusHTTPConfig selects only the owner-authenticated HTTPS
// status read. The caller owns the primary reader and shared secret limiter.
type PrivacyExportStatusHTTPConfig struct {
	Network         identityhttp.NetworkConfig
	Origin          identityhttp.Origin
	Cookie          session.CookiePolicy
	Rate            *identityhttp.KeyedSecretRateLimiter
	MaximumDuration time.Duration
	Owner           *sessionpg.PrivacyExportStatusReader
	// Canceller optionally adds cancellation without enabling download.
	Canceller *sessionpg.PrivacyExportCanceller
}

// NewPrivacyExportStatusHTTPFeature selects status without enabling issuance
// or download. To select all three in one identity contribution, set Status
// in PrivacyDownloadHTTPConfig instead of registering two contributions.
func NewPrivacyExportStatusHTTPFeature(c PrivacyExportStatusHTTPConfig) (identityhttp.Feature, error) {
	op, err := privacyExportStatusOperation(c)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	operations := []identityhttp.OperationDescriptor{op}
	if c.Canceller != nil {
		cancel, err := privacyExportCancelOperation(PrivacyExportCancelHTTPConfig{
			Network: c.Network, Origin: c.Origin, Cookie: c.Cookie, Rate: c.Rate, MaximumDuration: c.MaximumDuration, Owner: c.Canceller,
		})
		if err != nil {
			return identityhttp.Feature{}, err
		}
		operations = append(operations, cancel)
	}
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity", Operations: operations})
}

func privacyExportStatusOperation(c PrivacyExportStatusHTTPConfig) (identityhttp.OperationDescriptor, error) {
	if !c.Owner.MatchesBrowser(string(c.Origin)) {
		return identityhttp.OperationDescriptor{}, identity.InvalidInputError{Field: "reference_privacy_export_status_http"}
	}
	return sessionhttp.NewPrivacyExportStatusOperation(sessionhttp.PrivacyExportStatusConfig{
		Network: c.Network, Origin: c.Origin, Cookie: c.Cookie, Rate: c.Rate, MaximumDuration: c.MaximumDuration,
		Read: func(ctx context.Context, input sessionhttp.PrivacyExportStatusInput, admit sessionhttp.PrivacyExportStatusAdmit) (identity.PrivacyExportStatusResult, error) {
			return c.Owner.StatusAdmitted(ctx, sessionpg.PrivacyExportStatusRequest{
				Source: input.Source, Origin: input.Origin, ExportID: input.JobID,
			}, admit)
		},
	})
}
