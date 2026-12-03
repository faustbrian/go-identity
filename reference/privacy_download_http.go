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

// PrivacyDownloadHTTPConfig selects both HTTPS operations for already-ready
// privacy exports. Supply the actual native owners and existing shared secret
// limiter. Lifetimes remain caller-owned; the feature starts no worker or
// migration and does not establish full privacy-export readiness.
type PrivacyDownloadHTTPConfig struct {
	Network         identityhttp.NetworkConfig
	Origin          identityhttp.Origin
	Audience        string
	Cookie          session.CookiePolicy
	Rate            *identityhttp.KeyedSecretRateLimiter
	Now             func() time.Time
	MaximumDuration time.Duration
	Issuer          *sessionpg.PrivacyDownloadIssuer
	Downloader      *PortablePrivacyDownloader
	// Status optionally adds the original-owner read to the same contribution.
	// Nil leaves status unselected, even when downloads are enabled.
	Status *sessionpg.PrivacyExportStatusReader
	// Canceller separately opts in to the protected owner cancellation write.
	Canceller *sessionpg.PrivacyExportCanceller
}

// NewPrivacyDownloadHTTPFeature composes exact, independently selectable issue
// and download routes. The feature registers no readiness claim, cannot accept
// ciphertext, and must be explicitly installed on the caller's HTTPS router.
func NewPrivacyDownloadHTTPFeature(c PrivacyDownloadHTTPConfig) (identityhttp.Feature, error) {
	origin := string(c.Origin)
	if c.Downloader == nil || !c.Issuer.MatchesBrowser(origin, c.Audience) || !c.Downloader.native.MatchesBrowser(origin, c.Audience) {
		return identityhttp.Feature{}, identity.InvalidInputError{Field: "reference_privacy_download_http"}
	}
	operations, err := sessionhttp.NewPrivacyDownloadOperations(sessionhttp.PrivacyDownloadConfig{
		Network: c.Network, Origin: c.Origin, Audience: c.Audience, Cookie: c.Cookie,
		Rate: c.Rate, Now: c.Now, MaximumDuration: c.MaximumDuration,
		Issue: func(ctx context.Context, input sessionhttp.PrivacyDownloadIssueInput, admit sessionhttp.PrivacyDownloadAdmit) (sessionhttp.PrivacyDownloadIssueResult, error) {
			out, err := c.Issuer.IssueAdmitted(ctx, sessionpg.PrivacyDownloadIssueRequest{
				Source: input.Source, CSRF: input.CSRF, Origin: input.Origin, ExportID: input.JobID, PublicationGeneration: input.ExpectedVersion,
			}, privacyDownloadAdmission(admit))
			if err != nil {
				return sessionhttp.PrivacyDownloadIssueResult{}, err
			}
			if out.Receipt.Outcome != identity.CommitOutcomeCommitted || out.Receipt.Feature == nil {
				return sessionhttp.PrivacyDownloadIssueResult{}, identity.UnavailableError{}
			}
			return sessionhttp.PrivacyDownloadIssueResult{Capability: out.Proof, ExpiresAt: out.ExpiresAt, Version: out.Receipt.Feature.AfterVersion}, nil
		},
		Download: func(ctx context.Context, input sessionhttp.PrivacyDownloadInput, admit sessionhttp.PrivacyDownloadAdmit) (sessionhttp.PrivacyDownloadResult, error) {
			stager := portablePrivacyDownloadStager{responseCtx: ctx, root: c.Downloader.root, cipher: c.Downloader.cipher}
			out, err := c.Downloader.native.DownloadCurrentPreparedAdmitted(ctx, sessionpg.PrivacyDownloadCurrentRequest{
				Source: input.Source, Origin: input.Origin, ExportID: input.JobID, Proof: input.Proof,
			}, stager, privacyDownloadAdmission(admit))
			return sessionhttp.PrivacyDownloadResult{Body: out.Body, ByteLength: out.ByteLength, SHA256: out.SHA256}, err
		},
	})
	if err != nil {
		return identityhttp.Feature{}, err
	}
	if c.Status != nil {
		status, err := privacyExportStatusOperation(PrivacyExportStatusHTTPConfig{
			Network: c.Network, Origin: c.Origin, Cookie: c.Cookie, Rate: c.Rate, MaximumDuration: c.MaximumDuration, Owner: c.Status,
		})
		if err != nil {
			return identityhttp.Feature{}, err
		}
		operations = append(operations, status)
	}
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

func privacyDownloadAdmission(admit sessionhttp.PrivacyDownloadAdmit) sessionpg.PrivacyDownloadAdmit {
	return func(ctx context.Context, grant sessionpg.PrivacyDownloadAdmission) error {
		return admit(ctx, grant.TenantID, grant.UserID, grant.GrantID, grant.GrantLifetime)
	}
}
