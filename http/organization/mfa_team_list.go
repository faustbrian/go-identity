package organizationhttp

import (
	"context"
	"fmt"
	"log/slog"

	identityhttp "github.com/faustbrian/go-identity/http"
	organization "github.com/faustbrian/go-organization"
)

// MFAPasswordTeamListService owns the authenticated human's current team list
// through the exact completed password/MFA cookie. Implementations must retain
// current native session, factor, compatible membership and operation-policy
// authority, honor ctx and support concurrent calls. No target-user override,
// bearer conversion or active-team selection is provided.
type MFAPasswordTeamListService interface {
	ListMyTeams(context.Context, organization.MFAPasswordListMyTeamsRequest) (organization.View, error)
}

// MFAPasswordTeamListFeatureConfig selects only the existing current-self team
// list. Lister is required; Config.Reader is not used. Config's current sessions,
// shared SafeRate, secure cookie, network, clock and duration retain their
// original semantics. All owners are borrowed for the feature's lifetime;
// construction performs no IO and never renews authority.
type MFAPasswordTeamListFeatureConfig struct {
	Config MFAPasswordReadConfig
	Lister MFAPasswordTeamListService
}

// NewMFAPasswordTeamListFeature explicitly selects the canonical cookie-only
// current-self team read. It enables no sibling read, mutation or route alias.
// Ordinary composition rejects another credential profile for the same route;
// incumbent bearer selection and other cookie constructors remain unchanged.
func NewMFAPasswordTeamListFeature(c MFAPasswordTeamListFeatureConfig) (identityhttp.Feature, error) {
	return NewMFAPasswordTeamListFeatureWithMiddleware(c, nil)
}

// NewMFAPasswordTeamListFeatureWithMiddleware retains bounded decoding, frozen
// original cookie custody, shared safe admission and native page authority.
func NewMFAPasswordTeamListFeatureWithMiddleware(c MFAPasswordTeamListFeatureConfig, m []identityhttp.MiddlewareDescriptor) (identityhttp.Feature, error) {
	if nilService(c.Lister) {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	config := mfaPasswordCookieReadConfig(c.Config)
	config.read = func(ctx context.Context, r cookieReadRequest, _ organization.Operation) (organization.View, error) {
		return c.Lister.ListMyTeams(ctx, organization.MFAPasswordListMyTeamsRequest{TenantID: r.TenantID, Credential: r.Credential, OrganizationID: r.OrganizationID, Cursor: r.TeamCursor, Limit: r.Limit, CorrelationID: r.CorrelationID})
	}
	return newCookieReadOperations(config, []organization.Operation{organization.ListMyTeams}, m)
}

// Format redacts borrowed native owners and cookie policy.
func (MFAPasswordTeamListFeatureConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("organizationhttp.MFAPasswordTeamListFeatureConfig(redacted)"))
}

// MarshalJSON denies implicit runtime export.
func (MFAPasswordTeamListFeatureConfig) MarshalJSON() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}

// MarshalText denies implicit runtime export.
func (MFAPasswordTeamListFeatureConfig) MarshalText() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}

// LogValue redacts borrowed native owners.
func (MFAPasswordTeamListFeatureConfig) LogValue() slog.Value {
	return slog.StringValue("organizationhttp.MFAPasswordTeamListFeatureConfig(redacted)")
}
