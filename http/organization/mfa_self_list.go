package organizationhttp

import (
	"context"
	"fmt"
	"log/slog"

	identityhttp "github.com/faustbrian/go-identity/http"
	organization "github.com/faustbrian/go-organization"
)

// MFAPasswordSelfListService owns current completed password/MFA cookie
// admission and the authenticated human's bounded organization discovery.
// Implementations must revalidate native session, factor, membership and
// per-organization policy, honor ctx and support concurrent requests. Neither
// a caller-selected user nor bearer conversion can supply this authority.
type MFAPasswordSelfListService interface {
	ListOrganizations(context.Context, organization.MFAPasswordListOrganizationsRequest) (organization.ListOrganizationsResult, error)
}

// MFAPasswordSelfListFeatureConfig selects the existing self-organization list
// and optionally Get/MemberList under one organization feature. Lister is always
// required; Config.Reader is required only for selected Get or MemberList.
// Config's current sessions, shared SafeRate, secure cookie, network, clock and
// duration retain their original semantics. All owners are borrowed for the
// feature's lifetime. Construction performs no IO and never renews authority.
type MFAPasswordSelfListFeatureConfig struct {
	Config          MFAPasswordReadConfig
	Lister          MFAPasswordSelfListService
	Get, MemberList bool
}

// NewMFAPasswordSelfListFeature selects cookie-only current-self discovery.
// The original MFA read constructor and other credential profiles are unchanged.
func NewMFAPasswordSelfListFeature(c MFAPasswordSelfListFeatureConfig) (identityhttp.Feature, error) {
	return NewMFAPasswordSelfListFeatureWithMiddleware(c, nil)
}

// NewMFAPasswordSelfListFeatureWithMiddleware retains bounded decoding, frozen
// original cookie custody, current session admission and native page authority.
func NewMFAPasswordSelfListFeatureWithMiddleware(c MFAPasswordSelfListFeatureConfig, m []identityhttp.MiddlewareDescriptor) (identityhttp.Feature, error) {
	if nilService(c.Lister) || (c.Get || c.MemberList) && nilService(c.Config.Reader) {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	config := mfaPasswordCookieReadConfig(c.Config)
	config.listOrganizations = func(ctx context.Context, r cookieReadRequest) (organization.ListOrganizationsResult, error) {
		return c.Lister.ListOrganizations(ctx, organization.MFAPasswordListOrganizationsRequest{TenantID: r.TenantID, Credential: r.Credential, Cursor: r.OrganizationsCursor, Limit: r.Limit, CorrelationID: r.CorrelationID})
	}
	operations := []organization.Operation{organization.ListOrganizations}
	if c.Get {
		operations = append(operations, organization.Get)
	}
	if c.MemberList {
		operations = append(operations, organization.ListMembers)
	}
	return newCookieReadOperations(config, operations, m)
}

// Format redacts borrowed native owners and cookie policy.
func (MFAPasswordSelfListFeatureConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("organizationhttp.MFAPasswordSelfListFeatureConfig(redacted)"))
}

// MarshalJSON denies implicit runtime export.
func (MFAPasswordSelfListFeatureConfig) MarshalJSON() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}

// MarshalText denies implicit runtime export.
func (MFAPasswordSelfListFeatureConfig) MarshalText() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}

// LogValue redacts borrowed native owners.
func (MFAPasswordSelfListFeatureConfig) LogValue() slog.Value {
	return slog.StringValue("organizationhttp.MFAPasswordSelfListFeatureConfig(redacted)")
}
