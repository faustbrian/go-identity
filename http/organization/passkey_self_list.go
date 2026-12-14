package organizationhttp

import (
	"context"
	"fmt"
	"log/slog"

	identityhttp "github.com/faustbrian/go-identity/http"
	organization "github.com/faustbrian/go-organization"
)

// PasskeySelfListService owns exact current passkey-only cookie admission and
// the authenticated human's bounded organization discovery. The genuine native
// PasskeyReader revalidates the RP, credential, factor, session, membership and
// per-organization policy. Implementations must honor ctx, support concurrent
// requests and never convert the borrowed cookie into bearer authority.
type PasskeySelfListService interface {
	ListOrganizations(context.Context, organization.PasskeyListOrganizationsRequest) (organization.ListOrganizationsResult, error)
}

// PasskeySelfListFeatureConfig selects current-self organization listing and
// optionally Get/MemberList under one passkey-only cookie feature. Lister is
// required; Config.Reader is required only for selected Get or MemberList.
// All owners are borrowed for the feature's lifetime. Config retains current
// session admission, shared SafeRate, secure cookie, network, clock and original
// bounded validity. Construction performs no IO and never renews authority.
type PasskeySelfListFeatureConfig struct {
	Config          PasskeyReadConfig
	Lister          PasskeySelfListService
	Get, MemberList bool
}

// NewPasskeySelfListFeature selects cookie-only current-self discovery without
// changing the original read constructor or enabling another credential profile.
func NewPasskeySelfListFeature(c PasskeySelfListFeatureConfig) (identityhttp.Feature, error) {
	return NewPasskeySelfListFeatureWithMiddleware(c, nil)
}

// NewPasskeySelfListFeatureWithMiddleware retains bounded decoding, frozen
// original cookie custody, current session admission and native page authority.
func NewPasskeySelfListFeatureWithMiddleware(c PasskeySelfListFeatureConfig, m []identityhttp.MiddlewareDescriptor) (identityhttp.Feature, error) {
	if nilService(c.Lister) || (c.Get || c.MemberList) && nilService(c.Config.Reader) {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	config := c.Config
	read := cookieReadConfig{
		Network: config.Network, Sessions: config.Sessions, SafeRate: config.SafeRate,
		Cookie: config.Cookie, Now: config.Now, MaximumDuration: config.MaximumDuration,
		scheme: "OrganizationPasskeyCookie", profile: "passkey-only",
		authenticate: passkeyReadAuthentication,
		listOrganizations: func(ctx context.Context, r cookieReadRequest) (organization.ListOrganizationsResult, error) {
			return c.Lister.ListOrganizations(ctx, organization.PasskeyListOrganizationsRequest{TenantID: r.TenantID, Credential: r.Credential, Cursor: r.OrganizationsCursor, Limit: r.Limit, CorrelationID: r.CorrelationID})
		},
		read: func(ctx context.Context, r cookieReadRequest, op organization.Operation) (organization.View, error) {
			input := organization.PasskeyReadRequest{TenantID: r.TenantID, Credential: r.Credential, OrganizationID: r.OrganizationID, CorrelationID: r.CorrelationID, Cursor: r.Cursor, Limit: r.Limit}
			if op == organization.Get {
				return config.Reader.Get(ctx, input)
			}
			return config.Reader.ListMembers(ctx, input)
		},
	}
	operations := []organization.Operation{organization.ListOrganizations}
	if c.Get {
		operations = append(operations, organization.Get)
	}
	if c.MemberList {
		operations = append(operations, organization.ListMembers)
	}
	return newCookieReadOperations(read, operations, m)
}

// Format redacts borrowed native owners and cookie policy.
func (PasskeySelfListFeatureConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("organizationhttp.PasskeySelfListFeatureConfig(redacted)"))
}

// MarshalJSON denies implicit runtime export.
func (PasskeySelfListFeatureConfig) MarshalJSON() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}

// MarshalText denies implicit runtime export.
func (PasskeySelfListFeatureConfig) MarshalText() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}

// LogValue redacts borrowed native owners.
func (PasskeySelfListFeatureConfig) LogValue() slog.Value {
	return slog.StringValue("organizationhttp.PasskeySelfListFeatureConfig(redacted)")
}
