package organizationhttp

import (
	"context"
	"fmt"
	"log/slog"

	identityhttp "github.com/faustbrian/go-identity/http"
	organization "github.com/faustbrian/go-organization"
)

// OAuthSelfListService owns exact current ordinary social OAuth cookie admission
// and the authenticated human's bounded organization discovery. The genuine
// native OAuthReader revalidates linked provider credential, factor, session,
// membership and per-organization policy. Implementations must honor ctx,
// support concurrent requests and never convert the borrowed cookie into bearer
// authority. Enterprise federation remains a separate profile.
type OAuthSelfListService interface {
	ListOrganizations(context.Context, organization.OAuthListOrganizationsRequest) (organization.ListOrganizationsResult, error)
}

// OAuthSelfListFeatureConfig selects current-self organization listing and
// optionally Get/MemberList under one ordinary social OAuth cookie feature.
// Lister is required; Config.Reader is required only for Get or MemberList.
// All owners are borrowed for the feature's lifetime. Config retains current
// session admission, shared SafeRate, secure cookie, network, clock and original
// bounded validity. Construction performs no IO and never renews authority.
type OAuthSelfListFeatureConfig struct {
	Config          OAuthReadConfig
	Lister          OAuthSelfListService
	Get, MemberList bool
}

// NewOAuthSelfListFeature selects cookie-only current-self discovery without
// changing the original read constructor or enabling another credential profile.
func NewOAuthSelfListFeature(c OAuthSelfListFeatureConfig) (identityhttp.Feature, error) {
	return NewOAuthSelfListFeatureWithMiddleware(c, nil)
}

// NewOAuthSelfListFeatureWithMiddleware retains bounded decoding, frozen
// original cookie custody, current session admission and native page authority.
func NewOAuthSelfListFeatureWithMiddleware(c OAuthSelfListFeatureConfig, m []identityhttp.MiddlewareDescriptor) (identityhttp.Feature, error) {
	if nilService(c.Lister) || (c.Get || c.MemberList) && nilService(c.Config.Reader) {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	config := c.Config
	read := cookieReadConfig{
		Network: config.Network, Sessions: config.Sessions, SafeRate: config.SafeRate,
		Cookie: config.Cookie, Now: config.Now, MaximumDuration: config.MaximumDuration,
		scheme: "OrganizationOAuthCookie", profile: "ordinary social OAuth",
		authenticate: oauthReadAuthentication,
		listOrganizations: func(ctx context.Context, r cookieReadRequest) (organization.ListOrganizationsResult, error) {
			return c.Lister.ListOrganizations(ctx, organization.OAuthListOrganizationsRequest{TenantID: r.TenantID, Credential: r.Credential, Cursor: r.OrganizationsCursor, Limit: r.Limit, CorrelationID: r.CorrelationID})
		},
		read: func(ctx context.Context, r cookieReadRequest, op organization.Operation) (organization.View, error) {
			input := organization.OAuthReadRequest{TenantID: r.TenantID, Credential: r.Credential, OrganizationID: r.OrganizationID, CorrelationID: r.CorrelationID, Cursor: r.Cursor, Limit: r.Limit}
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
func (OAuthSelfListFeatureConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("organizationhttp.OAuthSelfListFeatureConfig(redacted)"))
}

// MarshalJSON denies implicit runtime export.
func (OAuthSelfListFeatureConfig) MarshalJSON() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}

// MarshalText denies implicit runtime export.
func (OAuthSelfListFeatureConfig) MarshalText() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}

// LogValue redacts borrowed native owners.
func (OAuthSelfListFeatureConfig) LogValue() slog.Value {
	return slog.StringValue("organizationhttp.OAuthSelfListFeatureConfig(redacted)")
}
