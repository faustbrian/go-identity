package organizationhttp

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
)

// MFAPasswordReadService owns current completed password/MFA cookie validation,
// organization membership and exact Get/ListMembers authorization. Implementations
// must use the genuine selected native session owner, honor ctx and support
// concurrent requests. Historical session metadata is not authority. There is
// no mutation, active-selection, refresh or bearer-conversion port.
type MFAPasswordReadService interface {
	Get(context.Context, organization.MFAPasswordReadRequest) (organization.View, error)
	ListMembers(context.Context, organization.MFAPasswordReadRequest) (organization.View, error)
}

// MFAPasswordReadConfig borrows concurrency-safe native owners for their lifetime.
// Sessions supplies current actor custody for shared SafeRate admission; Reader
// retains final native session/factor/membership/policy authority. Cookie selects
// the sole secure session credential. Now is trusted and prompt. MaximumDuration
// is 1ms..30s; earlier caller deadlines and original session validity always win.
// Construction performs no IO, and this read-only profile never refreshes state.
type MFAPasswordReadConfig struct {
	Network         identityhttp.NetworkConfig
	Sessions        *session.SessionService
	Reader          MFAPasswordReadService
	SafeRate        *identityhttp.SafeRateLimiter
	Cookie          session.CookiePolicy
	Now             func() time.Time
	MaximumDuration time.Duration
}

// MFAPasswordReadFeatureConfig selects existing Get and member-list routes with
// exclusive completed-password/MFA cookie transport. An empty selection is invalid.
// Omission exposes no routes or metadata. It cannot coexist with another selected
// credential profile for the same operation; ordinary composition rejects collisions.
type MFAPasswordReadFeatureConfig struct {
	Config          MFAPasswordReadConfig
	Get, MemberList bool
}

// NewMFAPasswordReadFeature constructs only the explicitly selected safe reads.
// Legacy bearer features and active-organization selection remain unchanged.
func NewMFAPasswordReadFeature(c MFAPasswordReadFeatureConfig) (identityhttp.Feature, error) {
	return NewMFAPasswordReadFeatureWithMiddleware(c, nil)
}

// NewMFAPasswordReadFeatureWithMiddleware retains synchronous bounded decoding,
// current authentication and native read phases; middleware cannot replace custody.
func NewMFAPasswordReadFeatureWithMiddleware(c MFAPasswordReadFeatureConfig, m []identityhttp.MiddlewareDescriptor) (identityhttp.Feature, error) {
	if nilService(c.Config.Reader) {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	return newCookieReadFeature(mfaPasswordCookieReadConfig(c.Config), c.Get, c.MemberList, m)
}

func mfaPasswordCookieReadConfig(config MFAPasswordReadConfig) cookieReadConfig {
	return cookieReadConfig{
		Network: config.Network, Sessions: config.Sessions, SafeRate: config.SafeRate,
		Cookie: config.Cookie, Now: config.Now, MaximumDuration: config.MaximumDuration,
		scheme: "OrganizationMFAPasswordCookie", profile: "completed password/MFA",
		authenticate: mfaPasswordReadAuthentication,
		read: func(ctx context.Context, r cookieReadRequest, op organization.Operation) (organization.View, error) {
			input := organization.MFAPasswordReadRequest{TenantID: r.TenantID, Credential: r.Credential, OrganizationID: r.OrganizationID, CorrelationID: r.CorrelationID, Cursor: r.Cursor, Limit: r.Limit}
			if op == organization.Get {
				return config.Reader.Get(ctx, input)
			}
			return config.Reader.ListMembers(ctx, input)
		},
	}
}

func mfaPasswordReadAuthentication(record session.Session) bool {
	spec, err := record.Bindings()
	if err != nil || spec.Authentication.Kind != session.AuthenticationVerified || spec.Authentication.Proof.Method != "password" {
		return false
	}
	vector, err := spec.Authority.Bindings()
	if err != nil || !vector.Factor.Present || vector.Organization.Present || vector.Passkey.Present {
		return false
	}
	_, err = record.MFAAuthentication().Bindings()
	return err == nil
}

// Format redacts borrowed native owners and cookie policy.
func (MFAPasswordReadConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("organizationhttp.MFAPasswordReadConfig(redacted)"))
}

// MarshalJSON denies implicit runtime export.
func (MFAPasswordReadConfig) MarshalJSON() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}

// MarshalText denies implicit runtime export.
func (MFAPasswordReadConfig) MarshalText() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}

// LogValue redacts borrowed native owners.
func (MFAPasswordReadConfig) LogValue() slog.Value {
	return slog.StringValue("organizationhttp.MFAPasswordReadConfig(redacted)")
}
