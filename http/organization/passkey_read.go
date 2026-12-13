package organizationhttp

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	authentication "github.com/faustbrian/go-authentication/v3"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
)

// PasskeyReadService owns exact current passkey-only cookie, membership and
// operation authorization. Use the genuine native PasskeyReader and session
// owner; structural session metadata does not prove current authority.
// Implementations must honor ctx, support concurrent calls and outlive reads.
// There is no mutation, active-selection, refresh or bearer-conversion port.
type PasskeyReadService interface {
	Get(context.Context, organization.PasskeyReadRequest) (organization.View, error)
	ListMembers(context.Context, organization.PasskeyReadRequest) (organization.View, error)
}

// PasskeyReadConfig borrows concurrency-safe native owners for their lifetime.
// Sessions supplies current actor custody for shared SafeRate admission; Reader
// retains final native RP, passkey credential, factor,
// session, membership and policy authority. Cookie is the sole credential.
// Now is trusted and prompt; MaximumDuration is 1ms..30s. Earlier caller
// deadlines and original session validity win. Construction performs no IO.
type PasskeyReadConfig struct {
	Network         identityhttp.NetworkConfig
	Sessions        *session.SessionService
	Reader          PasskeyReadService
	SafeRate        *identityhttp.SafeRateLimiter
	Cookie          session.CookiePolicy
	Now             func() time.Time
	MaximumDuration time.Duration
}

// PasskeyReadFeatureConfig selects existing Get and member-list routes with
// exclusive passkey-only cookie transport. An empty selection is invalid.
// Omission exposes no routes or metadata. Selecting another profile for the
// same operation is a composition error; no default or fallback is changed.
type PasskeyReadFeatureConfig struct {
	Config          PasskeyReadConfig
	Get, MemberList bool
}

// NewPasskeyReadFeature constructs only the explicitly selected safe reads.
func NewPasskeyReadFeature(c PasskeyReadFeatureConfig) (identityhttp.Feature, error) {
	return NewPasskeyReadFeatureWithMiddleware(c, nil)
}

// NewPasskeyReadFeatureWithMiddleware retains synchronous bounded decoding,
// authentication, safe admission and native reads. Middleware cannot replace
// private frozen credentials, the host-mapped tenant or organization selectors.
func NewPasskeyReadFeatureWithMiddleware(c PasskeyReadFeatureConfig, m []identityhttp.MiddlewareDescriptor) (identityhttp.Feature, error) {
	if nilService(c.Config.Reader) {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	config := c.Config
	return newCookieReadFeature(cookieReadConfig{
		Network: config.Network, Sessions: config.Sessions, SafeRate: config.SafeRate,
		Cookie: config.Cookie, Now: config.Now, MaximumDuration: config.MaximumDuration,
		scheme: "OrganizationPasskeyCookie", profile: "passkey-only",
		authenticate: passkeyReadAuthentication,
		read: func(ctx context.Context, r cookieReadRequest, op organization.Operation) (organization.View, error) {
			input := organization.PasskeyReadRequest{TenantID: r.TenantID, Credential: r.Credential, OrganizationID: r.OrganizationID, CorrelationID: r.CorrelationID, Cursor: r.Cursor, Limit: r.Limit}
			if op == organization.Get {
				return config.Reader.Get(ctx, input)
			}
			return config.Reader.ListMembers(ctx, input)
		},
	}, c.Get, c.MemberList, m)
}

func passkeyReadAuthentication(record session.Session) bool {
	spec, err := record.Bindings()
	if err != nil || spec.Authentication.Kind != session.AuthenticationVerified {
		return false
	}
	proof := spec.Authentication.Proof
	if proof.Method != "passkey" || proof.Assurance != authentication.AssurancePhishingResistant || proof.Purpose != "session-issue" {
		return false
	}
	vector, err := spec.Authority.Bindings()
	// The native issuer retains Factor as a known-empty enrollment fence.
	// Only its current owner can validate that fence and the RP/credential.
	if err != nil || !vector.Factor.Present || vector.Organization.Present || !vector.Passkey.Present || record.MFAAuthentication() != (session.MFAAuthentication{}) {
		return false
	}
	_, continued := record.CredentialContinuation()
	return !continued
}

// Format redacts borrowed native owners and cookie policy.
func (PasskeyReadConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("organizationhttp.PasskeyReadConfig(redacted)"))
}

// MarshalJSON denies implicit runtime export.
func (PasskeyReadConfig) MarshalJSON() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}

// MarshalText denies implicit runtime export.
func (PasskeyReadConfig) MarshalText() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}

// LogValue redacts borrowed native owners.
func (PasskeyReadConfig) LogValue() slog.Value {
	return slog.StringValue("organizationhttp.PasskeyReadConfig(redacted)")
}
