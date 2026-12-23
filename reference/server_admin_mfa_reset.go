package reference

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	mfahttp "github.com/faustbrian/go-identity/http/mfa"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

// HTTPAdminMFAResetConfiguration independently exposes only the selected
// native administrative MFA reset. It enables neither approval capture HTTP,
// recovery issuance nor a session route. TrustedOrigins are exact HTTPS
// startup policy, validated by the HTTP owner. Timeout bounds each request.
// When another selected feature owns the shared administrative quota, leave
// AdminNamespace, AdminKey and Denied unset to borrow that same owner.
// Otherwise the graph owns the concrete shared-backend admin limiter and
// closes it. Denied must durably record redacted rejection or
// unavailability within its bound.
type HTTPAdminMFAResetConfiguration struct {
	TrustedOrigins []identityhttp.Origin
	Timeout        time.Duration
	AdminNamespace string
	AdminKey       [32]byte
	Denied         func(context.Context, organizationhttp.AdminRateEvent) error
}

// Format prevents diagnostics from traversing deployment custody.
func (HTTPAdminMFAResetConfiguration) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.HTTPAdminMFAResetConfiguration(redacted)"))
}

// MarshalJSON denies implicit deployment configuration export.
func (HTTPAdminMFAResetConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalText denies implicit text/map-key export.
func (HTTPAdminMFAResetConfiguration) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// LogValue exposes only a fixed marker.
func (HTTPAdminMFAResetConfiguration) LogValue() slog.Value {
	return slog.StringValue("reference.HTTPAdminMFAResetConfiguration(redacted)")
}

type adminMFAResetHTTPState struct {
	origins   []identityhttp.Origin
	admin     *organizationhttp.AdminRateLimiter
	ownsAdmin bool
	now       func() time.Time
	timeout   time.Duration
}

func (h *adminMFAResetHTTPState) close() {
	if h != nil && h.ownsAdmin {
		// The limiter closes only its local state and always returns nil.
		_ = h.admin.Close()
	}
}

func composeAdminMFAResetHTTP(c StoreConfiguration, native *adminMFAResetState, sessions *sessionState, rate *httpRateState, candidates []*organizationhttp.AdminRateLimiter) (*adminMFAResetHTTPState, error) {
	h := c.HTTPAdminMFAReset
	if h == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_http_admin_mfa_reset"}
	if c.AdminMFAReset == nil || native == nil ||
		c.Session == nil || c.Session.Native.Execution.Clock == nil || sessions == nil || !sessions.reader.Configured() ||
		c.HTTPRate == nil || rate == nil || rate.backend == nil ||
		h.Timeout < time.Millisecond || h.Timeout > 5*time.Second ||
		len(h.TrustedOrigins) == 0 || len(h.TrustedOrigins) > 16 {
		return nil, invalid
	}
	if _, err := sessions.config.Cookie.DeletionAttributes(); err != nil {
		return nil, invalid
	}
	origins := slices.Clone(h.TrustedOrigins)
	for i, origin := range origins {
		if origin == "" || slices.Contains(origins[:i], origin) {
			return nil, invalid
		}
	}
	now := c.Session.Native.Execution.Clock.Now
	admin, own, err := selectReferenceAdminRate(organizationhttp.AdminRateConfig{
		Shared: rate.backend, Namespace: h.AdminNamespace, Key: h.AdminKey,
		Denied: h.Denied, Now: now, MaximumDuration: c.HTTPRate.MaximumDuration,
	}, candidates)
	if err != nil {
		return nil, invalid
	}
	return &adminMFAResetHTTPState{origins: origins, admin: admin, ownsAdmin: own, now: now, timeout: h.Timeout}, nil
}

// adminMFAResetHTTPNative binds the browser's recovery channel correlation to
// the request tenant and the intent's target user. The native executor still
// fences every version; this adapter asserts nothing.
type adminMFAResetHTTPNative struct{ service *AdminMFAResetService }

func (n adminMFAResetHTTPNative) Reset(ctx context.Context, req session.GetRequest, csrf session.CSRFToken, key identity.IdempotencyKey, intent mfa.AdminMFAResetIntent, approval mfa.AdminMFAResetApprovalReference, channel mfahttp.AdminMFAResetChannel) (mfa.AdminMFAResetResult, error) {
	recovery, err := kernel.NewAdminMFAResetRecoveryChannel(req.TenantID, intent.Spec().UserID, kernel.VerifiedIdentifierAdmission{
		IdentifierID: channel.IdentifierID, Kind: channel.Kind, IdentifierVersion: channel.IdentifierVersion, VerificationVersion: channel.VerificationVersion,
		User: kernel.UserAuthorityAdmission{UserAuthorityVersion: channel.UserAuthorityVersion, IdentifierAuthorityVersion: channel.IdentifierAuthorityVersion, CredentialAuthorityVersion: channel.CredentialAuthorityVersion},
	})
	if err != nil {
		return mfa.AdminMFAResetResult{}, err
	}
	return n.service.Execute(ctx, req, csrf, key, intent, approval, recovery)
}

func (s *Server) adminMFAResetHTTPConfig(network identityhttp.NetworkConfig, f FeatureSet) (*mfahttp.AdminMFAResetConfig, error) {
	h := s.state.features.httpAdminMFAReset
	if h == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_http_admin_mfa_reset"}
	sessions := s.state.features.session
	if sessions == nil || !sessions.reader.Configured() || !h.admin.Configured() || h.now == nil {
		return nil, invalid
	}
	owner, err := f.AdminMFAReset()
	if err != nil {
		return nil, err
	}
	resolver, err := identityhttp.NewNetworkResolver(network)
	if err != nil {
		return nil, invalid
	}
	if _, err := identityhttp.NewOriginGuard(identityhttp.OriginGuardConfig{Network: resolver, TrustedOrigins: h.origins, RefererFallback: identityhttp.RefererFallbackDeny}); err != nil {
		return nil, invalid
	}
	return &mfahttp.AdminMFAResetConfig{
		Network: network, Sessions: sessions.reader, Native: adminMFAResetHTTPNative{service: owner},
		Rate: h.admin, Cookie: sessions.config.Cookie, TrustedOrigins: slices.Clone(h.origins),
		Now: h.now, MaximumDuration: h.timeout,
	}, nil
}

var _ mfahttp.AdminMFAResetService = adminMFAResetHTTPNative{}
var _ mfahttp.AdminMFAResetRate = (*organizationhttp.AdminRateLimiter)(nil)
