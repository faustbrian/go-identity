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
	"github.com/faustbrian/go-identity/session"
)

// HTTPAdminMFARecoveryIssueConfiguration independently exposes only the selected
// native administrative recovery issuance operation. It enables neither reset,
// approval capture HTTP, capability redemption, dispatch nor a session route.
// TrustedOrigins are exact HTTPS startup policy, validated by the HTTP owner.
// When another selected feature owns the shared administrative quota, leave
// AdminNamespace, AdminKey and Denied unset to borrow that same owner. Otherwise
// the graph owns the concrete shared-backend admin limiter and closes it.
// Denied must durably record redacted rejection/unavailability within its bound.
type HTTPAdminMFARecoveryIssueConfiguration struct {
	TrustedOrigins []identityhttp.Origin
	AdminNamespace string
	AdminKey       [32]byte
	Denied         func(context.Context, organizationhttp.AdminRateEvent) error
}

// Format prevents diagnostics from traversing deployment custody.
func (HTTPAdminMFARecoveryIssueConfiguration) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.HTTPAdminMFARecoveryIssueConfiguration(redacted)"))
}

// MarshalJSON denies implicit deployment configuration export.
func (HTTPAdminMFARecoveryIssueConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalText denies implicit text/map-key export.
func (HTTPAdminMFARecoveryIssueConfiguration) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// LogValue exposes only a fixed marker.
func (HTTPAdminMFARecoveryIssueConfiguration) LogValue() slog.Value {
	return slog.StringValue("reference.HTTPAdminMFARecoveryIssueConfiguration(redacted)")
}

type adminMFARecoveryIssueHTTPState struct {
	origins   []identityhttp.Origin
	admin     *organizationhttp.AdminRateLimiter
	ownsAdmin bool
	now       func() time.Time
	timeout   time.Duration
}

func (h *adminMFARecoveryIssueHTTPState) close() {
	if h != nil && h.ownsAdmin {
		// The limiter closes only its local state and always returns nil.
		_ = h.admin.Close()
	}
}

func composeAdminMFARecoveryIssueHTTP(c StoreConfiguration, native *adminMFARecoveryIssueState, sessions *sessionState, rate *httpRateState, candidates []*organizationhttp.AdminRateLimiter) (*adminMFARecoveryIssueHTTPState, error) {
	h := c.HTTPAdminMFARecoveryIssue
	if h == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_http_admin_mfa_recovery_issue"}
	if c.AdminMFARecoveryIssue == nil || native == nil || native.capture == nil || native.issuer == nil ||
		c.Session == nil || c.Session.Native.Execution.Clock == nil || sessions == nil || !sessions.reader.Configured() ||
		c.HTTPRate == nil || rate == nil || rate.backend == nil ||
		c.AdminMFARecoveryIssue.Timeout < time.Millisecond || c.AdminMFARecoveryIssue.Timeout > 5*time.Second ||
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
	return &adminMFARecoveryIssueHTTPState{origins: origins, admin: admin, ownsAdmin: own, now: now, timeout: c.AdminMFARecoveryIssue.Timeout}, nil
}

func (s *Server) adminMFARecoveryIssueHTTPConfig(network identityhttp.NetworkConfig, f FeatureSet) (*mfahttp.AdminMFARecoveryIssueConfig, error) {
	h := s.state.features.httpAdminMFARecoveryIssue
	if h == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_http_admin_mfa_recovery_issue"}
	sessions := s.state.features.session
	if sessions == nil || !sessions.reader.Configured() || !h.admin.Configured() || h.now == nil {
		return nil, invalid
	}
	owner, err := f.AdminMFARecoveryIssue()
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
	return &mfahttp.AdminMFARecoveryIssueConfig{
		Network: network, Sessions: sessions.reader, Native: owner,
		Rate: h.admin, Cookie: sessions.config.Cookie, TrustedOrigins: slices.Clone(h.origins),
		Now: h.now, MaximumDuration: h.timeout,
	}, nil
}

var _ mfahttp.AdminMFARecoveryIssueService = (*AdminMFARecoveryIssueService)(nil)
var _ mfahttp.AdminMFARecoveryIssueRate = (*organizationhttp.AdminRateLimiter)(nil)
