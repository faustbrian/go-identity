package reference

import (
	"context"
	"fmt"
	"io"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	apikeypg "github.com/faustbrian/go-identity/apikey/postgres"
	identityhttp "github.com/faustbrian/go-identity/http"
	apikeyhttp "github.com/faustbrian/go-identity/http/apikey"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/risk"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

// HTTPAPIKeyDeleteExpiredConfiguration selects the original password/TOTP
// administrator cookie and stored synchronizer for expiry cleanup only. Keys
// describes the installed native key profiles; it does not select ordinary
// management, verification, or any of their HTTP routes. The existing preauth
// origin is the sole trusted origin. Leave the quota settings empty when
// another selected feature owns the shared administrator quota.
type HTTPAPIKeyDeleteExpiredConfiguration struct {
	Keys           APIKeyConfiguration
	AdminNamespace string
	AdminKey       [32]byte
	Denied         func(context.Context, organizationhttp.AdminRateEvent) error
}

func (HTTPAPIKeyDeleteExpiredConfiguration) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "reference.HTTPAPIKeyDeleteExpiredConfiguration(redacted)")
}

func (HTTPAPIKeyDeleteExpiredConfiguration) MarshalJSON() ([]byte, error) {
	return nil, apikey.ErrDisclosure
}

func (HTTPAPIKeyDeleteExpiredConfiguration) MarshalText() ([]byte, error) {
	return nil, apikey.ErrDisclosure
}

type apiKeyDeleteExpiredState struct {
	keys      *apiKeyState
	native    *apikeypg.DeleteExpiredCookieService
	admin     *organizationhttp.AdminRateLimiter
	ownsAdmin bool
	cookie    string
	origin    identityhttp.Origin
}

func validateAPIKeyDeleteExpiredSelection(c StoreConfiguration) error {
	h := c.HTTPAPIKeyDeleteExpired
	if h == nil {
		return nil
	}
	p := c.PasswordSignin
	if c.APIKey != nil || c.HTTPAPIKey != nil || c.OTP == nil || c.Session == nil || c.HTTPRate == nil ||
		p == nil || p.MFA == nil || p.TOTP == nil || p.PreAuth == nil || p.PreAuth.Origin == "" ||
		p.Native.Transport != password.CookieSignin || h.Keys.MetadataPaging ||
		h.Keys.MaximumDuration < c.Session.Native.Execution.Repository.MaximumDuration {
		return identity.InvalidInputError{Field: "reference_http_apikey_delete_expired"}
	}
	return nil
}

func composeAPIKeyDeleteExpired(c StoreConfiguration, d ReferenceDependencies, sessions *sessionState, org *organizationState, policy risk.Policy, evaluator risk.Evaluator, rate *httpRateState, candidates []*organizationhttp.AdminRateLimiter) (*apiKeyDeleteExpiredState, error) {
	h := c.HTTPAPIKeyDeleteExpired
	if h == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_http_apikey_delete_expired"}
	if rate == nil {
		return nil, invalid
	}
	keys, err := composeAPIKeyStorage(c, h.Keys, d.PostgreSQL, sessions, org, policy, evaluator)
	if err != nil {
		return nil, err
	}
	login := c.PasswordSignin.Native
	sessionConfig := c.Session.Native
	validation := sessionConfig.Validation
	validation.Clock = sessionConfig.Execution.Clock
	reader, err := sessionpg.NewMFAPasswordSessionService(d.PostgreSQL, sessionpg.SessionServiceConfig{
		Repository: sessionConfig.Execution.Repository, Profile: login.Profile, Validation: validation,
	})
	if err != nil {
		return nil, err
	}
	native, err := apikeypg.NewDeleteExpiredCookieService(keys.selfOnly, apikeypg.DeleteExpiredCookieConfig{Sessions: reader, CSRFKey: login.CSRFKey})
	if err != nil {
		return nil, err
	}
	cookie, err := login.Issuance.Cookie.DeletionAttributes()
	if err != nil {
		return nil, invalid
	}
	admin, owns, err := selectReferenceAdminRate(organizationhttp.AdminRateConfig{
		Shared: rate.backend, Namespace: h.AdminNamespace, Key: h.AdminKey, Denied: h.Denied,
		Now: time.Now, MaximumDuration: c.HTTPRate.MaximumDuration,
	}, candidates)
	if err != nil {
		return nil, err
	}
	return &apiKeyDeleteExpiredState{keys: keys, native: native, admin: admin, ownsAdmin: owns, cookie: cookie.Name, origin: identityhttp.Origin(c.PasswordSignin.PreAuth.Origin)}, nil
}

func (s *apiKeyDeleteExpiredState) close() {
	if s != nil && s.ownsAdmin {
		_ = s.admin.Close()
	}
}

func (s *apiKeyDeleteExpiredState) DeleteExpiredWithAdmission(ctx context.Context, in apikeyhttp.DeleteExpiredInput, admit func(context.Context, identity.UserID) error) (apikey.DeleteExpiredResult, error) {
	return s.native.DeleteExpiredWithAdmission(ctx, apikeypg.DeleteExpiredCookieRequest{
		TenantID: in.TenantID, Credential: in.Credential, CSRF: in.CSRF, IdempotencyKey: in.IdempotencyKey,
		Cursor: in.Cursor, Limit: in.Limit, CorrelationID: in.CorrelationID,
	}, admit)
}

func (s *Server) apiKeyDeleteExpiredFeature(network identityhttp.NetworkConfig) (*identityhttp.Feature, error) {
	n := s.state.features.apiKeyDeleteExpired
	if n == nil {
		return nil, nil
	}
	feature, err := apikeyhttp.NewDeleteExpiredFeature(apikeyhttp.DeleteExpiredConfig{
		Network: network, TrustedOrigins: []identityhttp.Origin{n.origin}, OriginalCookieName: n.cookie,
		Native: n, Rate: n.admin, MaximumDuration: n.keys.maximum,
	})
	if err != nil {
		return nil, err
	}
	ops := feature.Operations()
	for i := range ops {
		ops[i].Handler = s.guardSessionLifetime(ops[i].Handler)
	}
	guarded, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/apikey", Operations: ops})
	if err != nil {
		return nil, err
	}
	return &guarded, nil
}
