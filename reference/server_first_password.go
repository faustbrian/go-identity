package reference

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	"github.com/faustbrian/go-identity/password"
)

// HTTPFirstPasswordConfiguration opts into only the original Email OTP
// bearer-only first-password route. FirstPassword, the same native session
// reader and HTTPRate must be selected. Namespace and RateKey are stable
// independent rate identity, not credential keys. This selects no cookie,
// reset, OAuth or provider proof variant; construction performs no IO.
type HTTPFirstPasswordConfiguration struct {
	RateNamespace string
	RateKey       [32]byte
}

// HTTPOAuthFirstPasswordConfiguration selects only keyed submission of the
// first password over the original OAuth cookie and stored synchronizer.
// The graph supplies the proof reader, password owner, session, clock and
// trusted origin; the application supplies stable independent rate identity.
// This does not expose the Go reauthentication start or callback over HTTP.
type HTTPOAuthFirstPasswordConfiguration struct {
	RateNamespace string
	RateKey       [32]byte
}

type firstPasswordHTTPState struct {
	rate     *identityhttp.KeyedSecretRateLimiter
	now      func() time.Time
	revision authorization.Revision
	oauth    bool
}

func (s *firstPasswordHTTPState) close() {
	if s != nil && s.rate != nil {
		_ = s.rate.Close()
	}
}

func composeFirstPasswordHTTP(c StoreConfiguration, owner *firstPasswordState, oauth *oauthFirstPasswordState, source *sessionState, rate *httpRateState) (*firstPasswordHTTPState, error) {
	if c.HTTPFirstPassword == nil && c.HTTPOAuthFirstPassword == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_http_first_password"}
	if source == nil || !source.reader.Configured() || c.Session == nil || c.Session.Native.Execution.Clock == nil || rate == nil || c.HTTPRate == nil {
		return nil, invalid
	}
	h := &firstPasswordHTTPState{now: c.Session.Native.Execution.Clock.Now, oauth: c.HTTPOAuthFirstPassword != nil}
	rateConfig := identityhttp.KeyedSecretRateConfig{Shared: rate.backend, Now: h.now, MaximumDuration: c.HTTPRate.MaximumDuration}
	if h.oauth {
		if c.HTTPFirstPassword != nil || oauth == nil || oauth.producer == nil || oauth.keyed == nil || c.OAuthFirstPassword == nil || c.SocialOAuth == nil {
			return nil, invalid
		}
		option := c.HTTPOAuthFirstPassword
		rateConfig.Namespace, rateConfig.Key = option.RateNamespace, option.RateKey
		h.revision = authorization.Revision(c.OAuthFirstPassword.RequestKeys.Policy.PolicyVersion)
	} else {
		if owner == nil || owner.issuer == nil || owner.keyed == nil || c.FirstPassword == nil || c.OTP == nil || c.OTP.Signin == nil {
			return nil, invalid
		}
		option := c.HTTPFirstPassword
		rateConfig.Namespace, rateConfig.Key = option.RateNamespace, option.RateKey
		h.revision = authorization.Revision(c.OTP.RequestKeys.Policy.PolicyVersion)
	}
	limiter, err := identityhttp.NewKeyedSecretRateLimiter(rateConfig)
	if err != nil {
		return nil, invalid
	}
	h.rate = limiter
	return h, nil
}

// This contribution is merged into the existing password owner by the server;
// it must not register a second identity/password feature beside signin/reset.
func (s *Server) firstPasswordFeature(network identityhttp.NetworkConfig, f FeatureSet) (*identityhttp.Feature, error) {
	state := s.state.features
	h := state.httpFirstPassword
	if h == nil {
		return nil, nil
	}
	if state.session == nil || !state.session.reader.Configured() {
		return nil, identity.InvalidInputError{Field: "reference_http_first_password"}
	}
	var feature identityhttp.Feature
	var err error
	if h.oauth {
		feature, err = s.oauthFirstPasswordHTTPFeature(network, f, h)
	} else {
		owner, selectErr := f.FirstPassword()
		if selectErr != nil {
			return nil, selectErr
		}
		feature, err = passwordhttp.NewFirstPasswordFeature(passwordhttp.FirstPasswordConfig{Network: network, Sessions: state.session.reader, Service: owner, Rate: h.rate, PolicyRevision: h.revision, Now: h.now, MaximumDuration: state.timeout})
	}
	if err != nil {
		return nil, err
	}
	ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		return nil, err
	}
	for i := range ops {
		ops[i].Handler = s.guardFirstPasswordLifetime(ops[i].Handler)
	}
	feature, err = identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/password", Operations: ops})
	if err != nil {
		return nil, err
	}
	return &feature, nil
}

func (s *Server) oauthFirstPasswordHTTPFeature(network identityhttp.NetworkConfig, f FeatureSet, h *firstPasswordHTTPState) (identityhttp.Feature, error) {
	state := s.state.features
	owner, err := f.OAuthFirstPassword()
	if err != nil {
		return identityhttp.Feature{}, err
	}
	return passwordhttp.NewOAuthFirstPasswordFeature(passwordhttp.OAuthFirstPasswordConfig{
		Network: network, Sessions: state.session.reader, ScopedProofs: state.oauthFirstPassword.producer,
		Service: owner, Rate: h.rate, Cookie: state.session.config.Cookie, Origin: identityhttp.Origin(state.socialOAuth.origin),
		PolicyRevision: h.revision, Now: h.now, MaximumDuration: state.timeout,
	})
}

// The primary source observation precedes the domain call. Admit and drain the
// entire request so closure cancels that preliminary authority read as well.
func (s *Server) guardFirstPasswordLifetime(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, done, err := s.state.enterFeature(r.Context(), true)
		if err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(passwordhttp.FirstPasswordResponse{CommitOutcome: "none", Error: "unavailable"})
			return
		}
		defer done()
		next.ServeHTTP(w, r.Clone(ctx))
	})
}

// Format withholds deployment rate identity.
func (HTTPFirstPasswordConfiguration) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.HTTPFirstPasswordConfiguration(redacted)")
}

// MarshalJSON denies incidental deployment export.
func (HTTPFirstPasswordConfiguration) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}

// MarshalText denies incidental text or map-key export.
func (HTTPFirstPasswordConfiguration) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}

// Format withholds deployment rate identity.
func (HTTPOAuthFirstPasswordConfiguration) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.HTTPOAuthFirstPasswordConfiguration(redacted)")
}

// MarshalJSON denies incidental deployment export.
func (HTTPOAuthFirstPasswordConfiguration) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}

// MarshalText denies incidental text or map-key export.
func (HTTPOAuthFirstPasswordConfiguration) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
