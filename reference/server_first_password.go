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

type firstPasswordHTTPState struct {
	rate     *identityhttp.KeyedSecretRateLimiter
	now      func() time.Time
	revision authorization.Revision
}

func (s *firstPasswordHTTPState) close() {
	if s != nil && s.rate != nil {
		s.rate.Close()
	}
}

func composeFirstPasswordHTTP(c StoreConfiguration, owner *firstPasswordState, source *sessionState, rate *httpRateState) (*firstPasswordHTTPState, error) {
	if c.HTTPFirstPassword == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_http_first_password"}
	if owner == nil || owner.issuer == nil || owner.keyed == nil || source == nil || !source.reader.Configured() || c.FirstPassword == nil || c.Session == nil || c.Session.Native.Execution.Clock == nil || c.OTP == nil || c.OTP.Signin == nil || rate == nil || c.HTTPRate == nil {
		return nil, invalid
	}
	h := *c.HTTPFirstPassword
	now := c.Session.Native.Execution.Clock.Now
	limiter, err := identityhttp.NewKeyedSecretRateLimiter(identityhttp.KeyedSecretRateConfig{Shared: rate.backend, Namespace: h.RateNamespace, Key: h.RateKey, Now: now, MaximumDuration: c.HTTPRate.MaximumDuration})
	if err != nil {
		return nil, invalid
	}
	return &firstPasswordHTTPState{rate: limiter, now: now, revision: authorization.Revision(c.OTP.RequestKeys.Policy.PolicyVersion)}, nil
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
	owner, err := f.FirstPassword()
	if err != nil {
		return nil, err
	}
	feature, err := passwordhttp.NewFirstPasswordFeature(passwordhttp.FirstPasswordConfig{Network: network, Sessions: state.session.reader, Service: owner, Rate: h.rate, PolicyRevision: h.revision, Now: h.now, MaximumDuration: state.timeout})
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
