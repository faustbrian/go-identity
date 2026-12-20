package reference

import (
	"fmt"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

// HTTPProfileUpdateConfiguration opts into only POST /v1/profile/update using
// the selected ordinary password cookie, stored synchronizer, field/image
// policy, safe rate limiter and current redaction policy. Nil mounts nothing.
type HTTPProfileUpdateConfiguration struct {
	Profile identity.ProfileConfig
	Redact  identity.RedactFunc
}

func (HTTPProfileUpdateConfiguration) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.HTTPProfileUpdateConfiguration(redacted)"))
}
func (HTTPProfileUpdateConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (HTTPProfileUpdateConfiguration) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

type profileUpdateHTTPState struct {
	config sessionhttp.ProfileUpdateConfig
}

func composeProfileUpdateHTTP(c StoreConfiguration, d ReferenceDependencies, native *sessionState, httpSession *sessionHTTPState) (*profileUpdateHTTPState, error) {
	h := c.HTTPProfileUpdate
	if h == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_http_profile_update"}
	if c.OTP == nil || c.PasswordSignup == nil || c.Session == nil || c.HTTPSession == nil || native == nil || httpSession == nil || c.HTTPSession.Transport != session.CredentialCookie || c.HTTPSession.AccountSessions || len(c.Session.CSRFKeys) == 0 {
		return nil, invalid
	}
	fields := h.Profile.Fields
	if fields.Query.PolicyVersion != c.OTP.RequestKeys.Policy.PolicyVersion {
		return nil, invalid
	}
	query := c.OTP.RequestKeys.Policy
	coordinator := c.Session.Native.Execution.Coordinator
	coordinator.QueryPolicy, coordinator.AdmissionPolicy = &query, &query
	owner, err := sessionpg.NewProfileUpdateService(d.PostgreSQL, sessionpg.ProfileUpdateConfig{Sessions: native.reader, Session: c.Session.Native.Execution.Repository, Admission: sessionpg.IdentifierAdmissionConfig(c.Session.Native.Execution.Profile), CSRFKeys: c.Session.CSRFKeys, Profile: h.Profile, Authorize: query.Authorization, Redact: h.Redact, Coordinator: coordinator, AuditRetentionVersion: c.Session.Native.Execution.AuditRetentionVersion})
	if err != nil {
		return nil, err
	}
	return &profileUpdateHTTPState{config: sessionhttp.ProfileUpdateConfig{Sessions: native.reader, Native: owner, Rate: httpSession.rate, Cookie: native.config.Cookie, TrustedOrigins: c.HTTPSession.TrustedOrigins, Now: c.Session.Native.Execution.Clock.Now, MaximumDuration: fields.Query.MaximumDuration}}, nil
}

func (s *Server) profileUpdateHTTPFeature(network identityhttp.NetworkConfig) (*identityhttp.Feature, error) {
	if s.state.features.httpProfileUpdate == nil {
		return nil, nil
	}
	config := s.state.features.httpProfileUpdate.config
	config.Network = network
	feature, err := sessionhttp.NewProfileUpdateFeature(config)
	if err != nil {
		return nil, err
	}
	operations := feature.Operations()
	for i := range operations {
		operations[i].Handler = s.guardSessionLifetime(operations[i].Handler)
	}
	feature, err = identityhttp.NewFeature(identityhttp.FeatureConfig{ID: feature.ID(), Operations: operations})
	return &feature, err
}
