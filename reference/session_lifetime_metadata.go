package reference

import (
	"time"

	"github.com/faustbrian/go-identity/session"
)

// SessionLifetimeMetadata is the detached five-scalar configuration of one
// selected HTTP issuance policy. Durations are the configured values before
// session.RememberPolicy resolves a choice and applies its lifetime caps.
// This is neither a graph-wide default nor evidence of session validity.
type SessionLifetimeMetadata struct {
	// RememberDefault is true for persistent sessions and false for browser
	// sessions when the flow receives no explicit remember choice.
	RememberDefault bool
	AbsoluteTTL     time.Duration
	IdleTTL         time.Duration
	RefreshAfter    time.Duration
	FreshFor        time.Duration
}

// HTTPPreAuthSessionLifetimeMetadata reads the retained HTTP pre-auth
// eventual-session policy. False means this owner is absent or its lifetime
// configuration is invalid, not that RememberDefault is false. Native-only
// issuance and independent HTTP SAML policy are outside this projection.
// This read performs no I/O and remains available after Close.
func (s StoreSet) HTTPPreAuthSessionLifetimeMetadata() (SessionLifetimeMetadata, bool) {
	if s.state == nil {
		return SessionLifetimeMetadata{}, false
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	features := s.state.features
	if features == nil || features.httpPreAuth == nil {
		return SessionLifetimeMetadata{}, false
	}
	return sessionLifetimeMetadata(features.httpPreAuth.lifetime)
}

// HTTPEnterpriseSAMLSessionLifetimeMetadata reads the independently selected
// HTTP SAML session policy, not HTTP pre-auth or native-only SAML issuance.
// False means this owner is absent or its lifetime configuration is invalid.
// This read performs no I/O and remains available after Close.
func (s StoreSet) HTTPEnterpriseSAMLSessionLifetimeMetadata() (SessionLifetimeMetadata, bool) {
	if s.state == nil {
		return SessionLifetimeMetadata{}, false
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	features := s.state.features
	if features == nil || features.enterpriseSAML == nil || features.enterpriseSAML.http == nil {
		return SessionLifetimeMetadata{}, false
	}
	return sessionLifetimeMetadata(features.enterpriseSAML.http.Lifetime)
}

func sessionLifetimeMetadata(config session.LifetimeConfig) (SessionLifetimeMetadata, bool) {
	// Use the session owner's configuration validation, including for SAML
	// whose HTTP feature may not yet be built. Discard the resolved choice so
	// browser or freshness clamping cannot change the reported configuration.
	if _, err := session.ResolveRememberPolicy(session.RememberDefault, config); err != nil {
		return SessionLifetimeMetadata{}, false
	}
	return SessionLifetimeMetadata{
		RememberDefault: config.Default == session.PersistentSession,
		AbsoluteTTL:     config.AbsoluteTTL,
		IdleTTL:         config.IdleTTL,
		RefreshAfter:    config.RefreshAfter,
		FreshFor:        config.FreshFor,
	}, true
}
