package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// StatelessSessionIssuer issues a separate offline compatibility cookie from
// one original browser credential using current primary admission. It never
// verifies offline cookies as current authority or publishes an HTTP route.
type StatelessSessionIssuer interface {
	IssueCookie(context.Context, session.GetRequest) (session.StatelessSessionCookie, error)
}

type composedStatelessSession struct{ state *storeState }

// StatelessSessions returns the explicitly selected native cookie issuer.
// Calls require an initialized graph and a configured tenant. Closing the
// graph prevents further issuance, not offline reading of previously issued
// cookies by separate applications.
func (f FeatureSet) StatelessSessions() (StatelessSessionIssuer, error) {
	s := f.state
	if s == nil {
		return nil, identity.UnavailableError{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.features == nil || !s.features.composed || s.features.session == nil || s.features.session.stateless == nil {
		return nil, identity.UnavailableError{}
	}
	return composedStatelessSession{state: s}, nil
}

func (s composedStatelessSession) IssueCookie(ctx context.Context, req session.GetRequest) (session.StatelessSessionCookie, error) {
	work, done, err := (composedPasswordReset{state: s.state}).enter(ctx, req.TenantID)
	if err != nil {
		return session.StatelessSessionCookie{}, err
	}
	defer done()
	return s.state.features.session.stateless.IssueCookie(work, req)
}

func composeStatelessSession(c StoreConfiguration, primary *session.SessionService) (*session.StatelessSessionCodec, error) {
	if c.Session == nil || c.Session.Stateless == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_session_stateless"}
	native := c.Session.Native
	selected := *c.Session.Stateless
	if !primary.Configured() || selected.Source != nil || selected.Clock != nil || selected.Audience != "" || c.Session.AccountSets != nil {
		return nil, invalid
	}
	primaryCookie, err := native.Cookie.DeletionAttributes()
	if err != nil {
		return nil, invalid
	}
	offlineCookie, err := selected.Cookie.DeletionAttributes()
	if err != nil || offlineCookie.Name == primaryCookie.Name {
		return nil, invalid
	}
	if h := c.HTTPSession; h != nil {
		if h.Transport != session.CredentialCookie || h.AccountSelection || h.AccountSessions {
			return nil, invalid
		}
		if h.CompanionCache != nil {
			companion, err := h.CompanionCache.Cookie.DeletionAttributes()
			if err != nil || companion.Name == offlineCookie.Name {
				return nil, invalid
			}
		}
	}
	selected.Source = primary
	selected.Clock = native.Execution.Clock
	selected.Audience = native.Validation.Audience
	codec, err := session.NewStatelessSessionCodec(selected)
	if err != nil {
		return nil, invalid
	}
	return codec, nil
}
