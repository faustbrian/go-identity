package reference

import (
	"context"
	"errors"
	"io"
	"net/http"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

const sessionFamilyReplayHTTPField = "reference_http_session_family_replay"

func validateSessionFamilyReplayHTTP(c StoreConfiguration) error {
	if c.HTTPSession == nil || !c.HTTPSession.FamilyReplayRevocation {
		return nil
	}
	if c.HTTPSession.Refresh == nil || c.HTTPSession.Transport != session.CredentialCookie || c.Session == nil || c.Session.CanonicalFamilyCache == nil {
		return identity.InvalidInputError{Field: sessionFamilyReplayHTTPField}
	}
	return nil
}

// guardSessionFamilyReplay runs the selected native replay guard on the exact
// refresh route before ordinary rotation. Only a same-tenant HTTPS request from
// a trusted Origin presenting the session cookie reaches the guard; the guard
// itself derives user, family and expiry from retired primary lineage, so an
// active, absent or foreign cookie changes nothing. The refresh owner then
// answers as usual: a retired cookie is still denied and never rotated.
func (s *Server) guardSessionFamilyReplay(network identityhttp.NetworkConfig, cookie session.CookiePolicy, origins []identityhttp.Origin, path string, next http.Handler) (http.Handler, error) {
	service := &CanonicalSessionFamilyCacheService{state: s.state}
	check := func(ctx context.Context, input sessionpg.FamilyReplayInput) error {
		_, err := service.CheckReplay(ctx, input)
		return err
	}
	return newSessionFamilyReplayHandler(network, cookie, origins, path, check, next)
}

// newSessionFamilyReplayHandler wraps next with check, the native replay
// guard. A check error other than a lost family CAS answers 503 without
// reaching next, so a guard outage never rotates or silently skips revocation.
func newSessionFamilyReplayHandler(network identityhttp.NetworkConfig, cookie session.CookiePolicy, origins []identityhttp.Origin, path string,
	check func(context.Context, sessionpg.FamilyReplayInput) error, next http.Handler) (http.Handler, error) {
	invalid := identity.InvalidInputError{Field: sessionFamilyReplayHTTPField}
	resolver, err := identityhttp.NewNetworkResolver(network)
	if err != nil {
		return nil, invalid
	}
	decoder, err := identityhttp.NewRequestDecoder(network.Limits)
	if err != nil {
		return nil, invalid
	}
	guard, err := identityhttp.NewOriginGuard(identityhttp.OriginGuardConfig{Network: resolver, TrustedOrigins: origins, RefererFallback: identityhttp.RefererFallbackDeny})
	if err != nil {
		return nil, invalid
	}
	attributes, err := cookie.DeletionAttributes()
	if err != nil {
		return nil, invalid
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != path || r.URL.EscapedPath() != path {
			next.ServeHTTP(w, r)
			return
		}
		facts, err := resolver.Resolve(r)
		if err != nil || facts.Realm() != identityhttp.RealmTenant || facts.Scheme() != "https" {
			next.ServeHTTP(w, r)
			return
		}
		if _, err := guard.Check(r); err != nil {
			next.ServeHTTP(w, r)
			return
		}
		wire, found, err := decoder.CookieBearer(r, attributes.Name, identityhttp.HeaderOptional)
		if err != nil || !found {
			next.ServeHTTP(w, r)
			return
		}
		token, err := session.ParseToken(wire.Token())
		if err != nil {
			next.ServeHTTP(w, r)
			return
		}
		command, commandErr := identity.NewCommandID()
		event, eventErr := identity.NewLifecycleEventID()
		if commandErr != nil || eventErr != nil {
			sessionFamilyReplayUnavailable(w)
			return
		}
		// Each request is its own protective command. A repeated replay of an
		// already revoked family loses the native version CAS and stays denied.
		err = check(r.Context(), sessionpg.FamilyReplayInput{
			TenantID: facts.TenantID(), Token: token, CommandID: command,
			CorrelationID: string(command), LifecycleEventID: event,
		})
		var conflict identity.ConflictError
		if err != nil && !errors.As(err, &conflict) {
			sessionFamilyReplayUnavailable(w)
			return
		}
		next.ServeHTTP(w, r)
	}), nil
}

func sessionFamilyReplayUnavailable(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusServiceUnavailable)
	_, _ = io.WriteString(w, "{\"commitOutcome\":\"none\",\"error\":\"unavailable\"}\n")
}
