package reference

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"time"

	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

const sessionBearerIssuanceField = "reference_http_session_bearer_issuance"

// HTTPSessionBearerIssuanceConfiguration selects the original password-cookie
// authorizer and one exact same-audience bearer target on a separate HTTPS host.
// Target fixes audience, origin and response transport, never cookie authority.
// Issuer and Preparation select existing capability custody for that audience;
// the native owner retains the original keyed command, one-use and commit rules.
// Session.BearerIssuanceHistory must remain selected after installation even
// when this HTTP selection is removed. Construction performs no I/O.
type HTTPSessionBearerIssuanceConfiguration struct {
	Target                  session.BearerIssuanceTarget
	Issuer                  capabilitypg.IssuerConfig
	Preparation             capabilitypg.IssuancePreparationConfig
	Deployment, EnvelopeKey string
}

// Format hides borrowed deployment and signing/replay custody.
func (HTTPSessionBearerIssuanceConfiguration) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, "reference.HTTPSessionBearerIssuanceConfiguration(redacted)")
}

// MarshalJSON denies implicit export of borrowed key custody.
func (HTTPSessionBearerIssuanceConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalText denies implicit export of borrowed key custody.
func (HTTPSessionBearerIssuanceConfiguration) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

type sessionBearerIssuanceState struct {
	authorize *sessionpg.BearerAuthorizer
	issue     *sessionpg.BearerIssuer
	reader    *sessionpg.BearerSessionService
	rate      *identityhttp.KeyedSecretRateLimiter
	source    identityhttp.Origin
	target    session.BearerIssuanceTarget
	now       func() time.Time
	duration  time.Duration
}

func composeSessionBearerIssuance(c StoreConfiguration, d ReferenceDependencies, selected *sessionState, rate *httpRateState) (*sessionBearerIssuanceState, error) {
	if c.HTTPSession == nil || c.HTTPSession.BearerIssuance == nil {
		return nil, nil
	}
	invalid := func(part string) error {
		return identity.InvalidInputError{Field: sessionBearerIssuanceField + "_" + part}
	}
	if selected == nil || c.Session == nil || !c.Session.BearerIssuanceHistory ||
		c.PasswordSignin == nil || c.PasswordSignin.PreAuth == nil || c.HTTPPasswordSignin == nil ||
		c.PasswordSignup == nil || c.HTTPRate == nil || rate == nil || d.PostgreSQL == nil || d.EnvelopeKeys == nil ||
		c.HTTPSession.Transport != session.CredentialCookie {
		return nil, invalid("owners")
	}
	n := *c.HTTPSession.BearerIssuance
	p := c.PasswordSignin.Native
	source := identityhttp.Origin(c.PasswordSignin.PreAuth.Origin)
	e := c.Session.Native.Execution
	if p.Transport != password.CookieSignin || p.Username != nil || p.Phone != nil || p.Session != e.Repository ||
		!sessionIssuanceMatches(*c.Session, p.Issuance, p.CSRFKey) || len(c.Session.CSRFKeys) == 0 ||
		!slices.Contains(c.HTTPSession.TrustedOrigins, source) || source == identityhttp.Origin(n.Target.Origin()) ||
		n.Target.Audience() != selected.readerAudience || n.Issuer.Audience != selected.readerAudience ||
		c.HTTPSession.AccountSessions ||
		c.HTTPSession.Transfer != nil && c.HTTPSession.Transfer.TargetOrigin == identityhttp.Origin(n.Target.Origin()) {
		return nil, invalid("profile")
	}
	if _, err := session.NewBearerIssuanceTarget(n.Target.Origin(), n.Target.Audience(), n.Target.Transport()); err != nil {
		return nil, invalid("target")
	}
	issuer, err := capabilitypg.NewIssuer(n.Issuer)
	if err != nil {
		return nil, invalid("issuer")
	}
	preparation, err := capabilitypg.NewIssuancePreparationCodec(issuer, n.Preparation)
	if err != nil {
		return nil, invalid("preparation")
	}
	counters, err := riskpg.NewRepository(c.PasswordSignup.Counters)
	if err != nil {
		return nil, invalid("protected_counters")
	}
	crypto, err := envelope.NewService(d.EnvelopeKeys)
	if err != nil {
		return nil, invalid("output_envelope")
	}
	validation := c.Session.Native.Validation
	validation.Clock = e.Clock
	primary := sessionpg.SessionServiceConfig{Repository: e.Repository, Profile: p.Profile, Validation: validation}
	authorizer, err := sessionpg.NewBearerAuthorizer(d.PostgreSQL, sessionpg.BearerAuthorizerConfig{
		Execution: e, Source: primary, SourceOrigin: string(source), Target: n.Target, SourceCSRF: p.CSRFKey,
		RequestKeys: c.PasswordSignup.Native.RequestKeys, Counters: counters, Capabilities: issuer, Preparation: preparation,
		Envelopes: crypto, EnvelopeKey: n.EnvelopeKey, Deployment: n.Deployment, Issuer: n.Issuer.Crypto.Issuer,
	})
	if err != nil {
		return nil, invalid("authorizer")
	}
	issue, err := sessionpg.NewBearerIssuer(authorizer)
	if err != nil {
		return nil, invalid("issuer_owner")
	}
	reader, err := sessionpg.NewBearerSessionService(d.PostgreSQL, primary, n.Target.Audience())
	if err != nil {
		return nil, invalid("reader")
	}
	limiter, err := identityhttp.NewKeyedSecretRateLimiter(identityhttp.KeyedSecretRateConfig{
		Shared: rate.backend, Namespace: c.HTTPRate.Namespace, Key: c.HTTPRate.IdentifierKey,
		Now: e.Clock.Now, MaximumDuration: c.HTTPRate.MaximumDuration,
	})
	if err != nil {
		return nil, invalid("transport_rate")
	}
	return &sessionBearerIssuanceState{authorize: authorizer, issue: issue, reader: reader, rate: limiter,
		source: source, target: n.Target, now: e.Clock.Now, duration: selected.config.MaximumDuration}, nil
}

func (s *sessionBearerIssuanceState) close() {
	if s != nil {
		_ = s.rate.Close()
	}
}

func bearerIssuanceOriginPairAllowed(network identityhttp.NetworkConfig, source, target identityhttp.Origin) bool {
	if _, err := session.NewBearerIssuanceTarget(string(source), "reference-origin-validation", session.BearerTransportBody); err != nil {
		return false
	}
	if _, err := session.NewBearerIssuanceTarget(string(target), "reference-origin-validation", session.BearerTransportBody); err != nil {
		return false
	}
	// This first profile preserves the incumbent browser GET on its own host;
	// API_OPERATIONS bearer issuance must not silently replace cookie authority.
	return transferOriginPairAllowed(network, source, target)
}

func (s *Server) sessionBearerIssuanceOperations(network identityhttp.NetworkConfig) ([]identityhttp.OperationDescriptor, error) {
	n := s.state.features.sessionBearerIssuance
	if n == nil {
		return nil, nil
	}
	if !bearerIssuanceOriginPairAllowed(network, n.source, identityhttp.Origin(n.target.Origin())) {
		return nil, identity.InvalidInputError{Field: sessionBearerIssuanceField + "_origins"}
	}
	authorize, err := sessionhttp.NewBearerAuthorizeOperation(sessionhttp.BearerAuthorizeConfig{
		Network: network, Origin: n.source, Cookie: s.state.features.session.config.Cookie, Target: n.target,
		Rate: n.rate, Now: n.now, MaximumDuration: n.duration,
		Authorize: func(ctx context.Context, in sessionhttp.BearerAuthorizeInput) (sessionhttp.BearerAuthorization, error) {
			out, err := n.authorize.Authorize(ctx, sessionpg.BearerAuthorizeRequest{Source: in.Source, CSRF: in.CSRF, Origin: in.Origin, Network: in.Network, Intent: in.Intent})
			return sessionhttp.BearerAuthorization{Receipt: out.Receipt, Authorization: out.Authorization, Replayed: out.Replayed}, err
		},
	})
	if err != nil {
		return nil, err
	}
	issue, err := sessionhttp.NewBearerIssueOperation(sessionhttp.BearerIssueConfig{
		Network: network, Origin: identityhttp.Origin(n.target.Origin()), Transport: n.target.Transport(),
		Rate: n.rate, Now: n.now, MaximumDuration: n.duration,
		Issue: func(ctx context.Context, facts identityhttp.NetworkFacts, in session.BearerIssueRequest) (session.BearerIssueResult, error) {
			out, err := n.issue.Issue(ctx, sessionpg.BearerIssueRequest{Intent: in, Network: facts.ClientIP()})
			if err == nil && out.Replayed && out.Receipt.Outcome == identity.CommitOutcomeCommitted {
				if out.Receipt.Validate() != nil || out.Receipt.Binding.TenantID != facts.TenantID() || out.Receipt.Binding.OperationID != "identity.session.bearer-issue" ||
					out.Receipt.Feature == nil || out.Receipt.Feature.Operation != kernel.SessionBearerIssueRegistration().Operation || out.Issuance != (session.BearerIssueResult{}) {
					return session.BearerIssueResult{}, identity.UnavailableError{}
				}
				return session.BearerIssueResult{}, identity.ConflictError{}
			}
			return out.Issuance, err
		},
	})
	if err != nil {
		return nil, err
	}
	authorize.Handler, err = guardBearerIssuanceOrigin(network, n.source, authorize.Handler)
	if err != nil {
		return nil, err
	}
	issue.Handler, err = guardBearerIssuanceOrigin(network, identityhttp.Origin(n.target.Origin()), issue.Handler)
	if err != nil {
		return nil, err
	}
	return []identityhttp.OperationDescriptor{authorize, issue}, nil
}

func guardBearerIssuanceOrigin(network identityhttp.NetworkConfig, origin identityhttp.Origin, next http.Handler) (http.Handler, error) {
	resolver, err := identityhttp.NewNetworkResolver(network)
	if err != nil || next == nil {
		return nil, identity.InvalidInputError{Field: sessionBearerIssuanceField + "_origin"}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		facts, err := resolver.Resolve(r)
		if err != nil || facts.Realm() != identityhttp.RealmTenant || facts.Origin() != string(origin) {
			rejectBearerIssuanceOrigin(w)
			return
		}
		next.ServeHTTP(w, r)
	}), nil
}

func rejectBearerIssuanceOrigin(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusMisdirectedRequest)
	_, _ = io.WriteString(w, "{\"error\":\"misdirected_request\"}\n")
}

func selectBearerIssuanceGet(network identityhttp.NetworkConfig, target identityhttp.Origin, ordinary, bearer http.Handler) (http.Handler, error) {
	resolver, err := identityhttp.NewNetworkResolver(network)
	if err != nil || ordinary == nil || bearer == nil {
		return nil, identity.InvalidInputError{Field: sessionBearerIssuanceField + "_get"}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		facts, err := resolver.Resolve(r)
		if err != nil {
			rejectBearerIssuanceOrigin(w)
			return
		}
		if facts.Realm() == identityhttp.RealmTenant && facts.Origin() == string(target) {
			bearer.ServeHTTP(w, r)
			return
		}
		ordinary.ServeHTTP(w, r)
	}), nil
}

func (s *Server) selectSessionBearerIssuanceGet(network identityhttp.NetworkConfig, c sessionhttp.GetConfig, ops []identityhttp.OperationDescriptor) error {
	n := s.state.features.sessionBearerIssuance
	if n == nil {
		return nil
	}
	// Select only the native alias read. Cookie/cache/guest/enrichment/account
	// projections remain solely on the incumbent browser handler.
	selected := sessionhttp.GetConfig{Network: network, Sessions: c.Sessions, Rate: c.Rate, Transport: session.CredentialBearer,
		Cookie: c.Cookie, Now: n.now, MaximumDuration: n.duration, ReadOnly: n.reader}
	bearer, err := sessionhttp.NewGetHandler(selected)
	if err != nil {
		return err
	}
	for i := range ops {
		if ops[i].Record.OperationID != "identity.session.get" {
			continue
		}
		ops[i].Handler, err = selectBearerIssuanceGet(network, identityhttp.Origin(n.target.Origin()), ops[i].Handler, bearer)
		if err != nil {
			return err
		}
		return describeBearerIssuanceGet(ops[i].Wire)
	}
	return identity.InvalidInputError{Field: sessionBearerIssuanceField + "_get"}
}

func describeBearerIssuanceGet(wire *identityhttp.WireOperation) error {
	if wire == nil {
		return identity.InvalidInputError{Field: sessionBearerIssuanceField + "_wire"}
	}
	var definition map[string]any
	if err := json.Unmarshal(wire.Definition, &definition); err != nil {
		return err
	}
	security, ok := definition["security"].([]any)
	if !ok {
		return identity.InvalidInputError{Field: sessionBearerIssuanceField + "_wire"}
	}
	description, ok := definition["description"].(string)
	if !ok {
		return identity.InvalidInputError{Field: sessionBearerIssuanceField + "_wire"}
	}
	definition["security"] = append(security, map[string]any{"IssuedSessionBearer": []string{}})
	definition["description"] = description + " At the separately configured bearer-issuance HTTPS target only, Authorization selects the native same-audience alias reader. Cookies, cache, anonymous, account selection and enrichment are not used there; no credential fallback or bearer signout is selected. Other origins retain their original cookie reader."
	var err error
	wire.Definition, err = json.Marshal(definition)
	if err != nil {
		return err
	}
	scheme, err := json.Marshal(map[string]any{"type": "http", "scheme": "bearer", "description": "Native bearer-issuance alias admitted only at its separately configured exact HTTPS target and bound audience; no cookie fallback."})
	if err != nil {
		return err
	}
	wire.SecuritySchemes = append(wire.SecuritySchemes, identityhttp.WireComponent{Name: "IssuedSessionBearer", Definition: scheme})
	return nil
}

func (s *Server) sessionBearerIssuanceCORS() []identityhttp.CORSRoutePolicy {
	n := s.state.features.sessionBearerIssuance
	if n == nil {
		return nil
	}
	policy := identityhttp.CORSRoutePolicy{Method: http.MethodPost, Path: "/v1/session/bearer-issue", Credentials: identityhttp.CORSNoCredentials,
		Origins: []identityhttp.Origin{identityhttp.Origin(n.target.Origin())}, AllowedHeaders: []string{"Content-Type"}}
	if n.target.Transport() == session.BearerTransportResponseHeader {
		policy.ExposedHeaders = []string{"X-Identity-Session-Bearer", "X-Identity-Session-Bearer-Expires-At"}
	}
	return []identityhttp.CORSRoutePolicy{policy}
}
