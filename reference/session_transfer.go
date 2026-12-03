package reference

import (
	"context"
	"fmt"
	"io"
	"net/url"
	"slices"
	"time"

	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/password"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

const sessionTransferField = "reference_http_session_transfer"

// HTTPSessionTransferConfiguration opts into a genuine password-browser
// transfer to a separate cookie host in the same tenant and service audience.
// The graph reuses its native password, session, policy and counter owners.
// Issuer and Preparation select session-audience capability custody, not
// email authority. The target gets a fixed five-minute flow cookie, and the
// child bearer is response-only.
// TargetLookupKey is current; retained keys are additional old flow keys.
// Select the immutable native history via Session.TransferIssuancePredecessor.
type HTTPSessionTransferConfiguration struct {
	TargetOrigin            identityhttp.Origin
	TargetActor             identity.ActorID
	TargetPolicy            string
	TargetLookupKey         session.DigestKey
	RetainedTargetKeys      []session.DigestKey
	Issuer                  capabilitypg.IssuerConfig
	Preparation             capabilitypg.IssuancePreparationConfig
	Deployment, EnvelopeKey string
}

// Format hides borrowed deployment and lookup keys.
func (HTTPSessionTransferConfiguration) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, "reference.HTTPSessionTransferConfiguration(redacted)")
}

// MarshalJSON denies implicit export of retained lookup custody.
func (HTTPSessionTransferConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalText denies implicit export of retained lookup custody.
func (HTTPSessionTransferConfiguration) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

type sessionTransferState struct {
	gen            *sessionpg.TransferGenerator
	consume        *sessionpg.TransferConsumer
	opener         *session.PreAuthIssuer
	reader         *session.TransferredSessionService
	rate           *identityhttp.KeyedSecretRateLimiter
	source, target identityhttp.Origin
	targetCookie   session.CookiePolicy
	policy         string
	policyVersion  uint64
	now            func() time.Time
	duration       time.Duration
}

func composeSessionTransfer(c StoreConfiguration, d ReferenceDependencies, selected *sessionState, rate *httpRateState) (*sessionTransferState, error) {
	if c.HTTPSession == nil || c.HTTPSession.Transfer == nil {
		return nil, nil
	}
	invalid := func(part string) error { return identity.InvalidInputError{Field: sessionTransferField + "_" + part} }
	if selected == nil || selected.transferHistory == nil || c.Session == nil || c.PasswordSignin == nil || c.PasswordSignin.PreAuth == nil || c.HTTPPasswordSignin == nil ||
		c.OTP == nil || c.OTP.PreAuth == nil || c.HTTPPreAuth == nil || c.PasswordSignup == nil || c.HTTPRate == nil || rate == nil ||
		d.PostgreSQL == nil || d.EnvelopeKeys == nil || c.HTTPSession.Transport != session.CredentialCookie {
		return nil, invalid("owners")
	}
	n := *c.HTTPSession.Transfer
	p := c.PasswordSignin.Native
	source := identityhttp.Origin(c.PasswordSignin.PreAuth.Origin)
	// The published session state retains only HTTP cookie/duration; build
	// native siblings from the same original selection before it is discarded.
	native := c.Session.Native
	e := native.Execution
	flowCookie := c.OTP.PreAuth.Cookie
	if p.Transport != password.CookieSignin || p.Username != nil || p.Phone != nil || p.Session != e.Repository ||
		len(c.Session.CSRFKeys) == 0 || !sessionIssuanceMatches(*c.Session, p.Issuance, p.CSRFKey) ||
		!slices.Contains(c.HTTPSession.TrustedOrigins, source) || source != identityhttp.Origin(c.OTP.PreAuth.Origin) ||
		n.TargetOrigin == source || n.Issuer.Audience != selected.readerAudience {
		return nil, invalid("profile")
	}
	target, err := session.NewSessionTransferTarget(string(n.TargetOrigin), selected.readerAudience, session.TransferResponseOnly)
	if err != nil {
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
	protected, err := riskpg.NewRepository(c.PasswordSignup.Counters)
	if err != nil {
		return nil, invalid("protected_counters")
	}
	crypto, err := envelope.NewService(d.EnvelopeKeys)
	if err != nil {
		return nil, invalid("output_envelope")
	}
	validation := native.Validation
	validation.Clock = e.Clock
	primary := sessionpg.SessionServiceConfig{Repository: e.Repository, Profile: p.Profile, Validation: validation}
	gen, err := sessionpg.NewTransferGenerator(d.PostgreSQL, sessionpg.TransferGeneratorConfig{Execution: e, Source: primary, SourceOrigin: string(source), Target: target,
		TargetPolicy: n.TargetPolicy, TargetPolicyVersion: e.PolicyVersion, SourceCSRF: p.CSRFKey, RequestKeys: c.PasswordSignup.Native.RequestKeys,
		Counters: protected, Capabilities: issuer, Preparation: preparation, Envelopes: crypto, EnvelopeKey: n.EnvelopeKey, Deployment: n.Deployment})
	if err != nil {
		return nil, invalid("generation")
	}
	cons, err := sessionpg.NewTransferConsumer(gen, append([]session.DigestKey{n.TargetLookupKey}, n.RetainedTargetKeys...))
	if err != nil {
		return nil, invalid("redemption")
	}
	reader, err := sessionpg.NewTransferredSessionService(d.PostgreSQL, primary, target)
	if err != nil {
		return nil, invalid("reader")
	}
	coordinator := e.Coordinator
	coordinator.FinalAuthentication = nil // Flow opening admits no authenticated user.
	issue, err := sessionpg.NewPreAuthIssueExecutor(d.PostgreSQL, sessionpg.PreAuthIssueExecutorConfig{Repository: e.Repository, Coordinator: coordinator, Authorization: e.Authorization, Clock: e.Clock,
		ActorID: n.TargetActor, Purpose: session.PreAuthSessionTransfer, Action: session.SessionTransferConsumeAction, Origin: target.Origin(), PolicyID: n.TargetPolicy, PolicyVersion: e.PolicyVersion, AuditRetentionVersion: e.AuditRetentionVersion})
	if err != nil {
		return nil, invalid("flow_executor")
	}
	opener, err := session.NewPreAuthIssuer(issue, session.PreAuthIssuerConfig{ActorID: n.TargetActor, Purpose: session.PreAuthSessionTransfer, Action: session.SessionTransferConsumeAction, Origin: target.Origin(),
		PolicyID: n.TargetPolicy, PolicyVersion: e.PolicyVersion, Clock: e.Clock, MaximumDuration: e.Repository.MaximumDuration, FlowTTL: 5 * time.Minute, LookupKey: n.TargetLookupKey, TokenSize: 32, Cookie: flowCookie})
	if err != nil {
		return nil, invalid("flow_issuer")
	}
	limit, err := identityhttp.NewKeyedSecretRateLimiter(identityhttp.KeyedSecretRateConfig{Shared: rate.backend, Namespace: c.HTTPRate.Namespace, Key: c.HTTPRate.IdentifierKey, Now: e.Clock.Now, MaximumDuration: c.HTTPRate.MaximumDuration})
	if err != nil {
		return nil, invalid("transport_rate")
	}
	return &sessionTransferState{gen: gen, consume: cons, opener: opener, reader: reader, rate: limit, source: source, target: n.TargetOrigin,
		targetCookie: flowCookie, policy: n.TargetPolicy, policyVersion: e.PolicyVersion, now: e.Clock.Now, duration: selected.config.MaximumDuration}, nil
}

func (s *sessionTransferState) close() {
	if s != nil {
		_ = s.rate.Close()
	}
}

func (s *Server) sessionTransferOperations(network identityhttp.NetworkConfig) ([]identityhttp.OperationDescriptor, error) {
	n := s.state.features.sessionTransfer
	if n == nil {
		return nil, nil
	}
	if !transferOriginPairAllowed(network, n.source, n.target) {
		return nil, identity.InvalidInputError{Field: sessionTransferField}
	}
	ops, err := sessionhttp.NewTransferOperations(sessionhttp.TransferOperationsConfig{Network: network, SourceOrigin: n.source, TargetOrigin: n.target,
		SourceCookie: s.state.features.session.config.Cookie, TargetCookie: n.targetCookie, Rate: n.rate, Now: n.now, MaximumDuration: n.duration,
		Generate: func(ctx context.Context, in sessionhttp.TransferGenerateInput) (sessionhttp.TransferGeneration, error) {
			out, err := n.gen.Generate(ctx, sessionpg.TransferGenerateRequest{Source: in.Source, CSRF: in.CSRF, Origin: in.Origin, Network: in.Network, TargetFlowID: in.FlowID, RequestKey: in.RequestKey})
			return sessionhttp.TransferGeneration{Receipt: out.Receipt, Proof: out.Proof, ExpiresAt: out.ExpiresAt, Replayed: out.Replayed}, err
		},
		Consume: func(ctx context.Context, in sessionhttp.TransferConsumeInput) (sessionhttp.TransferConsumption, error) {
			out, err := n.consume.Consume(ctx, sessionpg.TransferConsumeRequest{Origin: in.Origin, TenantID: in.TenantID, FlowID: in.FlowID, Cookie: in.Cookie, Proof: in.Proof, RequestKey: in.RequestKey, Network: in.Network})
			return sessionhttp.TransferConsumption{Receipt: out.Receipt, Token: out.Token, Replayed: out.Replayed}, err
		}})
	if err != nil {
		return nil, identity.InvalidInputError{Field: sessionTransferField}
	}
	return ops, nil
}

func transferOriginPairAllowed(network identityhttp.NetworkConfig, source, target identityhttp.Origin) bool {
	s, sourceErr := url.Parse(string(source))
	t, targetErr := url.Parse(string(target))
	// An origin can differ only by port. Browser cookies cannot, so such a
	// pair would not isolate target-flow custody from the source host.
	if sourceErr != nil || targetErr != nil || s.Hostname() == t.Hostname() {
		return false
	}
	var sourceTenant, targetTenant identity.TenantID
	for _, mapping := range network.TenantHosts {
		if mapping.Host == s.Hostname() {
			sourceTenant = mapping.TenantID
		}
		if mapping.Host == t.Hostname() {
			targetTenant = mapping.TenantID
		}
	}
	return sourceTenant != "" && sourceTenant == targetTenant
}
