package postgres

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"strings"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	authoritypg "github.com/faustbrian/go-authorization/v3/postgres"
	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/oauth/onetap"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

// OneTapCompletionConfig selects existing-linked-account native One Tap with
// opaque cookie sessions. FlowKeys is the bounded versioned set of retained
// browser-flow keys. The issuer uses the start owner's authoritative clock.
// HostedDomain is a trusted Google signed-claim restriction, never a client
// option; the separate generic direct-assertion constructor rejects it.
type OneTapCompletionConfig struct {
	ConfigurationID, PolicyNamespace, Audience, HostedDomain string
	FlowKeys                                                 map[uint32]session.DigestKey
	Issuer                                                   session.IssuerConfig
	CSRF                                                     session.CSRFKey
	// LastLoginMethod, when set, records the provider's ProviderLoginMethod as
	// the durable last-login observation inside each successful One Tap
	// signin's own commit. The policy must allow that method.
	LastLoginMethod *session.LastLoginMethodPolicy
}

// OneTapCompletionService composes existing owners for one tenant and exact
// Google provider profile. It starts no resources. Borrowed dependencies must
// outlive calls; each callback has independent temporary credential custody.
type OneTapCompletionService struct {
	start     *OneTapStartService
	config    OneTapCompletionConfig
	profile   [32]byte
	validator oneTapCallbackValidator
	policy    *authoritypg.AuthorityStore
	effect    *sessionpg.OneTapCallbackEffect
	signup    *signupState
}

// NewOneTapCompletionService freezes trusted callback policy without IO,
// entropy or migration. It does not select link, signup, or MFA bypass.
func NewOneTapCompletionService(start *OneTapStartService, c OneTapCompletionConfig) (*OneTapCompletionService, error) {
	if start != nil && start.credentialProfile != oneTapGoogleCredential {
		return nil, identity.InvalidInputError{Field: "oauth_onetap_completion"}
	}
	return newOneTapCompletionService(start, c, session.PreAuthProviderCallback)
}

// NewOneTapRedirectCompletionService explicitly selects completion of an
// original NewOneTapRedirectStartService flow at its exact registered endpoint.
// HostedDomain remains the trusted exact signed-claim restriction. This does not
// enable HTTP, signup, linking or an MFA bypass; all existing effect owners apply.
func NewOneTapRedirectCompletionService(start *OneTapStartService, c OneTapCompletionConfig) (*OneTapCompletionService, error) {
	return newOneTapCompletionService(start, c, session.PreAuthProviderRedirect)
}

func newOneTapCompletionService(start *OneTapStartService, c OneTapCompletionConfig, mode session.PreAuthProviderMode) (*OneTapCompletionService, error) {
	invalid := identity.InvalidInputError{Field: "oauth_onetap_completion"}
	if start == nil || start.config == nil || start.selected.Mode != mode || !rpASCII(c.ConfigurationID, 1, 128) || len(c.FlowKeys) < 1 || len(c.FlowKeys) > 32 || c.Issuer.Authority != nil {
		return nil, invalid
	}
	base := start.config()
	if c.Issuer.MaximumDuration > base.MaximumDuration {
		return nil, invalid
	}
	c.Issuer.Clock = base.Issuance.Clock
	if _, err := session.NewOneTapSessionIssuerWithCSRF(&oneTapCallbackPhase{}, c.Issuer, c.CSRF); err != nil {
		return nil, invalid
	}
	for version := range c.FlowKeys {
		if version == 0 {
			return nil, invalid
		}
	}
	validation := onetap.ProviderBoundConfig{Provider: base.Provider, TenantID: base.TenantID,
		Origin: base.Issuance.Origin, PolicyID: base.Issuance.PolicyID, PolicyVersion: base.Issuance.PolicyVersion, Clock: base.Issuance.Clock, HostedDomain: c.HostedDomain}
	var validator oneTapCallbackValidator
	var err error
	if start.credentialProfile == oneTapSignedAssertion {
		var selected *onetap.AssertionValidator
		selected, err = onetap.NewAssertionValidator(onetap.AssertionConfig{Provider: base.Provider, TenantID: base.TenantID, Origin: base.Issuance.Origin, PolicyID: base.Issuance.PolicyID, PolicyVersion: base.Issuance.PolicyVersion, Clock: base.Issuance.Clock})
		validator = oneTapAssertionValidator{selected}
	} else {
		var selected *onetap.ProviderBoundValidator
		if mode == session.PreAuthProviderRedirect {
			selected, err = onetap.NewProviderBoundRedirectValidator(validation, base.Issuance.CallbackURL)
		} else {
			selected, err = onetap.NewProviderBoundValidator(validation)
		}
		validator = oneTapGoogleValidator{selected}
	}
	if err != nil {
		return nil, invalid
	}
	// #nosec G101 -- credential kind and owner labels, not credentials.
	profile := sessionpg.IdentifierAdmissionConfig{GlobalAuthorityID: base.GlobalAuthorityID, PolicyNamespace: c.PolicyNamespace, Audience: c.Audience, AuthenticationMethod: "oauth", CredentialKind: identity.CredentialProvider, CredentialOwner: "identity/oauth"}
	var effect *sessionpg.OneTapCallbackEffect
	if start.credentialProfile == oneTapSignedAssertion {
		effect, err = sessionpg.NewAssertionOneTapCallbackEffect(base.Session, profile, start.selected, base.Provider.Profile().Issuer)
	} else {
		effect, err = sessionpg.NewOneTapCallbackEffect(base.Session, profile, start.selected)
	}
	if err != nil {
		return nil, invalid
	}
	if c.LastLoginMethod != nil {
		lastLogin := *c.LastLoginMethod
		c.LastLoginMethod = &lastLogin
		effect, err = effect.WithLastLoginMethod(lastLogin, ProviderLoginMethod(base.Provider))
		if err != nil {
			return nil, identity.InvalidInputError{Field: "oauth_onetap_last_login_method"}
		}
	}
	policy, err := authoritypg.NewAuthorityStore(start.pool.Raw(), base.MaximumDuration)
	if err != nil {
		return nil, invalid
	}
	frame, err := json.Marshal(struct {
		Start                                 [32]byte
		ID, Namespace, Audience, HostedDomain string
	}{start.profile, c.ConfigurationID, c.PolicyNamespace, c.Audience, c.HostedDomain})
	if err != nil {
		return nil, invalid
	}
	defer clear(frame)
	c.ConfigurationID, c.PolicyNamespace, c.Audience, c.HostedDomain = strings.Clone(c.ConfigurationID), strings.Clone(c.PolicyNamespace), strings.Clone(c.Audience), strings.Clone(c.HostedDomain)
	c.FlowKeys = maps.Clone(c.FlowKeys)
	return &OneTapCompletionService{start: start, config: c, profile: sha256.Sum256(frame), validator: validator, policy: policy, effect: effect}, nil
}

// OneTapCallbackRequest is borrowed only for the synchronous call. FlowCookie
// must be the original identity browser cookie; Callback carries Google's
// separate double-submit proof. Network comes from the trusted transport.
type OneTapCallbackRequest struct {
	FlowID     identity.PreAuthTransactionID
	FlowCookie auth.BearerCredential
	Callback   onetap.Callback
	Network    netip.Addr
	Device     string
}

// OneTapRedirectCallbackRequest borrows one decoded Google redirect credential.
// Origin and Redirect must be the exact original initiating origin and registered
// endpoint established by trusted transport, not raw form fields. FlowCookie is
// the original path-bound frontchannel cookie; Google's CSRF remains separate.
// Network is the trusted current peer address. There is deliberately no Device
// field: counted device context comes only from the cookie-authenticated sealed
// original start grant. Do not mutate borrowed fields during RedirectCallback.
type OneTapRedirectCallbackRequest struct {
	FlowID     identity.PreAuthTransactionID
	FlowCookie auth.BearerCredential
	Callback   onetap.Callback
	Network    netip.Addr
}

// OneTapCallbackResult delivers bearer and CSRF custody only after a fresh
// original commit. Recovery is separate and returns receipt metadata only.
type OneTapCallbackResult struct {
	Session session.IssueResult
	CSRF    session.CSRFToken
}

func (s *OneTapCompletionService) coordinator(p *oneTapCallbackPhase) (*kernel.Coordinator, error) {
	a, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return nil, err
	}
	l, err := lifecyclepg.NewContributor()
	if err != nil {
		return nil, err
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{s.start.directory, a, l, p, capabilitypg.NewParticipant()})
	if err != nil {
		return nil, err
	}
	p.registry = registry
	return kernel.NewCoordinator(s.start.pool, registry, s.start.config().Coordinator)
}

// Callback verifies the original browser and submitted Google credential, then
// commits the linked account's new session and consumes the browser and grant
// atomically. A browser retry cannot deliver credentials again. Use authorised
// receipt-only recovery after an unknown outcome, not another callback.
func (s *OneTapCompletionService) Callback(ctx context.Context, r OneTapCallbackRequest) (out OneTapCallbackResult, err error) {
	if s == nil || s.start == nil || s.start.selected.Mode != session.PreAuthProviderCallback || s.start.credentialProfile != oneTapGoogleCredential {
		return out, identity.InvalidInputError{Field: "oauth_onetap_callback"}
	}
	return s.callback(ctx, oneTapLegacyRequest(r))
}

// RedirectCallback completes only the explicitly selected redirect profile.
// It authenticates the original flow cookie, exact mode/endpoint and separate
// Google double-submit before loading sealed device context. The existing
// coordinator then owns counted risk, signed credential/account/MFA admission,
// session issuance, flow/grant consumption and erasure atomically. Only a fresh
// commit can deliver a session bearer and CSRF token; recovery is receipt-only.
func (s *OneTapCompletionService) RedirectCallback(ctx context.Context, r OneTapRedirectCallbackRequest) (out OneTapCallbackResult, err error) {
	if s == nil || s.start == nil || s.start.selected.Mode != session.PreAuthProviderRedirect {
		return out, identity.InvalidInputError{Field: "oauth_onetap_callback"}
	}
	if !r.Network.IsValid() || r.Network.Zone() != "" || r.Network.IsUnspecified() || r.Network.IsMulticast() {
		return out, identity.ForbiddenError{}
	}
	return s.callback(ctx, oneTapCallbackRequest{FlowID: r.FlowID, FlowCookie: r.FlowCookie, Callback: oneTapLegacySubmission(r.Callback), Network: r.Network})
}

func (s *OneTapCompletionService) callback(ctx context.Context, r oneTapCallbackRequest) (out OneTapCallbackResult, err error) {
	if ctx == nil {
		return out, identity.InvalidInputError{Field: "oauth_onetap_callback"}
	}
	c := s.start.config()
	x := r.Callback
	if x.Origin != c.Issuance.Origin || x.Redirect != c.Issuance.CallbackURL || len(x.CSRFCookies) != 1 || len(x.CSRFBody) != 1 ||
		len(x.CSRFCookies[0]) < 1 || len(x.CSRFCookies[0]) > 1024 || len(x.CSRFBody[0]) < 1 || len(x.CSRFBody[0]) > 1024 ||
		len(x.Credential.IDToken) == 0 || len(x.Credential.IDToken) > c.Provider.Profile().MaxTokenBytes ||
		(!r.Network.IsValid() && r.Device == "") || r.Network.Zone() != "" || len(r.Device) > 128 {
		return out, identity.ForbiddenError{}
	}
	csrfCookie, csrfBody := sha256.Sum256([]byte(x.CSRFCookies[0])), sha256.Sum256([]byte(x.CSRFBody[0]))
	if subtle.ConstantTimeCompare(csrfCookie[:], csrfBody[:]) != 1 {
		return out, identity.ForbiddenError{}
	}
	if s.start.selected.Mode == session.PreAuthProviderRedirect && (!oneTapRedirectCSRFValue(x.CSRFCookies[0]) || !oneTapRedirectCSRFValue(x.CSRFBody[0])) {
		return out, identity.ForbiddenError{}
	}
	ctx, cancel := context.WithTimeout(ctx, c.MaximumDuration)
	defer cancel()
	defer func() {
		if recover() != nil {
			out = OneTapCallbackResult{Session: session.IssueResult{CommandID: out.Session.CommandID, CommitOutcome: out.Session.CommitOutcome}}
			err = identity.UnavailableError{}
		}
	}()
	if err := s.start.refuseClaimedProviderProfile(ctx); err != nil {
		return out, err
	}
	// PostgreSQL keeps microseconds. Deadlines derived from this instant are
	// persisted, so drop any sub-microsecond clock remainder here; rounding
	// down only shortens the 20-second read window.
	readStarted := c.Issuance.Clock.Now().UTC().Truncate(time.Microsecond)
	record, original, digest, err := s.start.readOneTapCallbackBrowser(ctx, r.FlowID, r.FlowCookie, s.config.FlowKeys)
	if err != nil {
		return out, err
	}
	grant, err := s.start.loadOneTapCallbackGrant(ctx, original)
	if err != nil {
		return out, err
	}
	defer grant.Proof.Transfer(context.Background(), func(context.Context, []byte) error { return nil })
	if s.start.selected.Mode == session.PreAuthProviderRedirect {
		if grant.device == nil {
			return out, identity.ForbiddenError{}
		}
		r.Device = grant.device()
	}
	b, err := oneTapCallbackBinding(grant.Original)
	if err != nil {
		return out, err
	}
	proof, err := s.start.issuer.PrepareOneTapCallbackConsumption(ctx, grant.Original, grant.Proof, grant.Grant.ReplayKeyVersion)
	if err != nil {
		return out, err
	}
	if proof != grant.Grant {
		return out, identity.ForbiddenError{}
	}
	q := kernel.DirectoryAuthorityQuery{GlobalAuthorityID: c.GlobalAuthorityID, TenantID: b.TenantID}
	directory, err := s.start.directory.GetDirectoryAuthority(ctx, q)
	if err != nil {
		return out, err
	}
	// The start's authority must still be current: a global or tenant
	// advance after it, such as a compromise or logout, ends the flow.
	if !directory.Enabled || directory.GlobalVersion != grant.GlobalVersion || directory.TenantVersion != grant.TenantVersion {
		return out, identity.ForbiddenError{}
	}
	intent := oneTapSubmittedCallbackIntent(c.IntentKey, digest, x)
	if s.start.selected.Mode == session.PreAuthProviderRedirect {
		intent = oneTapSubmittedRedirectIntent(c.IntentKey, digest, x)
	}
	cmd, err := identity.NewFeaturePreAuthCommand(identity.FeatureCommandSpec{Binding: b, Operation: kernel.OneTapCallbackOperation(), Fields: []identity.FeatureField{
		{Name: "onetap.callback.intent", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: intent[:]}},
		{Name: "onetap.callback.profile", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: s.profile[:]}},
		{Name: "onetap.callback.directory.global", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: directory.GlobalVersion}},
		{Name: "onetap.callback.directory.tenant", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: directory.TenantVersion}},
	}}, r.FlowCookie)
	if err != nil {
		return out, err
	}
	p := &oneTapCallbackPhase{service: s, request: r, original: cmd, binding: b, browser: record, browserSpec: original,
		cookie: digest, grant: grant, readStarted: readStarted, directory: kernel.DirectoryAuthorityAdmission{Query: q, GlobalVersion: directory.GlobalVersion, TenantVersion: directory.TenantVersion}}
	p.issuer, err = session.NewOneTapSessionIssuerWithCSRF(p, s.config.Issuer, s.config.CSRF)
	if err != nil {
		return out, err
	}
	coordinator, err := s.coordinator(p)
	if err != nil {
		return out, err
	}
	plan, err := p.plan()
	if err != nil {
		return out, err
	}
	plan, err = coordinator.PrepareFeaturePreparationPlan(cmd, plan)
	if err != nil {
		return out, err
	}
	out.Session.CommandID = b.CommandID
	receipt, err := coordinator.ExecutePreparedFeature(ctx, cmd, plan)
	out.Session.CommitOutcome, out.Session.RetryAfter = receipt.Outcome, receipt.RetryAfter
	out.Session.Replayed = receipt.Outcome == identity.CommitOutcomeCommitted
	if err != nil || receipt.Outcome != identity.CommitOutcomeCommitted {
		return out, err
	}
	if !p.applied || p.prepared == (session.PreparedIssuance{}) {
		return out, nil
	}
	out.Session.Replayed = false
	p.receipt, p.deliverable = receipt, true
	bound, err := p.issuer.BindOneTap(p.prepared, p.command)
	if err != nil {
		return out, err
	}
	issued, err := p.issuer.Issue(ctx, bound)
	if err != nil {
		return out, err
	}
	csrf, err := bound.CSRFToken()
	if err != nil {
		return out, err
	}
	return OneTapCallbackResult{Session: issued, CSRF: csrf}, nil
}

// RecoverCallback returns historical metadata through current recovery policy
// and the original flow scope. It never needs a browser, Google or session
// credential and does not release the original cookie or CSRF token.
func (s *OneTapCompletionService) RecoverCallback(ctx context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext) (session.IssueResult, error) {
	if ctx == nil || s == nil || s.start == nil {
		return session.IssueResult{}, identity.InvalidInputError{Field: "oauth_onetap_recovery"}
	}
	c := s.start.config()
	if q.OperationID != oneTapCallbackPurpose || q.TenantID != c.TenantID || q.ActorID != c.Issuance.ActorID || q.ActorKind != authorization.SubjectServiceAccount ||
		q.AnonymousFlowID == "" || q.RecordID != q.AnonymousFlowID || q.UserID != "" || q.LinkMode != 0 {
		return session.IssueResult{}, identity.ForbiddenError{}
	}
	ctx, stop := context.WithTimeout(ctx, c.MaximumDuration)
	defer stop()
	coordinator, err := s.coordinator(&oneTapCallbackPhase{service: s})
	if err != nil {
		return session.IssueResult{}, err
	}
	receipt, err := coordinator.RecoverFeatureCommand(ctx, q, caller)
	if receipt.Binding.CommandID == "" {
		return session.IssueResult{}, err
	}
	if receipt.Feature == nil || receipt.Feature.Operation != kernel.OneTapCallbackOperation() {
		return session.IssueResult{}, identity.UnavailableError{}
	}
	return session.IssueResult{CommandID: receipt.Binding.CommandID, CommitOutcome: receipt.Outcome, Replayed: true, RetryAfter: receipt.RetryAfter}, err
}

func (OneTapCompletionConfig) Format(s fmt.State, _ rune) { _, _ = s.Write([]byte("[REDACTED]")) }
func (OneTapCompletionConfig) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (OneTapCompletionConfig) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (OneTapCallbackRequest) Format(s fmt.State, _ rune) { _, _ = s.Write([]byte("[REDACTED]")) }
func (OneTapCallbackRequest) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (OneTapCallbackRequest) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (OneTapRedirectCallbackRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("[REDACTED]"))
}
func (OneTapRedirectCallbackRequest) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (OneTapRedirectCallbackRequest) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (OneTapCallbackResult) Format(s fmt.State, _ rune)   { _, _ = s.Write([]byte("[REDACTED]")) }
func (OneTapCallbackResult) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }
func (OneTapCallbackResult) MarshalText() ([]byte, error) { return nil, session.ErrSecretSerialization }
