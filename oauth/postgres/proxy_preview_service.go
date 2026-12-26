package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/oauth"
	oauthproxy "github.com/faustbrian/go-identity/oauth/proxy"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

// ProxyPreviewConfig selects one trusted preview and its production issuer.
// Codec, Clock and the existing signin service are borrowed. The preview must
// install its own binding and ordinary OAuth signin histories before use.
type ProxyPreviewConfig struct {
	// RetainAccountAssociation opts into opaque account/link attribution in the
	// preview completion's own commit. Install ProxyPreviewAssociationMigrationSource
	// first. It associates neither anonymous Bind nor production custody.
	RetainAccountAssociation bool
	// ProductionAuthority selects live checks of the authenticated production
	// snapshot. Nil accepts legacy bindings only, never globally bound evidence.
	ProductionAuthority  *ProxyProductionAuthority
	TenantID             identity.TenantID
	ActorID              identity.ActorID
	ProductionDeployment string
	Target               oauthproxy.PreviewTarget
	Codec                *oauth.ProxyOIDCEvidenceCodec
	Clock                oauth.Clock
}

// ProxyPreviewBindRequest carries the expected binding from the acknowledged
// trusted production Start response, not from a browser callback or envelope.
// Origin, Network and Device come from the trusted preview transport.
type ProxyPreviewBindRequest struct {
	Binding                 oauth.ProxyOIDCEvidenceBinding
	FlowCookie              auth.BearerCredential
	Origin, Network, Device string
}

// ProxyPreviewCallbackRequest carries one browser callback. FlowID is a
// non-secret locator; the original preview cookie and handoff must both verify.
type ProxyPreviewCallbackRequest struct {
	FlowID          identity.PreAuthTransactionID
	Handoff         oauthproxy.PreviewCompletionRequest
	Network, Device string
}

// ProxyPreviewService binds and completes only the selected native existing-
// account preview signin. It never exchanges provider codes or writes to the
// production database. Both commands reuse the ordinary OAuth coordinator.
type ProxyPreviewService struct {
	signin       *SigninCompletionService
	config       ProxyPreviewConfig
	admission    *oauthproxy.PreviewCompletionAdmission
	crypto       capability.Service
	cryptoConfig capability.ServiceConfig
	authority    *ProviderAuthority
	custodyFence bool
}

// NewProxyPreviewService preserves the static preview contract. It accepts only
// bindings without a live provider-authority epoch; live bindings require the
// explicit authority constructor.
func NewProxyPreviewService(signin *SigninCompletionService, c ProxyPreviewConfig) (*ProxyPreviewService, error) {
	return newProxyPreviewService(signin, c, nil)
}

// NewProxyPreviewServiceWithProviderAuthority borrows a current-primary reader
// for the service lifetime. Bind and Complete require the binding's exact live
// epoch and immutable profile version to remain enabled through delivery.
// The reader must use a separate pool from the local signin pool, even when
// both pools target the same database: final Work already holds a local
// connection. The caller retains ownership of the reader and its pool.
func NewProxyPreviewServiceWithProviderAuthority(signin *SigninCompletionService, c ProxyPreviewConfig, a *ProviderAuthority) (*ProxyPreviewService, error) {
	if signin == nil || signin.start == nil || signin.start.pool == nil || a == nil || a.pool == nil || a.pool.Raw() == nil {
		return nil, oauthproxy.CompletionInvalid
	}
	if a.pool.Raw() == signin.start.pool.Raw() {
		return nil, oauthproxy.CompletionInvalid
	}
	return newProxyPreviewService(signin, c, a)
}

// NewProxyPreviewServiceWithCustodyFence selects the live preview writer for
// a schema with the optional custody fence expansion. Only the authenticated
// original supplies the provider and epoch in the local Bind transaction.
// The existing Complete path and its database privileges are unchanged.
func NewProxyPreviewServiceWithCustodyFence(signin *SigninCompletionService, c ProxyPreviewConfig, a *ProviderAuthority) (*ProxyPreviewService, error) {
	service, err := NewProxyPreviewServiceWithProviderAuthority(signin, c, a)
	if err != nil {
		return nil, err
	}
	service.custodyFence = true
	return service, nil
}

func newProxyPreviewService(signin *SigninCompletionService, c ProxyPreviewConfig, a *ProviderAuthority) (*ProxyPreviewService, error) {
	if signin == nil || signin.start == nil || signin.effect == nil || !rpDirectoryID(string(c.ActorID)) {
		return nil, oauthproxy.CompletionInvalid
	}
	start := signin.start
	if c.ProductionAuthority != nil && (c.ProductionAuthority.directory == nil ||
		start.config.MaximumDuration > 20*time.Second ||
		c.ProductionAuthority.pool.Raw() == start.pool.Raw() || c.ProductionAuthority.tenant != c.TenantID ||
		c.ProductionAuthority.deployment != c.ProductionDeployment) {
		return nil, oauthproxy.CompletionInvalid
	}
	if c.Target.Origin != start.config.Origin || start.config.Coordinator.AdmissionPolicy == nil {
		return nil, oauthproxy.CompletionInvalid
	}
	if _, err := oauth.NewValidatedCallbackURL(c.Target.Redirect, start.config.CallbackAllowlist); err != nil {
		return nil, oauthproxy.CompletionInvalid
	}
	admission, err := oauthproxy.NewPreviewCompletionAdmission(oauthproxy.PreviewCompletionConfig{
		TenantID: c.TenantID, ProductionDeployment: c.ProductionDeployment, Target: c.Target,
		PolicyID: start.config.PolicyID, PolicyVersion: start.config.Coordinator.AdmissionPolicy.PolicyVersion,
		FlowKeys: start.config.FlowKeys, Codec: c.Codec, Clock: c.Clock, MaximumDuration: min(start.config.MaximumDuration, 20*time.Second),
	})
	if err != nil {
		return nil, err
	}
	// The preview grant carries the production database's issue time.
	verify := crossClockCapabilityConfig(start.config.Capability.Crypto)
	crypto, err := capability.NewService(verify)
	if err != nil {
		return nil, oauthproxy.CompletionInvalid
	}
	return &ProxyPreviewService{signin: signin, config: c, admission: admission, crypto: crypto, cryptoConfig: verify, authority: a}, nil
}

func (s *ProxyPreviewService) registered(b oauth.ProxyOIDCEvidenceBinding) (oauth.ProviderProfile, bool) {
	p, ok := s.signin.start.profiles[b.ProviderID]
	c := s.config
	return p, ok && p.ValidateQueryCallback() == nil && p.Version == b.ProviderVersion && p.Issuer == b.Issuer && p.ClientID == b.ClientID &&
		b.TenantID == c.TenantID && b.ProductionDeployment == c.ProductionDeployment && b.PreviewDeployment == c.Target.Deployment &&
		b.PreviewOrigin == c.Target.Origin && b.PreviewRedirect == c.Target.Redirect && b.Recipient == c.Target.Recipient
}

func (s *ProxyPreviewService) originCommand(l proxyPreviewBindingLocator) identity.CommandBinding {
	op := rpSigninStartOperation()
	c := s.signin.start.config
	return identity.CommandBinding{CommandID: l.OriginCommand, TenantID: l.Tenant, ActorID: s.config.ActorID, ActorKind: authorization.SubjectServiceAccount,
		AnonymousFlowID: string(l.Flow), RecordID: string(l.Flow), CorrelationID: string(l.OriginCommand), OperationID: op.OperationID,
		SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: c.PolicyID, PolicyVersion: c.Coordinator.AdmissionPolicy.PolicyVersion}
}

// Complete authenticates and consumes the handoff under the original browser
// command. An acknowledged fresh commit alone may disclose a preview session.
// Replay and unknown settlement never reissue the original bearer or CSRF.
func (s *ProxyPreviewService) Complete(ctx context.Context, r ProxyPreviewCallbackRequest) (out oauth.SigninCallbackResult, err error) {
	if s == nil || s.signin == nil || ctx == nil || r.Handoff.Origin != s.config.Target.Origin ||
		!rpASCII(r.Device, 1, 128) || !rpASCII(r.Network, 1, 128) || len(r.Handoff.Envelope) == 0 || len(r.Handoff.Envelope) > 8192 {
		return out, oauthproxy.CompletionInvalid
	}
	if _, err := identity.ParsePreAuthTransactionID(string(r.FlowID)); err != nil {
		return out, oauthproxy.CompletionInvalid
	}
	defer func() {
		if recover() != nil {
			out, err = oauth.SigninCallbackResult{}, oauthproxy.CompletionUnavailable
		}
	}()
	start, tenant := s.signin.start, s.config.TenantID
	ctx, stop := context.WithTimeout(ctx, start.config.MaximumDuration)
	defer stop()
	readStarted := s.config.Clock.Now().UTC()
	row, err := readProxyPreviewRow(ctx, start.pool.Raw(), start.config.Schema, tenant, r.FlowID)
	if err != nil {
		return out, err
	}
	defer row.clear()
	binding, digest, err := openProxyPreviewBinding(ctx, start.envelopes, row.locator, row.binding)
	if err != nil {
		return out, oauthproxy.CompletionDenied
	}
	provider, selected := s.registered(binding.Evidence)
	if !selected {
		return out, oauthproxy.CompletionDenied
	}
	if err := s.requireAuthorities(ctx, binding.Evidence); err != nil {
		return out, err
	}
	flow, err := sessionpg.ReadPreAuth(ctx, start.pool.Raw(), start.config.Session, tenant, r.FlowID)
	if err != nil {
		return out, err
	}
	flowDigest, err := signinFlowDigest(flow)
	l := row.locator
	origin := s.originCommand(l)
	browser := signinBrowserScope{Tenant: tenant, FlowID: r.FlowID, Cookie: r.Handoff.FlowCookie, Origin: r.Handoff.Origin,
		Callback: s.config.Target.Redirect, Remember: binding.Evidence.Remember}
	if err != nil || flowDigest != binding.PreAuthDigest || checkSigninOriginalBrowser(browser, flow, start.config.FlowKeys, origin.PolicyID, origin.PolicyVersion, s.config.Clock.Now().UTC()) != nil {
		return out, oauthproxy.CompletionDenied
	}
	grant, err := s.openGrant(ctx, row, digest, origin)
	if err != nil {
		return out, err
	}
	wire := bytes.Clone(r.Handoff.Envelope)
	defer clear(wire)
	r.Handoff.Envelope = wire
	command, err := s.previewCallbackCommand(origin, l.CallbackCommand, digest, r)
	if err != nil {
		return out, err
	}
	// Supply the common phase with original browser/provider metadata only.
	// Its preview branch neither creates a synthetic OAuth callback nor opens PKCE.
	p := &signinCallbackPhase{service: s.signin, original: command,
		request: oauth.SigninCallbackRequest{TenantID: tenant, Origin: r.Handoff.Origin, FlowCookie: r.Handoff.FlowCookie, Network: r.Network, Device: r.Device},
		flow: signinCallbackFlow{original: flow, statePlan: grant, loadedAt: readStarted,
			binding: signinRPBinding{Provider: provider, IssuedAt: l.IssuedAt, ExpiresAt: l.ExpiresAt, CallbackCommandID: l.CallbackCommand,
				Input: signinStartInput{Binding: rpStoredBinding(origin), Callback: s.config.Target.Redirect, GlobalVersion: binding.GlobalVersion, TenantVersion: binding.TenantVersion}}},
		preview: &proxyPreviewCallbackInput{row: row, binding: binding, admission: s.admission, request: r.Handoff, authority: s.authority, productionAuthority: s.config.ProductionAuthority},
	}
	return s.complete(ctx, p)
}

func (s *ProxyPreviewService) previewCallbackCommand(origin identity.CommandBinding, callback identity.CommandID, digest [32]byte, r ProxyPreviewCallbackRequest) (identity.Command, error) {
	op := signinCallbackOperation()
	b := identity.CommandBinding{CommandID: callback, TenantID: origin.TenantID, ActorID: origin.ActorID, ActorKind: origin.ActorKind,
		AnonymousFlowID: origin.AnonymousFlowID, CorrelationID: string(callback), OperationID: op.OperationID,
		SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: origin.PolicyID, PolicyVersion: origin.PolicyVersion}
	wire := sha256.Sum256(r.Handoff.Envelope)
	input, err := json.Marshal([]string{r.Handoff.Origin, r.Network, r.Device})
	if err != nil {
		return identity.Command{}, oauthproxy.CompletionInvalid
	}
	defer clear(input)
	scope := sha256.Sum256(input)
	fields := []identity.FeatureField{
		previewField("oauth.proxy.expected", digest), previewField("oauth.proxy.envelope", wire), previewField("oauth.proxy.browser", scope),
		previewField("oauth.signin.profile", s.signin.profile),
	}
	if s.config.RetainAccountAssociation {
		fields = append(fields, previewField("oauth.proxy.account-association", proxyPreviewAssociationProfile))
	}
	return identity.NewFeaturePreAuthCommand(identity.FeatureCommandSpec{Binding: b, Operation: op, Fields: fields}, r.Handoff.FlowCookie)
}

func (s *ProxyPreviewService) complete(ctx context.Context, p *signinCallbackPhase) (out oauth.SigninCallbackResult, err error) {
	signin := s.signin
	p.issuer, err = session.NewOAuthSessionIssuerWithCSRF(p, signin.config.Issuer, signin.config.CSRF)
	if err != nil {
		return out, err
	}
	coordinator, err := signin.coordinator(p)
	if err != nil {
		return out, err
	}
	plan, err := p.plan()
	if err != nil {
		return out, err
	}
	receipt, err := coordinator.ExecutePreparedFeature(ctx, p.original, plan)
	if err == nil && receipt.Outcome == identity.CommitOutcomeNotCommitted && identity.CallerCause(ctx) == nil {
		// A same-key replay of the sealed account refusal ends as the first
		// call did; any other not-committed terminal stays unavailable.
		if refused, e := s.replayedAccountRefusal(ctx, p); e != nil || refused {
			if e == nil {
				e = identity.ForbiddenError{}
			}
			return out, e
		}
	}
	if err != nil || receipt.Outcome != identity.CommitOutcomeCommitted || identity.UncommittedCause(ctx, receipt.Outcome) != nil {
		if err == nil {
			err = oauthproxy.CompletionUnavailable
		}
		return out, err
	}
	if p.prepared == (session.PreparedIssuance{}) || p.execution == nil {
		return out, oauthproxy.CompletionDenied
	}
	if err := s.requireAuthorities(ctx, p.preview.binding.Evidence); err != nil {
		return out, err
	}
	p.receipt, p.deliverable = receipt, true
	bound, err := p.issuer.BindOAuth(p.prepared, p.command)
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
	callback, err := oauth.NewValidatedCallbackURL(s.config.Target.Redirect, signin.start.config.CallbackAllowlist)
	if err != nil {
		return out, err
	}
	account := p.execution.account.Account
	spec, err := p.execution.record.Bindings()
	if err != nil {
		return out, oauthproxy.CompletionUnavailable
	}
	if err := s.requireAuthorities(ctx, p.preview.binding.Evidence); err != nil {
		return out, err
	}
	if identity.CallerCause(ctx) != nil || !s.config.Clock.Now().Before(spec.Authentication.Proof.ExpiresAt) {
		return out, oauthproxy.CompletionUnavailable
	}
	// Unlike a plain signin result, preview handoff delivery is limited by the
	// exact encrypted observation and original browser cutoff as well as the
	// native authority evidence. Do not derive a new transport lifetime.
	issued.DeliveryValidUntil = spec.Authentication.Proof.ExpiresAt
	result := oauth.IdentityResult{ProviderID: account.Provider, ProviderSubject: account.Subject, UserID: account.UserID,
		AccountID: account.ID, RememberPolicy: p.preview.binding.Evidence.Remember, Outcome: "signin"}
	return oauth.NewSigninCallbackResult(receipt, result, callback, issued, csrf)
}

// replayedAccountRefusal reports whether the callback's journaled terminal is
// the sealed account refusal, read from its retained preparation output.
func (s *ProxyPreviewService) replayedAccountRefusal(ctx context.Context, p *signinCallbackPhase) (bool, error) {
	f, _ := p.original.Feature()
	generation, wire, found, err := s.signin.signinRetainedOutput(ctx, f.Binding)
	if err != nil || !found {
		return false, err
	}
	defer clear(wire)
	output, err := p.openRefusalOutput(ctx, generation, wire)
	if err != nil {
		// Retained output that is not an authentic refusal is not a denial.
		if errors.As(err, new(identity.ForbiddenError)) {
			return false, nil
		}
		return false, err
	}
	return output.Reason == preparationRefusalAccount, nil
}

func previewField(name string, digest [32]byte) identity.FeatureField {
	return identity.FeatureField{Name: name, Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest[:]}}
}

func (ProxyPreviewBindRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.ProxyPreviewBindRequest(redacted)"))
}

func (ProxyPreviewCallbackRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.ProxyPreviewCallbackRequest(redacted)"))
}

func (ProxyPreviewBindRequest) MarshalJSON() ([]byte, error) {
	return nil, oauthproxy.CompletionInvalid
}
func (ProxyPreviewBindRequest) MarshalText() ([]byte, error) {
	return nil, oauthproxy.CompletionInvalid
}
func (ProxyPreviewCallbackRequest) MarshalJSON() ([]byte, error) {
	return nil, oauthproxy.CompletionInvalid
}
func (ProxyPreviewCallbackRequest) MarshalText() ([]byte, error) {
	return nil, oauthproxy.CompletionInvalid
}
