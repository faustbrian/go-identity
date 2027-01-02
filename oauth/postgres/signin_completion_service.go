package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	authoritypg "github.com/faustbrian/go-authorization/v3/postgres"
	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/oauth"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

// SigninCompletionConfig selects existing-account, known-empty-MFA cookie
// issuance. ConfigurationID versions the immutable completion semantics;
// PolicyNamespace and Audience identify the actual session authority owners.
// Issuer.Authority must be nil: native provider/state/browser verification is
// mandatory, not a caller-supplied proof. Install OAuth session issuance history
// before selecting completion. No HTTP route is enabled by construction.
type SigninCompletionConfig struct {
	ConfigurationID, PolicyNamespace, Audience string
	Issuer                                     session.IssuerConfig
	CSRF                                       session.CSRFKey
	// LastLoginMethod, when set, records each configured provider's
	// ProviderLoginMethod that the policy allows as the durable last-login
	// observation inside each successful signin's own commit. Providers whose
	// method the policy does not name record nothing; at least one must match.
	LastLoginMethod *session.LastLoginMethodPolicy
}

// SigninCompletionService composes an existing native RP owner and session
// effects under the kernel coordinator. Dependencies are borrowed and must
// outlive bounded calls. It starts no resources, transaction or replay engine.
// Calls have independent preparation and ephemeral bearer custody.
type SigninCompletionService struct {
	start   *SigninService
	config  SigninCompletionConfig
	profile [32]byte
	policy  *authoritypg.AuthorityStore
	effect  *sessionpg.OAuthSigninEffect
	signup  *signupState
	mfa     *signinMFAComposition
}

// NewSigninCompletionService snapshots the selected native owners without IO,
// randomness or migration. Enrolled/unknown MFA, implicit signup, email matching
// and organization sessions are not selected and must never fall back to SFA.
func NewSigninCompletionService(start *SigninService, c SigninCompletionConfig) (*SigninCompletionService, error) {
	invalid := identity.InvalidInputError{Field: "oauth_signin_completion"}
	if start == nil || start.pool == nil || !rpASCII(c.ConfigurationID, 1, 128) || c.Issuer.Authority != nil || c.Issuer.MaximumDuration > start.config.MaximumDuration {
		return nil, invalid
	}
	// #nosec G101 -- credential kind and owner labels, not credentials.
	profile := sessionpg.IdentifierAdmissionConfig{GlobalAuthorityID: start.config.GlobalAuthorityID, PolicyNamespace: c.PolicyNamespace, Audience: c.Audience, AuthenticationMethod: "oauth", CredentialKind: identity.CredentialProvider, CredentialOwner: "identity/oauth"}
	effect, err := sessionpg.NewOAuthSigninEffect(start.config.Session, profile)
	if err != nil {
		return nil, err
	}
	if c.LastLoginMethod != nil {
		lastLogin := *c.LastLoginMethod
		c.LastLoginMethod = &lastLogin
		methods := make(map[string]session.LoginMethodID, len(start.config.Providers))
		for _, provider := range start.config.Providers {
			if method := ProviderLoginMethod(provider); lastLogin.Allows(method) {
				methods[provider.ID()] = method
			}
		}
		effect, err = effect.WithLastLoginMethods(lastLogin, methods)
		if err != nil {
			return nil, identity.InvalidInputError{Field: "oauth_signin_last_login_method"}
		}
	}
	policy, err := authoritypg.NewAuthorityStore(start.pool.Raw(), start.config.MaximumDuration)
	if err != nil {
		return nil, invalid
	}
	if _, err := session.NewOAuthSessionIssuerWithCSRF(&signinCallbackPhase{}, c.Issuer, c.CSRF); err != nil {
		return nil, err
	}
	c.ConfigurationID, c.PolicyNamespace, c.Audience = strings.Clone(c.ConfigurationID), strings.Clone(c.PolicyNamespace), strings.Clone(c.Audience)
	frame, err := json.Marshal(struct {
		Start                   [32]byte
		ID, Namespace, Audience string
	}{start.profile, c.ConfigurationID, c.PolicyNamespace, c.Audience})
	if err != nil {
		return nil, invalid
	}
	defer clear(frame)
	return &SigninCompletionService{start: start, config: c, profile: sha256.Sum256(frame), policy: policy, effect: effect}, nil
}

func (s *SigninCompletionService) coordinator(p *signinCallbackPhase) (*kernel.Coordinator, error) {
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
	c, err := kernel.NewCoordinator(s.start.pool, registry, s.start.config.Coordinator)
	p.coordinator, p.registry = c, registry
	return c, err
}

// Callback uses acknowledged original-state reservation before PKCE release or
// provider exchange. The selected account, known-empty factor epoch and session
// are frozen into encrypted preparation; state/browser/session/audit/lifecycle
// commit together. Unknown exchange never retries its code. Only the original
// newly committed invocation can deliver its private bearer and CSRF.
func (s *SigninCompletionService) Callback(ctx context.Context, r oauth.SigninCallbackRequest) (out oauth.SigninCallbackResult, err error) {
	if ctx == nil || s == nil || s.start == nil || r.Validate() != nil || r.Callback.Token() {
		return out, identity.InvalidInputError{Field: "oauth_signin_callback"}
	}
	return s.complete(ctx, r, nil, nil)
}

// SigninToken completes a token-mode signin-start with a directly presented
// provider ID token through the same state reservation, account, collision,
// MFA, policy and session path as Callback. The token is verified only after
// acknowledged one-use state reservation, against the transaction's nonce and
// start time. A token that fails verification consumes the transaction with a
// definite identity.ForbiddenError, so it cannot be probed and retried. An
// exact retry with the same idempotency key and token replays the original
// outcome: the refusal, or a committed signin without its credentials.
// Another key or token for a consumed transaction returns
// oauth.SigninTokenReplayedError. The caller owns the ID token bytes.
func (s *SigninCompletionService) SigninToken(ctx context.Context, r oauth.SigninTokenRequest) (out oauth.SigninCallbackResult, err error) {
	if ctx == nil || s == nil || s.start == nil || r.Validate() != nil {
		return out, identity.InvalidInputError{Field: "oauth_signin_token"}
	}
	profile, ok := s.start.profiles[string(r.Provider)]
	if !ok || !s.start.acceptsTokenCredentials(profile) {
		return out, identity.InvalidInputError{Field: "oauth_signin_token"}
	}
	callback, err := oauth.NewTokenCallback(profile, r.State)
	if err != nil {
		return out, identity.InvalidInputError{Field: "oauth_signin_token"}
	}
	defer callback.Destroy()
	request := oauth.SigninCallbackRequest{Callback: callback, TenantID: r.TenantID, FlowCookie: r.FlowCookie, Origin: r.Origin, Network: r.Network, Device: r.Device}
	if request.Validate() != nil {
		return out, identity.InvalidInputError{Field: "oauth_signin_token"}
	}
	key, err := r.IdempotencyKey.Digest(s.start.config.IntentKey)
	if err != nil {
		return out, identity.InvalidInputError{Field: "oauth_signin_token"}
	}
	return s.complete(ctx, request, &signinTokenPresentation{credential: r.Credential, key: key}, nil)
}

// signinTokenPresentation is the presented credential and the digest of the
// request's idempotency key, both bound into the signin command.
type signinTokenPresentation struct {
	credential oauth.TokenCredential
	key        [32]byte
}

func (s *SigninCompletionService) complete(ctx context.Context, r oauth.SigninCallbackRequest, token *signinTokenPresentation, popup *signinPopupPresentation) (out oauth.SigninCallbackResult, err error) {
	ctx, stop := context.WithTimeout(ctx, s.start.config.MaximumDuration)
	defer stop()
	defer func() {
		if recover() != nil {
			out, err = oauth.SigninCallbackResult{}, identity.UnavailableError{}
		}
	}()
	flow, err := s.start.loadSigninCallback(ctx, r)
	if err != nil {
		return out, err
	}
	defer flow.destroyWith(ctx)
	if err := s.start.checkPopupMode(flow, popup); err != nil {
		return out, err
	}
	if flow.erased && token == nil && flow.binding.Input.TokenMode {
		return out, oauth.SigninTokenReplayedError{}
	}
	if token != nil && flow.erased {
		// A consumed transaction replays only through the journal: the exact
		// key and token reproduce the original command and its historical
		// outcome; the only conflict left is another key or token.
		defer func() {
			var conflict identity.ConflictError
			if errors.As(err, &conflict) {
				out, err = oauth.SigninCallbackResult{}, oauth.SigninTokenReplayedError{}
			}
		}()
	}
	if r.Callback.Denied() {
		return s.deniedCallback(ctx, r, flow)
	}
	original, err := s.start.signinCallbackCommand(ctx, r, flow, token)
	if err != nil {
		return out, err
	}
	spec, _ := original.Feature()
	spec.Fields = append(spec.Fields, identity.FeatureField{Name: "oauth.signin.profile", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: s.profile[:]}})
	original, err = identity.NewFeaturePreAuthCommand(spec, r.FlowCookie)
	if err != nil {
		return out, err
	}
	p := &signinCallbackPhase{service: s, request: r, flow: flow, original: original}
	if token != nil {
		p.token = &token.credential
	}
	// Signin-token and popup complete answer a POST from the app itself, so
	// they can hand the challenge bearer over; the redirect and form-post
	// callbacks are top-level navigations that can only when the oauth MFA
	// handoff is composed.
	p.mfaDeliverable = token != nil || popup != nil || s.mfa != nil && s.mfa.handoff
	p.issuer, err = session.NewOAuthSessionIssuerWithCSRF(p, s.config.Issuer, s.config.CSRF)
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
	receipt, err := coordinator.ExecutePreparedFeature(ctx, original, plan)
	out.Session = session.IssueResult{CommandID: spec.Binding.CommandID, CommitOutcome: receipt.Outcome, Replayed: receipt.Outcome == identity.CommitOutcomeCommitted, RetryAfter: receipt.RetryAfter}
	// A verified user with enrolled factors ends the signin with the sealed
	// mfa-required output through the refusal terminal; its replay ends the
	// same way. Either continues into that signin's single MFA challenge.
	var refused identity.ForbiddenError
	if s.mfa != nil && p.mfaDeliverable && receipt.Outcome == identity.CommitOutcomeNotCommitted && (err == nil || errors.As(err, &refused)) {
		if challenge, handled, e := s.continueMFA(ctx, p); handled {
			if e != nil {
				// Keep the signin's command identity for recovery.
				return out, e
			}
			return challenge, nil
		}
	}
	// The journal replayed this exact key and token's terminal refusal. Only
	// the refusal ("denied") class closes the RP transaction without a
	// result, in the same transaction as its terminal record (the refusal
	// cleanup in signup_refusal.go). Any other not-committed terminal, such as
	// a dependency-failure rollback, leaves the transaction active, so it is
	// not mapped here and stays an unknown outcome.
	if err == nil && token != nil && receipt.Outcome == identity.CommitOutcomeNotCommitted && flow.erased && len(flow.resultFields) == 0 {
		return out, identity.ForbiddenError{}
	}
	if err != nil || receipt.Outcome != identity.CommitOutcomeCommitted {
		return out, err
	}
	if p.execution == nil {
		if !flow.erased {
			return out, identity.UnavailableError{}
		}
		p.execution, err = p.committedProjection(ctx)
		if err != nil {
			return out, err
		}
	}
	issued := out.Session
	issued.Session = p.execution.record
	var csrf session.CSRFToken
	if p.prepared != (session.PreparedIssuance{}) {
		p.receipt, p.deliverable = receipt, true
		bound, e := p.issuer.BindOAuth(p.prepared, p.command)
		if e != nil {
			return out, e
		}
		issued, e = p.issuer.Issue(ctx, bound)
		if e != nil {
			return out, e
		}
		csrf, e = bound.CSRFToken()
		if e != nil {
			return out, e
		}
	}
	callback, err := oauth.NewValidatedCallbackURL(flow.binding.Input.Callback, s.start.config.CallbackAllowlist)
	if err != nil {
		return out, err
	}
	account := p.execution.account.Account
	flowSpec, _ := flow.original.Bindings()
	result := oauth.IdentityResult{ProviderID: account.Provider, ProviderSubject: account.Subject, UserID: account.UserID, AccountID: account.ID, RememberPolicy: flowSpec.Binding.Intent.Remember, Outcome: "signin"}
	return oauth.NewSigninCallbackResult(receipt, result, callback, issued, csrf)
}

// RecoverCallback authorizes historical signin receipt disclosure using the
// configured current QueryPolicy and the original anonymous flow/service actor.
// It uses the existing coordinator's primary recovery, not provider exchange or
// browser proof. Live or uncertain exchange remains pending; expired custody is
// reconciled only by the original participants. No session, bearer, CSRF token
// or current authentication authority is returned, even after commitment.
// Provider-denial commands have a distinct profile and are not accepted here.
func (s *SigninCompletionService) RecoverCallback(ctx context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext) (session.IssueResult, error) {
	if ctx == nil || s == nil || s.start == nil {
		return session.IssueResult{}, identity.InvalidInputError{Field: "oauth_signin_recovery"}
	}
	if q.OperationID != signinCallbackOperation().OperationID || q.AnonymousFlowID == "" || q.UserID != "" || q.RecordID != "" || q.LinkMode != 0 || q.ActorKind != authorization.SubjectServiceAccount {
		return session.IssueResult{}, identity.ForbiddenError{}
	}
	bounded, stop := context.WithTimeout(ctx, s.start.config.MaximumDuration)
	defer stop()
	phase := &signinCallbackPhase{service: s}
	coordinator, err := s.coordinator(phase)
	if err != nil {
		return session.IssueResult{}, err
	}
	receipt, err := coordinator.RecoverFeatureCommand(bounded, q, caller)
	if receipt.Binding.CommandID == "" {
		return session.IssueResult{}, err
	}
	if receipt.Feature == nil || receipt.Feature.Operation != signinCallbackOperation() {
		return session.IssueResult{}, identity.UnavailableError{}
	}
	return session.IssueResult{CommandID: receipt.Binding.CommandID, CommitOutcome: receipt.Outcome, Replayed: true, RetryAfter: receipt.RetryAfter}, err
}

// Format redacts session and deployment configuration.
func (SigninCompletionConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauthpostgres.SigninCompletionConfig(redacted)"))
}
func (SigninCompletionConfig) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}
func (SigninCompletionConfig) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}
func (*SigninCompletionService) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauthpostgres.SigninCompletionService(redacted)"))
}
func (*SigninCompletionService) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}
func (*SigninCompletionService) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}
