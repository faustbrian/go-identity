package postgres

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"slices"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/oauth"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/session"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

func (s *LinkService) callbackCoordinator(p *rpLinkPhase) (*kernel.AccountLinkUnitOfWork, []kernel.ContributorDescriptor, error) {
	auditing, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return nil, nil, err
	}
	lifecycle, err := lifecyclepg.NewContributor()
	if err != nil {
		return nil, nil, err
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{s.directory, auditing, lifecycle, capabilitypg.NewParticipant(), s.counters, p, s.issuer})
	if err != nil {
		return nil, nil, err
	}
	coordinator, err := kernel.NewCoordinator(s.pool, registry, s.config().Coordinator)
	if err != nil {
		return nil, nil, err
	}
	uow, err := kernel.NewAccountLinkUnitOfWork(coordinator, s.directory, kernel.AccountLinkUnitOfWorkConfig{RetentionPolicyVersion: s.config().AuditRetentionPolicyVersion})
	if err != nil {
		return nil, nil, err
	}
	return uow, registry.Descriptors()[:6], nil
}

// CallbackRateSource resolves original transaction attribution for the HTTP
// provider budget. It authenticates the same exact state/browser/configuration
// as Callback without reserving, releasing PKCE, exchanging or minting proof.
// Terminal metadata supports original retries, never new execution. Rate
// admission must precede the separate Callback call, which repeats its own
// current owners and is not authorized by this structural projection.
func (s *LinkService) CallbackRateSource(ctx context.Context, r oauth.CallbackRequest) (oauth.CallbackRateContext, error) {
	if ctx == nil || s == nil || s.config == nil {
		return oauth.CallbackRateContext{}, identity.InvalidInputError{Field: "oauth_callback"}
	}
	ctx, stop := context.WithTimeout(ctx, s.config().MaximumDuration)
	defer stop()
	flow, err := s.loadRPLinkCallback(ctx, r)
	if err != nil {
		return oauth.CallbackRateContext{}, err
	}
	defer flow.destroy()
	return oauth.CallbackRateContext{ProviderID: flow.binding.Provider.ID, TransactionID: flow.binding.Input.binding().RecordID, Lifetime: flow.binding.ExpiresAt.Sub(flow.binding.IssuedAt)}, nil
}

// Callback completes only the configured explicit-self account-link profile.
// It resolves the actor from authenticated state and the original browser, never
// inbound identity fields. Existing primary owners admit and finalize authority;
// the existing root journal reserves state before releasing PKCE/exchanging.
// Unknown provider/durable outcomes retain custody and never retry exchange.
// Exact committed replay returns the original account outcome without generation.
// No session is minted, refreshed or promoted by linking. Caller owns destroying
// parsed callback custody after this bounded call, on success and failure.
func (s *LinkService) Callback(ctx context.Context, r oauth.CallbackRequest) (out oauth.CallbackResult, err error) {
	if ctx == nil || s == nil || s.config == nil || r.Validate() != nil || r.Callback.Token() {
		return out, identity.InvalidInputError{Field: "oauth_callback"}
	}
	return s.link(ctx, r, nil, session.CSRFToken{})
}

// LinkToken completes a token-mode link-start with a provider ID token the
// signed-in platform client presents, through the same state reservation,
// session, factor, policy, counter and account-link path as Callback. The
// session and CSRF token must be the fresh session that started the
// transaction. The token is verified only after the one-use state is
// reserved, against the transaction's nonce and start time. A token that
// fails verification consumes the transaction with a definite
// identity.ForbiddenError; a key-set outage stays retryable. Every later
// attempt on a consumed transaction returns oauth.LinkTokenReplayedError and
// links nothing. A token-linked account stores no provider tokens: none were
// issued to this server. The caller owns the ID token bytes.
func (s *LinkService) LinkToken(ctx context.Context, r oauth.LinkTokenRequest) (out oauth.CallbackResult, err error) {
	if ctx == nil || s == nil || s.config == nil || r.Validate() != nil {
		return out, identity.InvalidInputError{Field: "oauth_link_token"}
	}
	profile, ok := s.profiles[string(r.Provider)]
	if !ok || !s.acceptsTokenCredentials(profile) {
		return out, identity.InvalidInputError{Field: "oauth_link_token"}
	}
	callback, err := oauth.NewTokenCallback(profile, r.State)
	if err != nil {
		return out, identity.InvalidInputError{Field: "oauth_link_token"}
	}
	defer callback.Destroy()
	request := oauth.CallbackRequest{Callback: callback, TenantID: r.TenantID, Session: r.Session, Origin: r.Origin, Network: r.Network}
	if request.Validate() != nil {
		return out, identity.InvalidInputError{Field: "oauth_link_token"}
	}
	key, err := r.IdempotencyKey.Digest(s.config().IntentKey)
	if err != nil {
		return out, identity.InvalidInputError{Field: "oauth_link_token"}
	}
	credential := r.Credential
	return s.link(ctx, request, &linkTokenPresentation{credential: credential, key: key}, r.CSRFToken)
}

// linkTokenPresentation is the presented credential and the digest of the
// request's idempotency key, both bound into the link command.
type linkTokenPresentation struct {
	credential oauth.TokenCredential
	key        [32]byte
}

func (s *LinkService) link(ctx context.Context, r oauth.CallbackRequest, token *linkTokenPresentation, csrf session.CSRFToken) (out oauth.CallbackResult, err error) {
	return s.linkExpecting(ctx, r, token, csrf, "", time.Time{})
}

// linkSealed completes a form_post link's second step: the callback must
// resolve to the sealed transaction and load before the sealed expiry.
func (s *LinkService) linkSealed(ctx context.Context, r oauth.CallbackRequest, transaction string, expires time.Time) (oauth.CallbackResult, error) {
	if transaction == "" || expires.IsZero() {
		return oauth.CallbackResult{}, identity.ForbiddenError{}
	}
	return s.linkExpecting(ctx, r, nil, session.CSRFToken{}, transaction, expires)
}

func (s *LinkService) linkExpecting(ctx context.Context, r oauth.CallbackRequest, token *linkTokenPresentation, csrf session.CSRFToken, transaction string, expires time.Time) (out oauth.CallbackResult, err error) {
	ctx, stop := context.WithTimeout(ctx, s.config().MaximumDuration)
	defer stop()
	defer func() {
		if recover() != nil {
			out, err = oauth.CallbackResult{}, identity.UnavailableError{}
		}
	}()
	flow, err := s.loadRPLinkCallback(ctx, r)
	if err != nil {
		return out, err
	}
	defer flow.destroyWith(ctx)
	if transaction != "" && (flow.binding.Input.binding().RecordID != transaction || !flow.loadedAt.Before(expires)) {
		return out, identity.ForbiddenError{}
	}
	// A sealed form_post result completes, and after the commit replays,
	// only for the exact session bearer that started its transaction: the
	// result crossed the browser in a cookie, and another session holding
	// it is refused before any exchange or journal replay.
	if transaction != "" && token == nil && !s.ownsSessionBearer(r.TenantID, r.Session, flow.original) {
		return out, identity.ForbiddenError{}
	}
	if token != nil && !s.possesses(r.TenantID, r.Session, csrf, flow.original) {
		return out, identity.ForbiddenError{}
	}
	// A consumed token transaction replays only through the journal: the
	// exact key and token reproduce the original command and its outcome;
	// any other key or token is a different command and is answered as
	// replayed below, never as a new link.
	if flow.erased && token == nil && flow.binding.Input.TokenMode {
		return out, oauth.LinkTokenReplayedError{}
	}
	if token != nil && flow.erased {
		// On a consumed transaction the journal reports another key or token
		// as a conflict; it is replayed, never a new link. The journal does not
		// distinguish an exact replay of a terminal collision from that, so a
		// collision replay is answered as replayed too.
		defer func() {
			var conflict identity.ConflictError
			if errors.As(err, &conflict) {
				out, err = oauth.CallbackResult{}, oauth.LinkTokenReplayedError{}
			}
		}()
	}
	if r.Callback.Denied() {
		return s.deniedCallback(ctx, r, flow)
	}
	spec, err := callbackSpecification(flow)
	if err != nil {
		return out, err
	}
	// Policy is evaluated before SQL locks and only for the state-resolved self
	// subject. The native Work also fences its original user-policy epoch.
	b := spec.Binding
	caller := authorization.DecisionContext{PolicyRevision: authorization.Revision(b.PolicyVersion), CorrelationID: b.CorrelationID, Request: authorization.Request{Tenant: authorization.TenantID(b.TenantID), Subject: authorization.Subject{Kind: b.ActorKind, ID: authorization.SubjectID(b.ActorID)}, Action: authorization.Action(b.OperationID), Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(b.UserID)}, Environment: authorization.Environment{Time: flow.loadedAt}}}
	decision, err := s.config().Coordinator.AdmissionPolicy.Authorization.Decide(ctx, caller)
	if err != nil {
		return out, identity.UnavailableError{}
	}
	if decision.Outcome != authorization.Allow || uint64(decision.Revision) != b.PolicyVersion {
		return out, identity.ForbiddenError{}
	}
	input, ok := r.Callback.Input()
	if token != nil {
		input, err = linkTokenCommitment(ctx, r.Callback, token.credential, token.key, flow.binding.State)
		if err != nil {
			return out, err
		}
		defer input.Destroy()
		ok = true
	}
	if !ok {
		return out, identity.ForbiddenError{}
	}
	versions, found, err := s.counters.OriginalOAuthLinkCounterKeys(ctx, s.pool, b, flow.binding.Input.Started, s.config().Session.Repository.MaximumDuration)
	if err != nil {
		return out, err
	}
	// Current HTTP IP admission still applies. Protected mutation intent uses
	// the original authenticated flow network, not a retry-selected replacement.
	subject := risk.Subject{User: string(b.UserID), Session: spec.SessionID, Network: flow.binding.Input.Network}
	var original identity.Command
	var counter kernel.CommandCounterPlan
	if found {
		original, counter, err = s.counters.PrepareAccountLinkPreparationCountersWithRetainedKeys(spec, input, r.Session, subject, flow.binding.Input.Started, versions)
	} else {
		original, counter, err = s.counters.PrepareAccountLinkPreparationCounters(spec, input, r.Session, subject, flow.binding.Input.Started)
	}
	if err != nil {
		return out, err
	}
	phase := &rpLinkPhase{service: s, flow: flow, original: original}
	if r.Callback.FormPost() {
		phase.callback = r.Callback
	}
	if token != nil {
		phase.token = &token.credential
	}
	phase.input, err = phase.inputDigest(ctx, original)
	if err != nil {
		return out, err
	}
	uow, owners, err := s.callbackCoordinator(phase)
	if err != nil {
		return out, err
	}
	auditing, err := rpLinkAudit(ctx, b, flow.binding.Input.Started, s.config().AuditRetentionPolicyVersion)
	if err != nil {
		return out, err
	}
	state := flow.statePlan
	audits := []kernel.AuditPlan{auditing}
	for i, action := range []string{"identity.oauth.handle_callback", "identity.oauth.link_account"} {
		plan := auditing
		plan.EventType, plan.EventIndex = action, auditing.EventIndex+uint16(i+1)
		audits = append(audits, plan)
	}
	phase.declaration = kernel.CommandPlan{Contributors: owners, Audits: audits, Lifecycle: &kernel.LifecyclePlan{EventType: "social_provider.linked.v1", BeforeVersion: 0, AfterVersion: 1}, AccountLinkState: &state, CommandCounters: &counter}
	prepared, err := uow.PrepareLink(ctx, original, phase.declaration)
	if err != nil {
		return out, err
	}
	result, observed := prepared.Observation()
	if !observed {
		command, participants, ready := prepared.Intent()
		if !ready {
			return out, identity.UnavailableError{}
		}
		var transaction oauth.LinkUnitOfWork = prepared
		linked, e := transaction.WithinLink(ctx, command, participants)
		if e != nil {
			return out, e
		}
		result, observed = linked.Receipt()
		if !observed {
			return out, identity.UnavailableError{}
		}
	}
	switch result.Outcome {
	case identity.CommitOutcomeCommitted:
	case identity.CommitOutcomeNotCommitted:
		// The root has durably refused this exact command. Do not turn a known
		// terminal refusal into exchange uncertainty or disclose collision owners.
		return out, identity.ForbiddenError{}
	case identity.CommitOutcomeConflict:
		return out, identity.ConflictError{}
	case identity.CommitOutcomeInvalid, identity.CommitOutcomeUnknown, identity.CommitOutcomeInProgress:
		return out, identity.UnknownCommitError{CommandID: b.CommandID}
	default:
		return out, identity.UnknownCommitError{CommandID: b.CommandID}
	}
	current, err := s.directory.ListAccounts(ctx, identity.AccountQuery{TenantID: b.TenantID, UserID: b.UserID, MaximumAccounts: 100})
	if err != nil {
		return out, err
	}
	index := slices.IndexFunc(current.Accounts, func(account identity.Account) bool { return string(account.ID) == b.RecordID })
	if !current.User.Status.AllowsAuthentication() || index < 0 || result.Link == nil || current.Accounts[index].Version != result.Link.AccountVersion || current.Accounts[index].Provider != spec.ProviderID || current.Accounts[index].Issuer != flow.binding.Provider.Issuer {
		return out, identity.ForbiddenError{}
	}
	callback, err := oauth.NewValidatedCallbackURL(flow.binding.Input.Callback, s.config().CallbackAllowlist)
	if err != nil {
		return out, err
	}
	originalSession, err := flow.original.Bindings()
	if err != nil {
		return out, err
	}
	return oauth.NewLinkedCallbackResult(result, oauth.IdentityResult{ProviderID: spec.ProviderID, ProviderSubject: current.Accounts[index].Subject, UserID: b.UserID, AccountID: identity.AccountID(b.RecordID), RememberPolicy: originalSession.Remember, Outcome: "link"}, callback)
}

// linkTokenCommitment binds a presented token into the account-link command
// in the place a redirect code takes. The command's flow fingerprint already
// carries the stored token mode, and the commitment is domain separated, so a
// redirect code can never stand for a token commitment or the reverse. The
// value is a 43-byte SHA-256 commitment over the idempotency key digest, the
// audience and the ID token; no token bytes are retained, and another key or
// token conflicts with the original command.
func linkTokenCommitment(ctx context.Context, callback oauth.Callback, token oauth.TokenCredential, key [32]byte, state string) (identity.OAuthCallbackInput, error) {
	var matched bool
	if err := callback.UseTokenState(ctx, func(_ context.Context, raw []byte) error {
		matched = subtle.ConstantTimeCompare(raw, []byte(state)) == 1
		return nil
	}); err != nil || !matched {
		return identity.OAuthCallbackInput{}, identity.ForbiddenError{}
	}
	sum := sha256.New()
	field := func(value []byte) {
		_, _ = sum.Write(binary.BigEndian.AppendUint64(nil, uint64(len(value))))
		_, _ = sum.Write(value)
	}
	field([]byte(linkTokenCommitmentDomain))
	field(key[:])
	field([]byte(token.Audience))
	field(token.IDToken)
	commitment := []byte(base64.RawURLEncoding.EncodeToString(sum.Sum(nil)))
	defer clear(commitment)
	input, err := identity.NewOAuthCallbackInput(commitment, state, identity.OAuthCallbackLimits{MaxCodeBytes: len(commitment), StateBytes: 32})
	if err != nil {
		return identity.OAuthCallbackInput{}, identity.ForbiddenError{}
	}
	return input, nil
}

const linkTokenCommitmentDomain = "golib.identity.oauth.link-token.v1"
