package postgres

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	auditpostgres "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	riskpostgres "github.com/faustbrian/go-identity/risk/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
	identityoutbox "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

// AccountSetExecutorConfig selects a single HTTPS origin/audience and the
// existing native session, journal and counter owners. Install both account
// set migration sources plus request keys, counters, audit and outbox first.
// Supply independent account-set lookup keys, newest first, and retain prior
// versions while their containers can still be used. The configured lifetime
// is an absolute container limit; switching never renews it or a member.
type AccountSetExecutorConfig struct {
	Execution         IssueExecutorConfig
	Sessions          SessionServiceConfig
	Origin            string
	ContainerLifetime time.Duration
	ContainerKeys     []session.DigestKey
	CSRFKeys          []session.CSRFKey
	MaximumSessions   session.MaximumSessionsPolicy
	RequestKeys       kernel.RequestKeyConfig
	Counters          *riskpostgres.Repository
}

// AccountSetExecutor owns the selected native browser account-set workflow.
// The primary pool and configured owners must outlive concurrent calls.
// This adapter does not generate or expose a user credential or HTTP cookie.
type AccountSetExecutor struct {
	pool     *database.Pool
	reader   *session.SessionService
	selector *session.ActiveSessionSelector
	config   AccountSetExecutorConfig
}

func (AccountSetExecutor) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("postgres.AccountSetExecutor(redacted)"))
}

// NewAccountSetExecutor freezes composition without applying migrations or
// contacting the primary. A zero executor never admits a command.
func NewAccountSetExecutor(pool *database.Pool, c AccountSetExecutorConfig) (*AccountSetExecutor, error) {
	x := c.Execution
	if pool == nil || pool.Raw() == nil || c.Counters == nil || nilIssueDependency(x.Authorization) || nilIssueDependency(x.Clock) ||
		!scopeID(x.PolicyID) || x.PolicyVersion == 0 || x.AuditRetentionVersion == 0 || x.Coordinator.MaximumDuration < time.Millisecond ||
		x.Coordinator.MaximumDuration > 30*time.Second || x.Repository != c.Sessions.Repository || c.ContainerLifetime < time.Minute ||
		c.ContainerLifetime > 30*24*time.Hour || len(c.ContainerKeys) == 0 || len(c.ContainerKeys) > 4 {
		return nil, session.ErrInvalidInput
	}
	if _, err := session.NewSessionTransferTarget(c.Origin, c.Sessions.Validation.Audience, session.TransferResponseOnly); err != nil {
		return nil, session.ErrInvalidInput
	}
	if c.Sessions.Profile.AuthenticationMethod != "password" || c.Sessions.Profile.CredentialKind != identity.CredentialPassword || c.Sessions.Profile.CredentialOwner != "identity/password" {
		return nil, session.ErrInvalidInput
	}
	for _, key := range c.ContainerKeys {
		if key == (session.DigestKey{}) || slices.Contains(c.Sessions.Validation.LookupKeys, key) {
			return nil, session.ErrInvalidInput
		}
	}
	c.ContainerKeys = slices.Clone(c.ContainerKeys)
	c.CSRFKeys = slices.Clone(c.CSRFKeys)
	c.Sessions.Validation.LookupKeys = slices.Clone(c.Sessions.Validation.LookupKeys)
	c.Execution.Coordinator = copyRevokeCoordinatorConfig(x.Coordinator)
	reader, err := NewSessionService(pool, c.Sessions)
	if err != nil {
		return nil, err
	}
	selector, err := session.NewActiveSessionSelector(reader, c.CSRFKeys, c.MaximumSessions)
	if err != nil {
		return nil, err
	}
	executor := &AccountSetExecutor{pool, reader, selector, c}
	_, _, err = executor.coordinator(&accountSetPhase{owner: executor, registration: kernel.SessionAccountSetEnrollRegistration()})
	if err != nil {
		return nil, err
	}
	return executor, nil
}

// AccountSetBrowser is server-resolved browser custody. For first enrollment
// the caller supplies a server-allocated exact container locator and a fresh
// credential already held by the original browser flow. The locator and
// network are not authentication. Never pass an untrusted forwarded origin.
type AccountSetBrowser struct {
	Scope      session.SessionSetScope
	Credential session.SessionSetCredential
	Network    netip.Addr
}

// AccountSetMemberRequest carries one original ordinary cookie and its own
// synchronizer; a container credential cannot replace either.
type AccountSetMemberRequest struct {
	Session session.GetRequest
	CSRF    session.CSRFToken
}

type EnrollAccountSetRequest struct {
	Browser            AccountSetBrowser
	Current, Joining   AccountSetMemberRequest
	ExpectedSetVersion uint64
	IdempotencyKey     identity.IdempotencyKey
	// ExpectedJoiningSessionID optionally binds Joining to the adapter's named
	// original session. ExpectedCurrentSessionID similarly binds Current
	// for later enrollment; first enrollment must leave it empty.
	// Empty preserves native callers; otherwise use 1..128 visible ASCII bytes.
	ExpectedJoiningSessionID string
	ExpectedCurrentSessionID string
}

type SelectAccountSetRequest struct {
	Browser         AccountSetBrowser
	Current, Target AccountSetMemberRequest
	Selection       session.SelectActiveRequest
	// ExpectedCurrentSessionID optionally binds Current to the adapter's named
	// original session slot, including on replay after the active pointer moves.
	// Naming the target itself allows that live original to select only its own
	// retained slot even when another member remains the active locator.
	// Empty preserves native callers; otherwise use 1..128 visible ASCII bytes.
	ExpectedCurrentSessionID string
}

// AccountSetResult contains only original committed metadata on replay. A
// newly committed result carries the set projection and the exact target
// session record, never either of the original bearer or CSRF credentials.
// Consumers must not use a historical receipt as current authentication.
type AccountSetResult struct {
	Receipt   identity.CommandResult
	Replayed  bool
	Set       session.SessionSet
	Session   session.Session
	ExpiresAt time.Time
}

func (AccountSetResult) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("postgres.AccountSetResult(redacted)"))
}

// Enroll creates a set at version zero with no Current input, or appends the
// independently authenticated Joining account while preserving Current.
func (e *AccountSetExecutor) Enroll(ctx context.Context, req EnrollAccountSetRequest) (AccountSetResult, error) {
	return e.execute(ctx, accountSetInput{browser: req.Browser, active: req.Current, target: req.Joining,
		expected: req.ExpectedSetVersion, key: req.IdempotencyKey, enrollment: true,
		targetID: req.ExpectedJoiningSessionID, expectedCurrentID: req.ExpectedCurrentSessionID})
}

// SelectActive changes only the authorized set's active locator and version.
// Current is the original request's account even on a retry after a switch.
func (e *AccountSetExecutor) SelectActive(ctx context.Context, req SelectAccountSetRequest) (AccountSetResult, error) {
	if req.Selection.ContainerID != req.Browser.Scope.ContainerID || req.Selection.TargetSessionID == "" {
		return AccountSetResult{}, session.ErrInvalidInput
	}
	return e.execute(ctx, accountSetInput{browser: req.Browser, active: req.Current, target: req.Target,
		expected: req.Selection.ExpectedSetVersion, key: req.Selection.IdempotencyKey, targetID: req.Selection.TargetSessionID,
		expectedCurrentID: req.ExpectedCurrentSessionID})
}

type accountSetInput struct {
	browser           AccountSetBrowser
	active, target    AccountSetMemberRequest
	expected          uint64
	key               identity.IdempotencyKey
	targetID          string
	expectedCurrentID string
	enrollment        bool
}

func (e *AccountSetExecutor) execute(ctx context.Context, input accountSetInput) (out AccountSetResult, err error) {
	var executing identity.CommandBinding
	registration := kernel.SessionAccountSetSelectRegistration()
	if input.enrollment {
		registration = kernel.SessionAccountSetEnrollRegistration()
	}
	defer func() {
		if recover() != nil {
			out, err = AccountSetResult{}, session.ErrUnavailable
			if executing.CommandID != "" {
				out.Receipt = unknownSetReceipt(executing, registration.Operation)
				err = identity.UnknownCommitError{CommandID: executing.CommandID}
			}
		}
	}()
	if e == nil || e.selector == nil || ctx == nil || input.browser.Scope.Origin != e.config.Origin || input.browser.Scope.Audience != e.config.Sessions.Validation.Audience ||
		!input.browser.Network.IsValid() || input.browser.Network.Zone() != "" || input.key == (identity.IdempotencyKey{}) ||
		input.enrollment && input.targetID != "" && !scopeID(input.targetID) ||
		input.expectedCurrentID != "" && !scopeID(input.expectedCurrentID) {
		return out, session.ErrInvalidInput
	}
	scope := input.browser.Scope
	first := input.enrollment && input.expected == 0
	if first && (input.active != (AccountSetMemberRequest{}) || input.expectedCurrentID != "") {
		return out, session.ErrInvalidInput
	}
	x := e.config.Execution
	ctx, cancel := context.WithTimeout(ctx, x.Coordinator.MaximumDuration)
	defer cancel()
	target, targetSpec, err := e.getMember(ctx, scope, input.target)
	if err != nil {
		return out, err
	}
	if input.targetID != "" && targetSpec.SessionID != input.targetID {
		return out, session.ErrSessionSetForbidden
	}
	active, activeSpec := target, targetSpec
	if !first {
		active, activeSpec, err = e.getMember(ctx, scope, input.active)
		if err != nil {
			return out, err
		}
	}
	if input.expectedCurrentID != "" && activeSpec.SessionID != input.expectedCurrentID {
		return out, session.ErrSessionSetForbidden
	}
	prior, err := readAccountSet(ctx, e.pool.Raw(), e.config.Sessions.Repository, scope, input.browser.Credential, e.config.ContainerKeys)
	if err != nil && (!first || !errors.Is(err, session.ErrSessionSetForbidden)) {
		return out, err
	}
	havePrior := err == nil
	if !first && (!containsAccountSetMember(prior.set, activeSpec) || !input.enrollment && !containsAccountSetMember(prior.set, targetSpec)) {
		return out, session.ErrSessionSetForbidden
	}
	lookup := prior.lookup
	if !havePrior {
		lookup, err = input.browser.Credential.Digest(e.config.ContainerKeys[0], scope)
		if err != nil {
			return out, session.ErrSessionSetForbidden
		}
	}
	p := &accountSetPhase{owner: e, registration: registration, lookup: lookup, prior: prior}
	op := registration.Operation
	p.binding = identity.CommandBinding{TenantID: scope.TenantID, UserID: targetSpec.UserID, ActorID: identity.ActorID(activeSpec.UserID), ActorKind: authorization.SubjectUser,
		OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, RecordID: scope.ContainerID, PolicyID: x.PolicyID, PolicyVersion: x.PolicyVersion}
	coord, registry, err := e.coordinator(p)
	if err != nil {
		return out, err
	}
	fields := accountSetFields(scope, activeSpec, targetSpec, input.expected, lookup)
	if err = p.resolve(ctx, coord, input.key, fields); err != nil {
		var unknown identity.UnknownCommitError
		if errors.As(err, &unknown) && unknown.CommandID != "" {
			out.Receipt = unknownSetReceipt(p.binding, op)
		}
		return out, err
	}
	if err := (&IssueExecutor{authorize: x.Authorization, clock: x.Clock, policyVersion: x.PolicyVersion}).allow(ctx, p.caller()); err != nil {
		return out, err
	}
	history, err := coord.ObserveCommandAdmission(ctx, p.query(), p.caller())
	if history.Validate() == nil && !history.Absent {
		out.Receipt, err = coord.RecoverFeatureCommand(ctx, p.query(), p.caller())
		out.Replayed = true
		return out, err
	}
	if err != nil || !history.Absent {
		if err == nil {
			err = session.ErrUnavailable
		}
		return out, err
	}
	if first {
		if havePrior {
			return out, session.ErrSessionSetConflict
		}
		p.prior.set, err = session.NewSessionSet(session.SessionSetSpec{ContainerID: scope.ContainerID, TenantID: scope.TenantID, Origin: scope.Origin, Audience: scope.Audience})
		if err != nil {
			return out, err
		}
		active = session.SessionSetAuthorization{}
	}
	namedSelfSelection := !input.enrollment && input.expectedCurrentID != "" && input.expectedCurrentID == input.targetID &&
		activeSpec.SessionID == input.targetID && targetSpec.SessionID == input.targetID
	if input.enrollment {
		previous, err := p.prior.set.Bindings()
		if err != nil || previous.Version != input.expected {
			return out, session.ErrSessionSetConflict
		}
		p.plan, err = e.selector.PrepareEnrollment(p.prior.set, scope.Origin, active, target)
		if err != nil {
			return out, err
		}
	} else {
		request := session.SelectActiveRequest{ContainerID: scope.ContainerID, TargetSessionID: input.targetID,
			ExpectedSetVersion: input.expected, IdempotencyKey: input.key}
		if namedSelfSelection {
			p.plan, err = e.selector.PrepareSelfSelection(p.prior.set, scope.Origin, request, active, target)
		} else {
			p.plan, err = e.selector.PrepareSelection(p.prior.set, scope.Origin, request, active, target)
		}
		if err != nil {
			return out, err
		}
	}
	p.fences, err = bindAccountSetFences(e.config.Sessions.Profile, e.config.CSRFKeys, p.binding, p.plan, active, target)
	if err != nil {
		return out, err
	}
	next, _ := p.plan.Next().Bindings()
	p.lifecycle = kernel.LifecyclePlan{EventType: "session.account-set.selected.v1", BeforeVersion: input.expected, AfterVersion: next.Version}
	if input.enrollment {
		p.lifecycle.EventType = "session.account-set.enrolled.v1"
	} else if namedSelfSelection && next.Version > input.expected {
		p.lifecycle.EventType = "session.account-set.self-selected.v1"
	}
	cmd, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: p.binding, Operation: op, Fields: fields})
	if err != nil {
		return out, err
	}
	now := x.Clock.Now().UTC().Truncate(time.Microsecond)
	p.command, p.counters, err = e.config.Counters.PrepareCommandCounters(cmd, risk.Subject{Actor: string(p.binding.ActorID), Resource: scope.ContainerID, Network: input.browser.Network.Unmap().String()}, now)
	if err != nil {
		return out, err
	}
	declaration, err := p.declare(registry, now)
	if err != nil {
		return out, err
	}
	plan, err := coord.PrepareCommandPlan(p.binding, p.command, declaration)
	if err != nil {
		return out, err
	}
	executing = p.binding
	return p.commit(ctx, coord, plan)
}

func (e *AccountSetExecutor) getMember(ctx context.Context, scope session.SessionSetScope, req AccountSetMemberRequest) (session.SessionSetAuthorization, session.SessionSpec, error) {
	fail := func(err error) (session.SessionSetAuthorization, session.SessionSpec, error) {
		return session.SessionSetAuthorization{}, session.SessionSpec{}, err
	}
	if req.Session.TenantID != scope.TenantID || req.Session.Credential.Kind() != session.CredentialCookie {
		return fail(session.ErrSessionSetForbidden)
	}
	got, err := e.reader.Get(ctx, req.Session)
	if err != nil {
		return fail(err)
	}
	if got.ValidateAt(e.config.Execution.Clock.Now()) != nil {
		return fail(session.ErrSessionSetForbidden)
	}
	spec, err := got.Session.Bindings()
	if err != nil || spec.Audience != scope.Audience || spec.TenantID != scope.TenantID || spec.Authentication.Proof.Purpose != "session-issue" {
		return fail(session.ErrSessionSetForbidden)
	}
	if _, continued := got.Session.CredentialContinuation(); continued {
		return fail(session.ErrSessionSetForbidden)
	}
	a := session.SessionSetAuthorization{Admission: got, Synchronizer: req.CSRF}
	b := identity.CommandBinding{TenantID: scope.TenantID, ActorKind: authorization.SubjectUser}
	m, _, err := bindAccountSetMember(e.config.Sessions.Profile, e.config.CSRFKeys, b, spec.UserID, a, false)
	if err != nil || got.Session.CSRFState().Check(session.CSRFBinding{TenantID: spec.TenantID, SessionID: spec.SessionID, SessionVersion: spec.Version}, req.CSRF, m.csrfKey) != nil {
		return fail(session.ErrSessionSetForbidden)
	}
	return a, spec, nil
}

func containsAccountSetMember(s session.SessionSet, record session.SessionSpec) bool {
	spec, err := s.Bindings()
	if err != nil {
		return false
	}
	for _, m := range spec.Members {
		if m.SessionID == record.SessionID && m.FamilyID == record.FamilyID && m.UserID == record.UserID {
			return true
		}
	}
	return false
}

func accountSetFields(scope session.SessionSetScope, active, target session.SessionSpec, expected uint64, lookup session.TokenDigest) []identity.FeatureField {
	return []identity.FeatureField{
		transferTextField("session.container", scope.ContainerID), transferTextField("session.origin", scope.Origin), transferTextField("session.audience", scope.Audience),
		transferTextField("session.caller", active.SessionID), transferTextField("session.target", target.SessionID), transferTextField("session.target-user", string(target.UserID)),
		{Name: "session.expected-set-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: expected}},
		{Name: "session.container-key-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: uint64(lookup.KeyVersion)}},
		{Name: "session.container-commitment", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: lookup.Sum[:]}},
	}
}

func (e *AccountSetExecutor) coordinator(p *accountSetPhase) (*kernel.Coordinator, *kernel.ContributorRegistry, error) {
	x := e.config.Execution
	domain, err := kernel.NewRepository(e.pool, kernel.Config{MaximumDuration: x.Coordinator.MaximumDuration})
	if err != nil {
		return nil, nil, err
	}
	auditing, err := auditpostgres.NewIdentityContributor(auditpostgres.Config{})
	if err != nil {
		return nil, nil, err
	}
	lifecycle, err := identityoutbox.NewContributor()
	if err != nil {
		return nil, nil, err
	}
	r, err := kernel.NewContributorRegistry([]kernel.Contributor{domain, auditing, lifecycle, p, e.config.Counters})
	if err != nil {
		return nil, nil, err
	}
	policy := kernel.CommandQueryPolicy{Authorization: x.Authorization, Clock: x.Clock, PolicyVersion: x.PolicyVersion}
	x.Coordinator.QueryPolicy, x.Coordinator.AdmissionPolicy = &policy, &policy
	keys := e.config.RequestKeys
	keys.Policy = policy
	coord, err := kernel.NewCoordinatorWithRequestKeys(e.pool, r, x.Coordinator, keys)
	return coord, r, err
}

func (p *accountSetPhase) caller() authorization.DecisionContext {
	b := p.binding
	return authorization.DecisionContext{PolicyRevision: authorization.Revision(b.PolicyVersion), CorrelationID: b.CorrelationID,
		Request: authorization.Request{Tenant: authorization.TenantID(b.TenantID), Subject: authorization.Subject{ID: authorization.SubjectID(b.ActorID), Kind: b.ActorKind},
			Action: authorization.Action(b.OperationID), Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(b.UserID)}}}
}

func (p *accountSetPhase) query() identity.RecoveryQuery {
	b := p.binding
	return identity.RecoveryQuery{CommandID: b.CommandID, TenantID: b.TenantID, UserID: b.UserID, ActorID: b.ActorID, ActorKind: b.ActorKind, OperationID: b.OperationID, RecordID: b.RecordID}
}

func (p *accountSetPhase) resolve(ctx context.Context, c *kernel.Coordinator, key identity.IdempotencyKey, fields []identity.FeatureField) error {
	intent, err := identity.NewRequestIntent(fields)
	if err != nil {
		return err
	}
	b := p.binding
	caller := p.caller()
	caller.Request.Resource = authorization.Resource{Type: "identity.request-admission", ID: authorization.ResourceID(b.OperationID)}
	admission, err := c.ResolveRequestKey(ctx, kernel.RequestKeyScope{TenantID: b.TenantID, ActorID: b.ActorID, ActorKind: b.ActorKind, Method: "POST", RouteID: b.OperationID}, key, intent, caller)
	id := admission.CommandID
	var unknown identity.UnknownCommitError
	if errors.As(err, &unknown) {
		id = unknown.CommandID
	}
	p.binding.CommandID, p.binding.CorrelationID = id, string(id)
	return err
}

func (p *accountSetPhase) commit(ctx context.Context, c *kernel.Coordinator, plan kernel.CommandPlan) (out AccountSetResult, err error) {
	defer func() {
		// The ordinary kernel returns a redacted transport failure with an
		// Unknown receipt if COMMIT was sent but not acknowledged. Surface
		// that closed result and its exact command ID to consumers, without
		// guessing rollback or exposing a selected session.
		if out.Receipt.Outcome == identity.CommitOutcomeUnknown {
			out = AccountSetResult{Receipt: unknownSetReceipt(p.binding, p.registration.Operation)}
			err = identity.UnknownCommitError{CommandID: p.binding.CommandID}
		}
	}()
	reservation, result, err := c.ReserveCommand(ctx, p.binding, p.command, plan)
	out.Receipt = result
	if err != nil || reservation == (kernel.Reservation{}) {
		out.Replayed = err == nil && result.Outcome == identity.CommitOutcomeCommitted
		return out, err
	}
	work, err := c.Begin(ctx, reservation)
	if err != nil {
		out.Receipt = unknownSetReceipt(p.binding, p.registration.Operation)
		return out, err
	}
	defer c.Abort(work, identity.UnavailableError{})
	provisional, err := c.ApplyFeature(ctx, work, p.command)
	if err != nil {
		out.Receipt, err = c.Abort(work, err)
		return out, err
	}
	out.Receipt, err = c.Commit(work, provisional)
	if err != nil || out.Receipt.Outcome != identity.CommitOutcomeCommitted {
		return out, err
	}
	if !p.applied || out.Receipt.Binding != p.binding || out.Receipt.Feature == nil || out.Receipt.Feature.Operation != p.registration.Operation ||
		out.Receipt.Feature.AfterVersion != p.lifecycle.AfterVersion || out.Receipt.Feature.BeforeVersion != p.lifecycle.BeforeVersion {
		return out, session.ErrUnavailable
	}
	out.Set, out.Session, out.ExpiresAt = p.next.set, p.plan.Target(), p.next.expiresAt
	return out, nil
}
