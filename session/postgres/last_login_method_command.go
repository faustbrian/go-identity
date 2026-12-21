package postgres

import (
	"context"
	"fmt"
	"io"
	"slices"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
)

// LastLoginMethodPreferenceExecutorConfig explicitly selects native browser
// preferences for ordinary password sessions. Sessions is the exact primary
// reader used to prepare requests. Policy supplies the deployed namespace and
// notice, not user input. Install the optional preference and erasure histories
// after the base storage before allowing any preference or recording activity.
type LastLoginMethodPreferenceExecutorConfig struct {
	Execution IssueExecutorConfig
	Sessions  *session.SessionService
	Policy    session.LastLoginMethodPolicy
	CSRFKeys  []session.CSRFKey
}

// LastLoginMethodPreferenceExecutor owns the current self-policy and original
// primary command transaction. It performs no startup I/O, creates no cookie
// or session, and borrows its primary pool and configured dependencies.
type LastLoginMethodPreferenceExecutor struct {
	pool         *database.Pool
	native       *Repository
	execution    IssueExecutorConfig
	sessions     *session.SessionService
	namespace    string
	notice       string
	keys         []session.CSRFKey
	passwordTOTP bool
}

func NewLastLoginMethodPreferenceExecutor(pool *database.Pool, config LastLoginMethodPreferenceExecutorConfig) (*LastLoginMethodPreferenceExecutor, error) {
	privacy, err := config.Policy.Bindings()
	if err != nil || !config.Sessions.Configured() || len(config.CSRFKeys) == 0 || len(config.CSRFKeys) > 4 {
		return nil, session.ErrInvalidInput
	}
	profile := IdentifierAdmissionConfig(config.Execution.Profile)
	if profile.CredentialKind != identity.CredentialPassword || profile.CredentialOwner != "identity/password" || profile.AuthenticationMethod != "password" {
		return nil, session.ErrInvalidInput
	}
	for i, key := range config.CSRFKeys {
		if key.Version() == 0 {
			return nil, session.ErrInvalidCSRF
		}
		for _, previous := range config.CSRFKeys[:i] {
			if key.Version() == previous.Version() {
				return nil, session.ErrInvalidCSRF
			}
		}
	}
	x := config.Execution
	x.Coordinator = copyRevokeCoordinatorConfig(x.Coordinator)
	owned, err := newOwnedSessionExecution(pool, x, false)
	if err != nil {
		return nil, err
	}
	return &LastLoginMethodPreferenceExecutor{pool: pool, native: owned.native, execution: x, sessions: config.Sessions,
		namespace: privacy.Namespace, notice: privacy.NoticeVersion, keys: slices.Clone(config.CSRFKeys)}, nil
}

// Execute uses the original exact cookie admission, state-named synchronizer
// key and current self-policy. Successful and duplicate requests acknowledge
// only an outcome. No authentication or display freshness is issued here.
func (e *LastLoginMethodPreferenceExecutor) Execute(ctx context.Context, request session.LastLoginMethodPreference) (result identity.CommandResult, err error) {
	var phase *lastLoginCommandPhase
	entered := false
	defer func() {
		if recover() != nil {
			if entered && result.Outcome != identity.CommitOutcomeCommitted {
				result = phase.unknown()
			} else {
				err = session.ErrUnavailable
			}
		}
		// The coordinator retains the exact outcome but redacts transport
		// errors. Keep the public recovery handle on every unknown outcome.
		if result.Outcome == identity.CommitOutcomeUnknown {
			err = identity.UnknownCommitError{CommandID: result.Binding.CommandID}
		}
	}()
	if e == nil || e.native == nil || ctx == nil {
		return result, session.ErrInvalidInput
	}
	input, err := e.validateRequest(request)
	if err != nil {
		return result, err
	}
	bounded, cancel := context.WithTimeout(ctx, e.execution.Coordinator.MaximumDuration)
	defer cancel()
	bounded, stop, err := sessionPrimaryDeadline(bounded, e.native, e.execution.Coordinator.MaximumDuration, request.ValidUntil())
	if err != nil {
		return result, err
	}
	defer stop()
	key, err := selectRevokeCSRFKey(input.Source, request.CSRFToken(), e.keys)
	if err != nil {
		return result, err
	}
	phase, err = e.newPhase(input, request, key)
	if err != nil {
		return result, err
	}
	caller := e.caller(input.Binding)
	policy := IssueExecutor{authorize: e.execution.Authorization, clock: e.execution.Clock}
	if err := policy.allow(bounded, caller); err != nil {
		return result, err
	}
	coordinator, registry, err := e.coordinator(phase)
	if err != nil {
		return result, err
	}
	declaration, err := phase.plan(registry, e.execution.Clock.Now())
	if err != nil {
		return result, err
	}
	plan, err := coordinator.PrepareCommandPlan(input.Binding, phase.command, declaration)
	if err != nil {
		return result, err
	}
	if err := request.Validate(e.sessions, e.execution.Clock.Now()); err != nil {
		return result, err
	}
	entered = true
	reservation, result, err := coordinator.ReserveCommand(bounded, input.Binding, phase.command, plan)
	if err != nil || reservation == (kernel.Reservation{}) {
		return result, err
	}
	work, err := coordinator.Begin(bounded, reservation)
	if err != nil {
		return phase.unknown(), err
	}
	defer coordinator.Abort(work, identity.UnavailableError{})
	provisional, err := coordinator.ApplyFeature(bounded, work, phase.command)
	if err != nil {
		return coordinator.Abort(work, err)
	}
	return coordinator.Commit(work, provisional)
}

func (e *LastLoginMethodPreferenceExecutor) validateRequest(request session.LastLoginMethodPreference) (session.LastLoginMethodPreferenceSpec, error) {
	if err := request.Validate(e.sessions, e.execution.Clock.Now()); err != nil {
		return session.LastLoginMethodPreferenceSpec{}, err
	}
	input, err := request.Bindings()
	if err != nil {
		return input, err
	}
	if input.Binding.PolicyID != e.execution.PolicyID || input.Binding.PolicyVersion != e.execution.PolicyVersion || input.Namespace != e.namespace || input.NoticeVersion != e.notice {
		return session.LastLoginMethodPreferenceSpec{}, identity.ForbiddenError{}
	}
	return input, nil
}

func (e *LastLoginMethodPreferenceExecutor) newPhase(input session.LastLoginMethodPreferenceSpec, req session.LastLoginMethodPreference, key session.CSRFKey) (*lastLoginCommandPhase, error) {
	command, err := mapLastLoginPreference(input)
	if err != nil {
		return nil, err
	}
	operation, _ := input.Kind.Operation()
	phase := &lastLoginCommandPhase{owner: e, input: input, request: req, command: command, key: key}
	phase.registration = kernel.FeatureRegistration{Contributor: phase.Descriptor(), Operation: operation}
	return phase, nil
}

func (e *LastLoginMethodPreferenceExecutor) coordinator(phase *lastLoginCommandPhase) (*kernel.Coordinator, *kernel.ContributorRegistry, error) {
	x := e.execution
	policy := &kernel.CommandQueryPolicy{Authorization: x.Authorization, Clock: x.Clock, PolicyVersion: x.PolicyVersion}
	x.Coordinator.AdmissionPolicy = policy
	return newSessionCoordinator(e.pool, x, phase)
}

func (e *LastLoginMethodPreferenceExecutor) caller(binding identity.CommandBinding) authorization.DecisionContext {
	return authorization.DecisionContext{
		PolicyRevision: authorization.Revision(e.execution.PolicyVersion), CorrelationID: binding.CorrelationID,
		Request: authorization.Request{Subject: authorization.Subject{ID: authorization.SubjectID(binding.ActorID), Kind: binding.ActorKind},
			Action: authorization.Action(binding.OperationID), Tenant: authorization.TenantID(binding.TenantID),
			Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(binding.UserID)}},
	}
}

func (p *lastLoginCommandPhase) unknown() identity.CommandResult {
	return identity.CommandResult{Binding: p.input.Binding, Outcome: identity.CommitOutcomeUnknown, Feature: &identity.FeatureReceipt{Operation: p.registration.Operation}}
}

// Recover observes original outcome under separately authenticated current
// policy. It never uses the preference row as historical evidence, reapplies a
// preference, or renews the original credential. Caller must be constructed
// by trusted current authentication, not fields read out of a client body.
func (e *LastLoginMethodPreferenceExecutor) Recover(ctx context.Context, query identity.RecoveryQuery, caller authorization.DecisionContext) (identity.CommandResult, error) {
	if e == nil || e.native == nil || ctx == nil {
		return identity.CommandResult{}, session.ErrInvalidInput
	}
	if query.RecordID != "" || query.LinkMode != 0 || query.ActorKind != authorization.SubjectUser || query.ActorID != identity.ActorID(query.UserID) {
		return identity.CommandResult{}, identity.ForbiddenError{}
	}
	for _, kind := range []session.LastLoginMethodPreferenceKind{session.LastLoginMethodOptIn, session.LastLoginMethodWithdraw, session.LastLoginMethodClear} {
		operation, _ := kind.Operation()
		if operation.OperationID != query.OperationID {
			continue
		}
		phase := &lastLoginCommandPhase{owner: e}
		phase.registration = kernel.FeatureRegistration{Contributor: phase.Descriptor(), Operation: operation}
		coordinator, _, err := e.coordinator(phase)
		if err != nil {
			return identity.CommandResult{}, err
		}
		return coordinator.RecoverFeatureCommand(ctx, query, caller)
	}
	return identity.CommandResult{}, identity.ForbiddenError{}
}

func (LastLoginMethodPreferenceExecutor) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, "postgres.LastLoginMethodPreferenceExecutor(redacted)")
}

func (LastLoginMethodPreferenceExecutor) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
