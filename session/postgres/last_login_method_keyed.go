package postgres

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"

	database "github.com/faustbrian/go-postgres"
)

// LastLoginMethodPreferenceCommandConfig opts the native self-preference owner
// into durable transport-key correlation. Execution selects the exact primary
// reader, privacy policy and retained synchronizer keys; RequestKeys selects
// one trusted application/environment namespace. Install the existing request-
// key and optional preference/erasure histories before serving commands.
type LastLoginMethodPreferenceCommandConfig struct {
	Execution   LastLoginMethodPreferenceExecutorConfig
	RequestKeys kernel.RequestKeyConfig
}

// LastLoginMethodPreferenceCommand authenticates browser retries and correlates
// them with the original native command. It borrows all resources, performs no
// startup I/O, starts no goroutines and is safe for concurrent calls.
type LastLoginMethodPreferenceCommand struct {
	executor *LastLoginMethodPreferenceExecutor
	policy   session.LastLoginMethodPolicy
	keys     *kernel.Coordinator
}

// NewLastLoginMethodPreferenceCommand selects existing native execution and
// request-key policy. It mounts no route and accepts no application callback.
func NewLastLoginMethodPreferenceCommand(pool *database.Pool, config LastLoginMethodPreferenceCommandConfig) (*LastLoginMethodPreferenceCommand, error) {
	executor, err := NewLastLoginMethodPreferenceExecutor(pool, config.Execution)
	if err != nil {
		return nil, err
	}
	return newLastLoginMethodPreferenceCommand(pool, config, executor)
}

func newLastLoginMethodPreferenceCommand(pool *database.Pool, config LastLoginMethodPreferenceCommandConfig, executor *LastLoginMethodPreferenceExecutor) (*LastLoginMethodPreferenceCommand, error) {
	x := executor.execution
	policy := kernel.CommandQueryPolicy{Authorization: x.Authorization, Clock: x.Clock, PolicyVersion: x.PolicyVersion}
	config.RequestKeys.Policy = policy
	x.Coordinator.AdmissionPolicy, x.Coordinator.QueryPolicy = &policy, &policy
	_, registry, err := newSessionCoordinator(pool, x, executor.native)
	if err != nil {
		return nil, err
	}
	keys, err := kernel.NewCoordinatorWithRequestKeys(pool, registry, x.Coordinator, config.RequestKeys)
	if err != nil {
		return nil, err
	}
	return &LastLoginMethodPreferenceCommand{executor: executor, policy: config.Execution.Policy, keys: keys}, nil
}

// LastLoginMethodPreferenceCommandRequest carries the exact routed tenant and
// original cookie, a current synchronizer proof, a trusted transport-acquired
// request key and the closed preference action. There is no subject, actor,
// privacy namespace, notice or policy override. Each action uses its existing
// POST operation scope; keys in different action scopes are independent.
type LastLoginMethodPreferenceCommandRequest struct {
	Source     session.GetRequest
	Proof      session.CSRFToken
	RequestKey identity.IdempotencyKey
	Kind       session.LastLoginMethodPreferenceKind
}

// Preference checks current exact-cookie authority, its state-named CSRF key
// and explicit self/action/revision policy before resolving request history.
// Matching retries acknowledge the original outcome without restoring later
// withdrawn consent. Changed input in the same scope conflicts. A rotated or
// otherwise changed source cannot borrow the original credential's history.
// Cancellation and earlier deadlines win; no proof or raw credential is stored.
func (s *LastLoginMethodPreferenceCommand) Preference(ctx context.Context, req LastLoginMethodPreferenceCommandRequest) (identity.CommandResult, error) {
	return s.preference(ctx, req, nil)
}

// PreferenceWithAdmission invokes a trusted transport's quota callback once
// for the verified self after current primary-cookie, state-named CSRF and
// action-policy checks, before resolving request history. The synchronous
// callback must honor the original bounded context. Nil, denied, cancelled or
// expired admission produces no command outcome or new request-key mapping.
// The callback is not retained and grants no authentication or write authority.
func (s *LastLoginMethodPreferenceCommand) PreferenceWithAdmission(ctx context.Context, req LastLoginMethodPreferenceCommandRequest, admit func(context.Context, identity.UserID) error) (identity.CommandResult, error) {
	if admit == nil {
		return identity.CommandResult{}, session.ErrInvalidInput
	}
	return s.preference(ctx, req, admit)
}

func (s *LastLoginMethodPreferenceCommand) preference(ctx context.Context, req LastLoginMethodPreferenceCommandRequest, admit func(context.Context, identity.UserID) error) (out identity.CommandResult, err error) {
	defer func() {
		if recover() != nil {
			out, err = identity.CommandResult{}, session.ErrUnavailable
		}
	}()
	if s == nil || s.executor == nil || s.keys == nil || ctx == nil || req.Source.Credential.Kind() != session.CredentialCookie || req.RequestKey == (identity.IdempotencyKey{}) {
		return out, session.ErrInvalidInput
	}
	operation, ok := req.Kind.Operation()
	if !ok {
		return out, session.ErrInvalidSessionCommand
	}
	e := s.executor
	ctx, cancel := context.WithTimeout(ctx, e.execution.Coordinator.MaximumDuration)
	defer cancel()
	original, err := e.sessions.Get(ctx, req.Source)
	if err != nil {
		return out, err
	}
	source, err := original.Session.Bindings()
	if !original.Authenticated || err != nil || source.TenantID != req.Source.TenantID || source.Authentication.Kind == session.AuthenticationAnonymous {
		return out, session.ErrUnauthenticated
	}
	now := e.execution.Clock.Now()
	if original.ValidateAt(now) != nil {
		return out, session.ErrUnauthenticated
	}
	key, err := selectRevokeCSRFKey(original.Session, req.Proof, e.keys)
	if err != nil {
		return out, err
	}
	ctx, stop := context.WithTimeout(ctx, original.ValidUntil().Sub(now))
	defer stop()
	correlation, err := identity.NewCommandID()
	if err != nil {
		return out, session.ErrUnavailable
	}
	binding := identity.CommandBinding{
		TenantID: source.TenantID, UserID: source.UserID, ActorID: identity.ActorID(source.UserID), ActorKind: authorization.SubjectUser,
		OperationID: operation.OperationID, SchemaID: operation.SchemaID, SchemaVersion: operation.SchemaVersion,
		PolicyID: e.execution.PolicyID, PolicyVersion: e.execution.PolicyVersion,
		CorrelationID: string(correlation),
	}
	caller := e.caller(binding)
	policy := IssueExecutor{authorize: e.execution.Authorization, clock: e.execution.Clock}
	if err := policy.allow(ctx, caller); err != nil {
		return out, err
	}
	privacy, err := s.policy.Bindings()
	if err != nil {
		return out, err
	}
	intent, err := lastLoginPreferenceRequestIntent(req.Kind, source, privacy, binding)
	if err != nil {
		return out, err
	}
	if cause := identity.CallerCause(ctx); cause != nil {
		return out, readError(ctx, cause)
	}
	if original.ValidateAt(e.execution.Clock.Now()) != nil {
		return out, session.ErrUnauthenticated
	}
	if admit != nil {
		if err := admit(ctx, source.UserID); err != nil {
			return out, err
		}
		if cause := identity.CallerCause(ctx); cause != nil {
			return out, readError(ctx, cause)
		}
		if original.ValidateAt(e.execution.Clock.Now()) != nil {
			return out, session.ErrUnauthenticated
		}
		if cause := identity.CallerCause(ctx); cause != nil {
			return out, readError(ctx, cause)
		}
	}
	keyCaller := caller
	keyCaller.Request.Resource = authorization.Resource{Type: "identity.request-admission", ID: authorization.ResourceID(operation.OperationID)}
	scope := kernel.RequestKeyScope{TenantID: source.TenantID, ActorID: binding.ActorID, ActorKind: binding.ActorKind, Method: "POST", RouteID: operation.OperationID}
	admission, err := s.keys.ResolveRequestKey(ctx, scope, req.RequestKey, intent, keyCaller)
	if err != nil {
		return out, err
	}
	binding.CommandID, binding.CorrelationID = admission.CommandID, string(admission.CommandID)
	prepared, err := e.sessions.PrepareLastLoginMethodPreference(original, binding, req.Kind, s.policy, req.Proof, key)
	if err != nil {
		return out, err
	}
	// mapLastLoginPreference contains only deterministic source/privacy fields.
	// The stable command and correlation IDs therefore let the existing sole
	// reservation owner acknowledge history before ApplyFeature, without a
	// second replay journal, persisted proof or renewed preference mutation.
	return e.Execute(ctx, prepared)
}

func lastLoginPreferenceRequestIntent(kind session.LastLoginMethodPreferenceKind, source session.SessionSpec, privacy session.LastLoginMethodPolicyBinding, binding identity.CommandBinding) (identity.RequestIntent, error) {
	operation, ok := kind.Operation()
	if !ok {
		return identity.RequestIntent{}, session.ErrInvalidSessionCommand
	}
	text := func(name, value string) identity.FeatureField {
		return identity.FeatureField{Name: name, Value: identity.FeatureValue{Kind: identity.FeatureText, Text: value}}
	}
	number := func(name string, value uint64) identity.FeatureField {
		return identity.FeatureField{Name: name, Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: value}}
	}
	return identity.NewRequestIntent([]identity.FeatureField{
		text("preference.profile", "cookie-last-login-method-v1"), text("preference.operation", operation.OperationID),
		text("preference.schema", operation.SchemaID), number("preference.schema-version", uint64(operation.SchemaVersion)),
		text("preference.tenant", string(source.TenantID)), text("preference.user", string(source.UserID)),
		text("preference.session", source.SessionID), number("preference.session-version", source.Version),
		text("preference.family", source.FamilyID), number("preference.family-version", source.FamilyVersion), text("preference.audience", source.Audience),
		text("preference.policy", binding.PolicyID), number("preference.policy-version", binding.PolicyVersion),
		text("preference.namespace", privacy.Namespace), text("preference.notice", privacy.NoticeVersion),
		number("preference.retention-seconds", uint64(privacy.Retention/time.Second)), // #nosec G115 -- retention is validated to 1s..365 days at construction.
		number("preference.lookup-key-version", uint64(source.Lookup.KeyVersion)),
		{Name: "preference.lookup-digest", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: source.Lookup.Sum[:]}},
	})
}

// Format withholds cookie/proof custody, request keys and runtime configuration.
func (LastLoginMethodPreferenceCommandConfig) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "postgres.LastLoginMethodPreferenceCommandConfig(redacted)")
}

func (LastLoginMethodPreferenceCommand) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "postgres.LastLoginMethodPreferenceCommand(redacted)")
}

func (LastLoginMethodPreferenceCommandRequest) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "postgres.LastLoginMethodPreferenceCommandRequest(redacted)")
}

func (LastLoginMethodPreferenceCommandConfig) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (LastLoginMethodPreferenceCommand) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (LastLoginMethodPreferenceCommandRequest) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
