package reference

import (
	"context"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

type sessionLastLoginMethodsState struct {
	primary       *session.SessionService
	read          *session.LastLoginMethodReader
	change        *sessionpg.LastLoginMethodPreferenceExecutor
	policy        session.LastLoginMethodPolicy
	policyID      string
	policyVersion uint64
	keys          []session.CSRFKey
	http          *sessionLastLoginMethodsHTTPState
}

func composeSessionLastLoginMethods(c StoreConfiguration, d ReferenceDependencies, native *sessionState) (*sessionLastLoginMethodsState, error) {
	wire := c.HTTPSession
	selected := wire != nil && wire.DurableLastLoginMethod != nil
	invalidHTTP := identity.InvalidInputError{Field: "reference_http_session_durable_last_login"}
	if selected && (c.Session == nil || c.Session.LastLoginMethod == nil || wire.Transport != session.CredentialCookie || wire.AccountSessions) {
		return nil, invalidHTTP
	}
	if c.Session == nil || c.Session.LastLoginMethod == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_session_last_login_method"}
	p := c.PasswordSignin
	if !c.Session.LastLoginMethodHistory || !c.Session.LastLoginMethod.Allows("password") || p == nil ||
		p.MFA != nil && !passwordTOTPLastLoginSelected(c) || d.PostgreSQL == nil || native == nil || !native.reader.Configured() ||
		!lastLoginMethodsRecorded(c) {
		return nil, invalid
	}
	e := c.Session.Native.Execution
	if p.Native.Transport != password.CookieSignin || p.Native.Username != nil || p.Native.Phone != nil ||
		p.Native.Session != e.Repository || !passwordSessionIssuanceMatches(*c.Session, p.Native) {
		return nil, invalid
	}
	store, err := sessionpg.NewRepository(d.PostgreSQL, e.Repository)
	if err != nil {
		return nil, invalid
	}
	policy := *c.Session.LastLoginMethod
	read, err := session.NewLastLoginMethodReader(native.reader, store, session.LastLoginMethodReadConfig{
		Policy: policy, Authorization: e.Authorization, PolicyRevision: authorization.Revision(e.PolicyVersion),
		MaximumDuration: min(5*time.Second, c.Session.Native.MaximumDuration),
	})
	if err != nil {
		return nil, invalid
	}
	preferences := sessionpg.LastLoginMethodPreferenceExecutorConfig{
		Execution: e, Sessions: native.reader, Policy: policy, CSRFKeys: c.Session.CSRFKeys,
	}
	constructor := sessionpg.NewLastLoginMethodPreferenceExecutor
	if passwordTOTPPreferencesSelected(c) {
		constructor = sessionpg.NewPasswordTOTPLastLoginMethodPreferenceExecutor
	}
	change, err := constructor(d.PostgreSQL, preferences)
	if err != nil {
		return nil, invalid
	}
	state := &sessionLastLoginMethodsState{primary: native.reader, read: read, change: change, policy: policy,
		policyID: e.PolicyID, policyVersion: e.PolicyVersion, keys: slices.Clone(c.Session.CSRFKeys)}
	if selected {
		commandConstructor := sessionpg.NewLastLoginMethodPreferenceCommand
		if passwordTOTPPreferencesSelected(c) {
			commandConstructor = sessionpg.NewPasswordTOTPLastLoginMethodPreferenceCommand
		}
		command, err := commandConstructor(d.PostgreSQL, sessionpg.LastLoginMethodPreferenceCommandConfig{
			Execution: preferences, RequestKeys: wire.DurableLastLoginMethod.RequestKeys,
		})
		if err != nil {
			return nil, invalidHTTP
		}
		state.http = &sessionLastLoginMethodsHTTPState{reader: read, command: command, now: e.Clock.Now}
	}
	return state, nil
}

// HTTPSessionDurableLastLoginMethodConfiguration selects the existing durable
// request-key namespace for the explicitly enabled cookie preference endpoints.
// No request may change this configuration or supply its own notice or subject.
type HTTPSessionDurableLastLoginMethodConfiguration struct {
	RequestKeys kernel.RequestKeyConfig
}

// Format withholds key and request-policy configuration.
func (HTTPSessionDurableLastLoginMethodConfiguration) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "reference.HTTPSessionDurableLastLoginMethodConfiguration(redacted)")
}

// MarshalJSON and MarshalText reject implicit key configuration export.
func (HTTPSessionDurableLastLoginMethodConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (HTTPSessionDurableLastLoginMethodConfiguration) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

type sessionLastLoginMethodsHTTPState struct {
	reader  *session.LastLoginMethodReader
	command *sessionpg.LastLoginMethodPreferenceCommand
	now     func() time.Time
}

func (s *sessionLastLoginMethodsHTTPState) ReadDurableLastLoginMethod(ctx context.Context, req session.LastLoginMethodReadRequest, admit func(context.Context, identity.UserID) error) (session.LastLoginMethodReadResult, error) {
	return s.reader.ReadWithAdmission(ctx, req, admit)
}

func (s *sessionLastLoginMethodsHTTPState) ChangeDurableLastLoginMethod(ctx context.Context, req sessionhttp.DurableLastLoginMethodChangeRequest, admit func(context.Context, identity.UserID) error) (identity.CommandResult, error) {
	return s.command.PreferenceWithAdmission(ctx, sessionpg.LastLoginMethodPreferenceCommandRequest{
		Source: req.Source, Proof: req.Proof, RequestKey: req.Key, Kind: req.Kind,
	}, admit)
}

func (s *sessionLastLoginMethodsHTTPState) feature(network identityhttp.NetworkConfig, cookie session.CookiePolicy, origins []identityhttp.Origin, rate *identityhttp.SafeRateLimiter, duration time.Duration) (identityhttp.Feature, error) {
	attributes, err := cookie.DeletionAttributes()
	if err != nil {
		return identityhttp.Feature{}, err
	}
	return sessionhttp.NewDurableLastLoginMethodFeature(sessionhttp.DurableLastLoginMethodConfig{
		Network: network, OriginalCookieName: attributes.Name, TrustedOrigins: origins,
		Native: s, Rate: rate, Now: s.now, MaximumDuration: duration,
	})
}

var _ sessionhttp.DurableLastLoginMethodOwner = (*sessionLastLoginMethodsHTTPState)(nil)

// SessionLastLoginMethodPreferenceRequest carries the original cookie and
// synchronizer. The trusted caller preserves CommandID for exact retries. No
// client-supplied user, notice or namespace can override graph selection.
type SessionLastLoginMethodPreferenceRequest struct {
	Source        session.GetRequest
	Proof         session.CSRFToken
	Kind          session.LastLoginMethodPreferenceKind
	CommandID     identity.CommandID
	CorrelationID string
}

func (SessionLastLoginMethodPreferenceRequest) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, "reference.SessionLastLoginMethodPreferenceRequest(redacted)")
}

func (SessionLastLoginMethodPreferenceRequest) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// SessionLastLoginMethodService exposes authorized advisory read and protected
// preference changes for this graph. Recover accepts separately authenticated
// current caller context as an outcome-only lookup, never as write authority.
type SessionLastLoginMethodService interface {
	Read(context.Context, session.LastLoginMethodReadRequest) (session.LastLoginMethodReadResult, error)
	Change(context.Context, SessionLastLoginMethodPreferenceRequest) (identity.CommandResult, error)
	Recover(context.Context, identity.RecoveryQuery, authorization.DecisionContext) (identity.CommandResult, error)
}

// SessionLastLoginMethods opens a guarded native handle only for selected
// explicit-consent profiles. Retaining migration history alone does not enable
// this service, cookie hints or HTTP routes. Existing handles deny after Close.
func (f FeatureSet) SessionLastLoginMethods() (SessionLastLoginMethodService, error) {
	s := f.state
	if s == nil {
		return nil, identity.InvalidInputError{Field: "reference_session_last_login_method"}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.features == nil || !s.features.composed || s.features.session == nil || s.features.session.lastLogin == nil {
		return nil, identity.UnavailableError{}
	}
	return composedSessionLastLoginMethods{state: s}, nil
}

type composedSessionLastLoginMethods struct{ state *storeState }

func (f composedSessionLastLoginMethods) Read(ctx context.Context, req session.LastLoginMethodReadRequest) (session.LastLoginMethodReadResult, error) {
	w, done, err := (composedPasswordReset{state: f.state}).enter(ctx, req.TenantID)
	if err != nil {
		return session.LastLoginMethodReadResult{}, err
	}
	defer done()
	return f.state.features.session.lastLogin.read.Read(w, req)
}

func (f composedSessionLastLoginMethods) Change(ctx context.Context, req SessionLastLoginMethodPreferenceRequest) (identity.CommandResult, error) {
	w, done, err := (composedPasswordReset{state: f.state}).enter(ctx, req.Source.TenantID)
	if err != nil {
		return identity.CommandResult{}, err
	}
	defer done()
	owner := f.state.features.session.lastLogin
	prepared, err := owner.prepare(w, req)
	if err != nil {
		return identity.CommandResult{}, err
	}
	return owner.change.Execute(w, prepared)
}

func (s *sessionLastLoginMethodsState) prepare(ctx context.Context, req SessionLastLoginMethodPreferenceRequest) (session.LastLoginMethodPreference, error) {
	operation, ok := req.Kind.Operation()
	if !ok || req.Source.Credential.Kind() != session.CredentialCookie {
		return session.LastLoginMethodPreference{}, session.ErrInvalidInput
	}
	if _, err := identity.ParseCommandID(string(req.CommandID)); err != nil {
		return session.LastLoginMethodPreference{}, session.ErrInvalidInput
	}
	caller, err := s.primary.Get(ctx, req.Source)
	if err != nil {
		return session.LastLoginMethodPreference{}, err
	}
	source, err := caller.Session.Bindings()
	if err != nil || !caller.Authenticated {
		return session.LastLoginMethodPreference{}, session.ErrUnauthenticated
	}
	csrf, err := caller.Session.CSRFState().Bindings()
	if err != nil {
		return session.LastLoginMethodPreference{}, session.ErrCSRFDenied
	}
	for _, key := range s.keys {
		if key.Version() != csrf.KeyVersion {
			continue
		}
		binding := identity.CommandBinding{
			CommandID: req.CommandID, CorrelationID: req.CorrelationID, TenantID: source.TenantID,
			UserID: source.UserID, ActorID: identity.ActorID(source.UserID), ActorKind: authorization.SubjectUser,
			OperationID: operation.OperationID, SchemaID: operation.SchemaID, SchemaVersion: operation.SchemaVersion,
			PolicyID: s.policyID, PolicyVersion: s.policyVersion,
		}
		return s.primary.PrepareLastLoginMethodPreference(caller, binding, req.Kind, s.policy, req.Proof, key)
	}
	return session.LastLoginMethodPreference{}, session.ErrCSRFDenied
}

func (f composedSessionLastLoginMethods) Recover(ctx context.Context, query identity.RecoveryQuery, caller authorization.DecisionContext) (identity.CommandResult, error) {
	w, done, err := (composedPasswordReset{state: f.state}).enter(ctx, query.TenantID)
	if err != nil {
		return identity.CommandResult{}, err
	}
	defer done()
	return f.state.features.session.lastLogin.change.Recover(w, query, caller)
}

func (s StoreSet) sessionLastLoginMethodMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	f := s.state.features
	if f == nil || f.session == nil || f.session.lastLoginHistorySchema == "" {
		return catalog, nil
	}
	schema := f.session.lastLoginHistorySchema
	var history []migrations.Migration
	for _, source := range []migrations.Source{
		sessionpg.LastLoginMethodMigrationSource{Schema: schema, Version: 1, ValidationVersion: 2},
		sessionpg.LastLoginMethodErasureMigrationSource{Schema: schema, Version: 3},
		sessionpg.LastLoginMethodPreferenceMigrationSource{Schema: schema, Version: 4},
	} {
		steps, err := source.Load(ctx)
		if err != nil {
			return nil, err
		}
		history = append(history, steps...)
	}
	return append(catalog, migrationHistory{namespace: "identity_session_last_login_method", history: history,
		owners: map[migrations.Version]ModuleID{1: "identity/session/postgres", 2: "identity/session/postgres", 3: "identity/session/postgres", 4: "identity/session/postgres"},
		guards: []migrationGuard{
			{version: 1, schema: schema, tables: []string{"last_login_methods"}, constraints: []string{"last_login_methods.last_login_methods_user_v1"}},
			{version: 3, schema: schema, functions: []string{"erase_last_login_methods_on_terminal_status"}},
			{version: 4, schema: schema, columns: []string{"last_login_methods.cleared_at"},
				constraints: []string{"last_login_methods.last_login_methods_clear_v1"}, functions: []string{"fence_last_login_method_observation"}},
		}}), nil
}

var _ SessionLastLoginMethodService = composedSessionLastLoginMethods{}
