package reference

import (
	"context"
	"slices"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/password"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// SessionAccountSetConfiguration selects the already-configured ordinary
// password cookie profile at one exact HTTPS origin. Independent container
// keys are newest first; retain prior versions while their containers can
// be used. The existing cookie CSRF keys and counter owner are not replaced.
// Construction freezes key custody and performs no IO.
type SessionAccountSetConfiguration struct {
	Origin            identityhttp.Origin
	ContainerLifetime time.Duration
	ContainerKeys     []session.DigestKey
	MaximumSessions   session.MaximumSessionsPolicy
}

func composeSessionAccountSets(c StoreConfiguration, d ReferenceDependencies) (*sessionpg.AccountSetExecutor, error) {
	if c.Session == nil || c.Session.AccountSets == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_session_account_set"}
	if !c.Session.AccountSetHistory || c.PasswordSignin == nil || c.PasswordSignin.PreAuth == nil || c.PasswordSignup == nil || d.PostgreSQL == nil {
		return nil, invalid
	}
	accounts, p := c.Session.AccountSets, c.PasswordSignin
	n, e := c.Session.Native, c.Session.Native.Execution
	if p.Native.Transport != password.CookieSignin || p.Native.Session != e.Repository || len(c.Session.CSRFKeys) == 0 ||
		string(accounts.Origin) != p.PreAuth.Origin || !slices.Contains(p.Native.Origins, string(accounts.Origin)) || !passwordSessionIssuanceMatches(*c.Session, p.Native) {
		return nil, invalid
	}
	protected, err := riskpg.NewRepository(c.PasswordSignup.Counters)
	if err != nil {
		return nil, invalid
	}
	validation := n.Validation
	validation.Clock = e.Clock
	reader := sessionpg.SessionServiceConfig{Repository: e.Repository, Profile: p.Native.Profile, Validation: validation}
	return sessionpg.NewAccountSetExecutor(d.PostgreSQL, sessionpg.AccountSetExecutorConfig{Execution: e, Sessions: reader,
		Origin: string(accounts.Origin), ContainerLifetime: accounts.ContainerLifetime, ContainerKeys: accounts.ContainerKeys,
		CSRFKeys: c.Session.CSRFKeys, MaximumSessions: accounts.MaximumSessions, RequestKeys: c.PasswordSignup.Native.RequestKeys, Counters: protected})
}

// SessionAccountSetService is the selected graph's guarded native account
// enrollment and selection port. It does not expose storage, issue credentials
// or authorize a member from a browser-container credential alone.
type SessionAccountSetService interface {
	Enroll(context.Context, sessionpg.EnrollAccountSetRequest) (sessionpg.AccountSetResult, error)
	SelectActive(context.Context, sessionpg.SelectAccountSetRequest) (sessionpg.AccountSetResult, error)
}

// SessionAccountSets returns the explicitly selected native workflow. The
// handle requires initialized graph custody and an allowed tenant on each call.
// Retaining optional history alone does not activate the port or any route.
func (f FeatureSet) SessionAccountSets() (SessionAccountSetService, error) {
	s := f.state
	if s == nil {
		return nil, identity.InvalidInputError{Field: "reference_session_account_set"}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.features == nil || !s.features.composed || s.features.session == nil || s.features.session.accountSets == nil {
		return nil, identity.UnavailableError{}
	}
	return composedSessionAccountSets{state: s}, nil
}

type composedSessionAccountSets struct{ state *storeState }

func (f composedSessionAccountSets) Enroll(ctx context.Context, req sessionpg.EnrollAccountSetRequest) (sessionpg.AccountSetResult, error) {
	w, done, err := (composedPasswordReset{state: f.state}).enter(ctx, req.Browser.Scope.TenantID)
	if err != nil {
		return sessionpg.AccountSetResult{}, err
	}
	defer done()
	return f.state.features.session.accountSets.Enroll(w, req)
}

func (f composedSessionAccountSets) SelectActive(ctx context.Context, req sessionpg.SelectAccountSetRequest) (sessionpg.AccountSetResult, error) {
	w, done, err := (composedPasswordReset{state: f.state}).enter(ctx, req.Browser.Scope.TenantID)
	if err != nil {
		return sessionpg.AccountSetResult{}, err
	}
	defer done()
	return f.state.features.session.accountSets.SelectActive(w, req)
}

func (s StoreSet) sessionAccountSetMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	f := s.state.features
	if f == nil || f.session == nil || f.session.accountSetSchema == "" {
		return catalog, nil
	}
	schema := f.session.accountSetSchema
	membership, err := (sessionpg.AccountSetMigrationSource{Schema: schema, Version: 1}).Load(ctx)
	if err != nil {
		return nil, err
	}
	effects, err := (sessionpg.AccountSetEffectMigrationSource{Schema: schema, Version: 2}).Load(ctx)
	if err != nil {
		return nil, err
	}
	catalog = append(catalog, migrationHistory{namespace: "identity_session_account_set", history: append(membership, effects...),
		owners: map[migrations.Version]ModuleID{1: "identity/session/postgres", 2: "identity/session/postgres"},
		guards: []migrationGuard{{version: 1, schema: schema, tables: []string{"session_account_sets", "session_account_members"},
			constraints: []string{"session_account_sets.session_account_sets_active_member"}},
			{version: 2, schema: schema, tables: []string{"session_account_set_effects"}}}})
	if !f.session.accountSetAnonymization {
		return catalog, nil
	}
	index, err := userAnonymizationAccountMemberMigrationSource(schema).Load(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, migrationHistory{namespace: UserAnonymizationAccountMemberMigrationNamespace,
		history: index, owners: map[migrations.Version]ModuleID{userAnonymizationAccountMemberMigrationVersion: "identity/session/postgres"},
		nativeOnly: true, nativeAfterReference: true,
		guards: []migrationGuard{{version: userAnonymizationAccountMemberMigrationVersion, schema: schema, tables: []string{"session_account_subject_order"}}}}), nil
}
