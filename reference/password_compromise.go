package reference

import (
	"cmp"
	"context"
	"fmt"
	"slices"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// PasswordCompromiseConfiguration selects the native operator owner of
// identity.password.mark-compromised over the selected password sign-in's
// repository and coordinator. v1 lists no route for it, so none is mounted.
// It requires the canonical link PasswordReset: an email-code reset never
// restores a compromised password, so a graph without the link reset would
// leave compromised users no way back. Only the native PasswordReset is
// required: an in-process-only graph, with no HTTP reset route, is accepted.
type PasswordCompromiseConfiguration struct {
	PolicyID string
	// Cascade selects the v1 password compromise cascade policy each
	// compromise admits; its consumers clean up and notify asynchronously.
	Cascade kernel.PasswordCompromiseCascadeConfig
}

type passwordCompromiseState struct {
	native *passwordpg.PasswordCompromiseService
}

func validatePasswordCompromiseSelection(c StoreConfiguration) error {
	if c.PasswordCompromise == nil {
		return nil
	}
	if c.PasswordSignin == nil || c.PasswordReset == nil || c.PasswordCompromise.PolicyID == "" {
		return identity.InvalidInputError{Field: "reference_password_compromise"}
	}
	return nil
}

func composePasswordCompromise(c StoreConfiguration, d ReferenceDependencies) (*passwordCompromiseState, error) {
	if err := validatePasswordCompromiseSelection(c); err != nil {
		return nil, err
	}
	if c.PasswordCompromise == nil {
		return nil, nil
	}
	if d.PostgreSQL == nil {
		return nil, identity.InvalidInputError{Field: "reference_password_compromise"}
	}
	cascade, err := kernel.NewPasswordCompromiseCascadePolicy(c.PasswordCompromise.Cascade)
	if err != nil {
		return nil, err
	}
	login := c.PasswordSignin.Native
	native, err := passwordpg.NewPasswordCompromiseService(d.PostgreSQL, passwordpg.PasswordCompromiseConfig{Repository: login.Repository, Coordinator: login.Coordinator, PolicyID: c.PasswordCompromise.PolicyID, Cascade: cascade})
	if err != nil {
		return nil, err
	}
	return &passwordCompromiseState{native: native}, nil
}

// PasswordCompromiseService borrows only the selected native owner within
// the graph's initialization, tenant and shutdown bounds.
type PasswordCompromiseService struct{ state *storeState }

// Format redacts the borrowed graph.
func (*PasswordCompromiseService) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("reference.PasswordCompromiseService(redacted)"))
}

// PasswordCompromise returns the selected native owner without IO.
func (f FeatureSet) PasswordCompromise() (*PasswordCompromiseService, error) {
	s := f.state
	if s == nil {
		return nil, identity.InvalidInputError{Field: "reference_password_compromise"}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.features == nil || !s.features.composed || s.features.passwordCompromise == nil {
		return nil, identity.UnavailableError{}
	}
	return &PasswordCompromiseService{state: s}, nil
}

func (f *PasswordCompromiseService) enter(ctx context.Context, tenant identity.TenantID) (context.Context, *passwordpg.PasswordCompromiseService, func(), error) {
	if f == nil || f.state == nil {
		return nil, nil, nil, identity.InvalidInputError{Field: "reference_password_compromise"}
	}
	w, done, err := (composedPasswordReset{state: f.state}).enter(ctx, tenant)
	if err != nil {
		return nil, nil, nil, err
	}
	owner := f.state.features.passwordCompromise
	if owner == nil || owner.native == nil {
		done()
		return nil, nil, nil, identity.UnavailableError{}
	}
	return w, owner.native, done, nil
}

// MarkCompromised runs the native compromise for one user's password.
func (f *PasswordCompromiseService) MarkCompromised(ctx context.Context, r passwordpg.PasswordCompromiseRequest) (passwordpg.PasswordCompromiseResult, error) {
	w, owner, done, err := f.enter(ctx, r.TenantID)
	if err != nil {
		return passwordpg.PasswordCompromiseResult{}, err
	}
	defer done()
	return owner.MarkCompromised(w, r)
}

// Recover reports a compromise command's original outcome; it never
// re-executes.
func (f *PasswordCompromiseService) Recover(ctx context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext) (passwordpg.PasswordCompromiseResult, error) {
	w, owner, done, err := f.enter(ctx, q.TenantID)
	if err != nil {
		return passwordpg.PasswordCompromiseResult{}, err
	}
	defer done()
	return owner.Recover(w, q, caller)
}

// credentialCompromiseSelected reports whether a selected owner can record a
// kernel credential compromise: password compromise, or passkey signin, whose
// WebAuthn clone verdict marks the passkey compromised.
func (s StoreSet) credentialCompromiseSelected() bool {
	f := s.state.features
	return f != nil && (f.passwordCompromise != nil || f.passkey != nil && f.passkey.signin != nil)
}

// credentialCompromiseMigrationCatalog selects the kernel's retained compromise
// evidence as an independent forward ledger. The table holds password and
// passkey compromises alike, so both selections share this one
// identity_credential_compromise namespace and never install the step twice.
func (s StoreSet) credentialCompromiseMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	if !s.credentialCompromiseSelected() {
		return catalog, nil
	}
	if ctx == nil || len(catalog) == 0 {
		return nil, identity.InvalidInputError{Field: "reference_credential_compromise_migrations"}
	}
	history, err := (kernel.CredentialCompromiseMigrationSource{Base: fixedMigrationSource(catalog[0].history), Version: 10000}).Load(ctx)
	if err != nil {
		return nil, err
	}
	step := history[len(history)-1]
	catalog = append(catalog, migrationHistory{namespace: "identity_credential_compromise", history: []migrations.Migration{step}, owners: map[migrations.Version]ModuleID{step.Version(): "identity/postgres"}, guards: []migrationGuard{{version: 10000, schema: "identity", tables: []string{"credential_compromises"}}}})
	if s.state.features.passwordCompromise == nil {
		return catalog, nil
	}
	return passwordCompromiseCascadeCatalog(ctx, catalog)
}

// passwordCompromiseCascadeCatalog selects the complete native cascade
// storage prefix, with the same ledgers and versions the administrative MFA
// reset selects, then the password compromise cascade scope after it. The
// prefix only widens stored-row checks; it selects no phone or factor owner.
// Selecting it always keeps the cascade's bytes stable, and keeps factor
// reset and phone storage ahead of it, since those cannot follow it.
func passwordCompromiseCascadeCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	if slices.ContainsFunc(catalog, func(h migrationHistory) bool { return h.namespace == passwordCompromiseCascadeHistory }) {
		return catalog, nil
	}
	catalog, err := emailRemovalMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	prefix := func() []migrations.Migration {
		base := slices.Clone(catalog[0].history)
		for _, h := range catalog {
			switch h.namespace {
			case "identity_identifier_removal", "identity_phone_removal_kernel", "identity_phone_change_kernel", adminMFAResetKernelHistory:
				base = append(base, h.history...)
			}
		}
		slices.SortFunc(base, func(a, b migrations.Migration) int { return cmp.Compare(a.Version(), b.Version()) })
		return base
	}
	base := prefix()
	if !slices.ContainsFunc(base, func(step migrations.Migration) bool { return step.Name() == "identity_phone_removal_cascade" }) {
		steps, err := (kernel.PhoneRemovalCascadeMigrationSource{Base: fixedMigrationSource(base), Version: 1900}).Load(ctx)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, migrationHistory{namespace: "identity_phone_removal_kernel", history: []migrations.Migration{steps[len(steps)-1]}, owners: map[migrations.Version]ModuleID{1900: "identity/postgres"}, guards: []migrationGuard{{version: 1900, schema: "identity", constraints: []string{"status_cascades.identity_cascade_scope"}, constraintValue: "identity.phone.remove"}}})
		base = prefix()
	}
	if !slices.ContainsFunc(base, func(step migrations.Migration) bool { return step.Name() == "identity_phone_change_cascade" }) {
		steps, err := (kernel.PhoneChangeCascadeMigrationSource{Base: fixedMigrationSource(base), Version: 1901}).Load(ctx)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, migrationHistory{namespace: "identity_phone_change_kernel", history: []migrations.Migration{steps[len(steps)-1]}, owners: map[migrations.Version]ModuleID{1901: "identity/postgres"}, guards: []migrationGuard{{version: 1901, schema: "identity", constraints: []string{"status_cascades.identity_cascade_scope"}, constraintValue: "identity.phone.update"}}})
		base = prefix()
	}
	if !slices.ContainsFunc(catalog, func(h migrationHistory) bool { return h.namespace == adminMFAResetKernelHistory }) {
		history, err := (kernel.FactorResetCascadeMigrationSource{Base: fixedMigrationSource(base), Version: 5400, ValidationVersion: 5401}).Load(ctx)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, migrationHistory{namespace: adminMFAResetKernelHistory, history: history[len(base):], owners: map[migrations.Version]ModuleID{5400: "identity/postgres", 5401: "identity/postgres"},
			guards: []migrationGuard{{version: 5400, schema: "identity", constraints: []string{"status_cascades.identity_cascade_scope"}, constraintValue: "lifecycle.cascade.factor_reset"}}})
		base = prefix()
	}
	history, err := (kernel.PasswordCompromiseCascadeMigrationSource{Base: fixedMigrationSource(base), Version: 5500, ValidationVersion: 5501}).Load(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, migrationHistory{namespace: passwordCompromiseCascadeHistory, history: history[len(base):], owners: map[migrations.Version]ModuleID{5500: "identity/postgres", 5501: "identity/postgres"},
		guards: []migrationGuard{{version: 5500, schema: "identity", constraints: []string{"status_cascades.identity_cascade_scope"}, constraintValue: "lifecycle.cascade.password_compromise"}}}), nil
}

const passwordCompromiseCascadeHistory = "identity_password_compromise_cascade"

func (s StoreSet) requireCredentialCompromiseMigrations(ctx context.Context) error {
	catalog, err := s.migrationCatalog(ctx)
	if err != nil {
		return err
	}
	// The evidence ledger serves password and passkey compromise alike; a
	// password compromise also starts its cascade, whose ledger it requires.
	required := 1
	if s.state.features.passwordCompromise != nil {
		required = 2
	}
	var selected []migrationHistory
	for _, history := range catalog {
		if history.namespace == "identity_credential_compromise" || required == 2 && history.namespace == passwordCompromiseCascadeHistory {
			selected = append(selected, history)
		}
	}
	if len(selected) != required {
		return identity.UnavailableError{}
	}
	present, err := readinessSchemaPresent(ctx, s.state, selected)
	if err != nil {
		return err
	}
	if !present {
		return identity.UnavailableError{}
	}
	return ctx.Err()
}
