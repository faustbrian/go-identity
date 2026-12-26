package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	impersonationpg "github.com/faustbrian/go-identity/impersonation/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

const userAnonymizationImpersonationNamespace = "identity_impersonation_user_anonymization"

// UserAnonymizationImpersonationReasonConfig selects the independent signed
// evidence keys owned by identity/impersonation. The store copies the key map;
// retain historical keys while their original checkpoints must stay readable.
type UserAnonymizationImpersonationReasonConfig struct {
	CurrentKeyVersion uint32
	RetainedKeys      map[uint32]identity.LifecycleAcknowledgementEvidenceKey
	// EnableOwnerApplication selects separate recording of the original native
	// receipt. Contribute never records it implicitly.
	EnableOwnerApplication bool
}

// UserAnonymizationImpersonationReasonWorker borrows the initialized primary
// graph. It owns no background work and does not settle the account. A grant
// naming the user that is still live keeps the consumer pending, so the
// deployment must call Resume on a bounded schedule, at least once per
// impersonation.ApprovalLifetime, until every selected cascade completes.
type UserAnonymizationImpersonationReasonWorker struct{ service UserAnonymizationService }

// UserAnonymizationImpersonationReasons returns the explicitly selected Go
// worker. It cannot run until the graph's startup has succeeded.
func (f FeatureSet) UserAnonymizationImpersonationReasons() (*UserAnonymizationImpersonationReasonWorker, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	s := f.state.features
	if f.state.closed || s == nil || !s.composed || s.userAnonymization == nil || s.userAnonymization.impersonationReasons == nil {
		return nil, identity.UnavailableError{}
	}
	return &UserAnonymizationImpersonationReasonWorker{service: UserAnonymizationService(f)}, nil
}

// Contribute erases a bounded batch of terminal grant reasons for the original
// scope from trusted dispatch. Native storage checks current holds and commits
// its sole signed acknowledgement with the final erasure.
func (w *UserAnonymizationImpersonationReasonWorker) Contribute(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, limit int) (impersonationpg.ReasonAnonymizationResult, error) {
	call, done, native, err := w.enter(ctx, scope.TenantID)
	if err != nil {
		return impersonationpg.ReasonAnonymizationResult{}, err
	}
	defer done()
	return native.Contribute(call, scope, limit)
}

// Resume is the scheduled pass: it contributes for at most limit pending
// cascades of tenant that select identity/impersonation, after the cursor
// (the zero scope or one of tenant), erasing at most batch grants each. It
// continues past a failed scope and joins the failures. Restart from the zero
// cursor each pass, for every tenant.
func (w *UserAnonymizationImpersonationReasonWorker) Resume(ctx context.Context, tenant identity.TenantID, after kernel.UserAnonymizeCascadeScope, limit, batch int) (impersonationpg.UserAnonymizeReasonPage, error) {
	call, done, native, err := w.enter(ctx, tenant)
	if err != nil {
		return impersonationpg.UserAnonymizeReasonPage{}, err
	}
	defer done()
	return native.Resume(call, tenant, after, limit, batch)
}

// AcknowledgementStatus authenticates the original durable acknowledgement
// for the exact trusted scope, without repeating cleanup or signing.
func (w *UserAnonymizationImpersonationReasonWorker) AcknowledgementStatus(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	call, done, native, err := w.enter(ctx, scope.TenantID)
	if err != nil {
		return identity.LifecycleAcknowledgementV1{}, err
	}
	defer done()
	return native.Status(call, scope)
}

// ApplyToOwner records the original signed receipt for this exact scope.
func (w *UserAnonymizationImpersonationReasonWorker) ApplyToOwner(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (kernel.AppliedUserAnonymizeImpersonation, error) {
	call, done, application, err := w.enterApplication(ctx, scope.TenantID)
	if err != nil {
		return kernel.AppliedUserAnonymizeImpersonation{}, err
	}
	defer done()
	return userAnonymizationOwnerApplication(application.Apply(call, scope))
}

// ApplicationStatus reads the retained owner record without reapplying it.
func (w *UserAnonymizationImpersonationReasonWorker) ApplicationStatus(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (kernel.AppliedUserAnonymizeImpersonation, error) {
	call, done, application, err := w.enterApplication(ctx, scope.TenantID)
	if err != nil {
		return kernel.AppliedUserAnonymizeImpersonation{}, err
	}
	defer done()
	return userAnonymizationOwnerApplication(application.Status(call, scope))
}

func (w *UserAnonymizationImpersonationReasonWorker) enterApplication(ctx context.Context, tenant identity.TenantID) (context.Context, func(), *kernel.UserAnonymizeImpersonationApplication, error) {
	if w == nil {
		return nil, nil, nil, identity.UnavailableError{}
	}
	call, done, state, err := w.service.enter(ctx, tenant)
	if err != nil {
		return nil, nil, nil, err
	}
	if state.impersonationApplication == nil {
		done()
		return nil, nil, nil, identity.UnavailableError{}
	}
	return call, done, state.impersonationApplication, nil
}

func (w *UserAnonymizationImpersonationReasonWorker) enter(ctx context.Context, tenant identity.TenantID) (context.Context, func(), *impersonationpg.UserAnonymizeReasonContributor, error) {
	if w == nil {
		return nil, nil, nil, identity.UnavailableError{}
	}
	call, done, state, err := w.service.enter(ctx, tenant)
	if err != nil {
		return nil, nil, nil, err
	}
	if state.impersonationReasons == nil {
		done()
		return nil, nil, nil, identity.UnavailableError{}
	}
	return call, done, state.impersonationReasons, nil
}

func (s StoreSet) userAnonymizationImpersonationMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	if s.state.features.userAnonymization.impersonationReasons == nil {
		return catalog, nil
	}
	const owner ModuleID = "identity/impersonation/postgres"
	steps, err := (impersonationpg.UserAnonymizeReasonMigrationSource{Version: 1}).Load(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, migrationHistory{
		namespace: userAnonymizationImpersonationNamespace, history: steps,
		owners: map[migrations.Version]ModuleID{1: owner},
		guards: []migrationGuard{{version: 1, schema: "identity_impersonation", tables: []string{"user_anonymize_reasons", "reason_anonymizations"},
			functions: []string{"keep_user_anonymize_reason"}}},
	}), nil
}
