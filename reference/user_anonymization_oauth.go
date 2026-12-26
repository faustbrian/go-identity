package reference

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
	oauthpg "github.com/faustbrian/go-identity/oauth/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// UserAnonymizationOAuthConfig selects the independent signed evidence keys
// owned by identity/oauth. The owner application is always composed with the
// worker; Complete never records it, ApplyToOwner does. The store copies the key map; retain historical
// keys while their original acknowledgements need to remain readable.
type UserAnonymizationOAuthConfig struct {
	CurrentKeyVersion uint32
	RetainedKeys      map[uint32]identity.LifecycleAcknowledgementEvidenceKey
}

// UserAnonymizationOAuthWorker borrows the initialized primary graph. It
// owns no background work and does not settle the account.
type UserAnonymizationOAuthWorker struct{ service UserAnonymizationService }

// UserAnonymizationOAuth returns the explicitly selected Go worker. It cannot
// run until the graph's startup has succeeded.
func (f FeatureSet) UserAnonymizationOAuth() (*UserAnonymizationOAuthWorker, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	s := f.state.features
	if f.state.closed || s == nil || !s.composed || s.userAnonymization == nil || s.userAnonymization.oauth == nil {
		return nil, identity.UnavailableError{}
	}
	return &UserAnonymizationOAuthWorker{service: UserAnonymizationService(f)}, nil
}

// Complete erases the user's OAuth custody for the original scope from
// trusted dispatch and commits the sole signed acknowledgement with it. A
// hold erases and records nothing unless the acknowledgement already exists.
func (w *UserAnonymizationOAuthWorker) Complete(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (oauthpg.UserAnonymizationResult, error) {
	call, done, native, err := w.enter(ctx, scope.TenantID)
	if err != nil {
		return oauthpg.UserAnonymizationResult{}, err
	}
	defer done()
	return native.Complete(call, scope)
}

// AcknowledgementStatus authenticates the original acknowledgement for the
// exact trusted scope, without erasing or signing again.
func (w *UserAnonymizationOAuthWorker) AcknowledgementStatus(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (oauthpg.UserAnonymizationResult, error) {
	call, done, native, err := w.enter(ctx, scope.TenantID)
	if err != nil {
		return oauthpg.UserAnonymizationResult{}, err
	}
	defer done()
	return native.Status(call, scope)
}

// ApplyToOwner records the original signed acknowledgement for this exact
// scope with the identity owner. It neither erases more nor finalizes the
// account.
func (w *UserAnonymizationOAuthWorker) ApplyToOwner(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (kernel.AppliedUserAnonymizeOAuth, error) {
	call, done, application, err := w.enterApplication(ctx, scope.TenantID)
	if err != nil {
		return kernel.AppliedUserAnonymizeOAuth{}, err
	}
	defer done()
	return userAnonymizationOwnerApplication(application.Apply(call, scope))
}

// ApplicationStatus reads the retained owner record without reapplying it.
func (w *UserAnonymizationOAuthWorker) ApplicationStatus(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (kernel.AppliedUserAnonymizeOAuth, error) {
	call, done, application, err := w.enterApplication(ctx, scope.TenantID)
	if err != nil {
		return kernel.AppliedUserAnonymizeOAuth{}, err
	}
	defer done()
	return userAnonymizationOwnerApplication(application.Status(call, scope))
}

func (w *UserAnonymizationOAuthWorker) enterApplication(ctx context.Context, tenant identity.TenantID) (context.Context, func(), *kernel.UserAnonymizeOAuthApplication, error) {
	if w == nil {
		return nil, nil, nil, identity.UnavailableError{}
	}
	call, done, state, err := w.service.enter(ctx, tenant)
	if err != nil {
		return nil, nil, nil, err
	}
	if state.oauthApplication == nil {
		done()
		return nil, nil, nil, identity.UnavailableError{}
	}
	return call, done, state.oauthApplication, nil
}

func (w *UserAnonymizationOAuthWorker) enter(ctx context.Context, tenant identity.TenantID) (context.Context, func(), *oauthpg.UserAnonymization, error) {
	if w == nil {
		return nil, nil, nil, identity.UnavailableError{}
	}
	call, done, state, err := w.service.enter(ctx, tenant)
	if err != nil {
		return nil, nil, nil, err
	}
	if state.oauth == nil {
		done()
		return nil, nil, nil, identity.UnavailableError{}
	}
	return call, done, state.oauth, nil
}

func composeUserAnonymizationOAuth(c StoreConfiguration, d ReferenceDependencies, maximum time.Duration) (string, *oauthpg.UserAnonymization, *kernel.UserAnonymizeOAuthApplication, error) {
	n := c.UserAnonymization
	keys := n.OAuth
	if keys == nil {
		return "", nil, nil, nil
	}
	schema := c.SocialOAuth.Schema
	native, err := oauthpg.NewUserAnonymization(d.PostgreSQL, oauthpg.UserAnonymizationConfig{
		Schema: schema, ConsumerContract: n.ConsumerContracts["identity/oauth"], RetentionPolicyVersion: n.RetentionPolicyVersion,
		CurrentKeyVersion: keys.CurrentKeyVersion, RetainedKeys: keys.RetainedKeys, MaximumDuration: min(maximum, time.Minute),
	})
	if err != nil {
		return "", nil, nil, err
	}
	application, err := kernel.NewUserAnonymizeOAuthApplication(d.PostgreSQL, kernel.UserAnonymizeOAuthApplicationConfig{
		ConsumerContract: n.ConsumerContracts["identity/oauth"], RetentionPolicyVersion: n.RetentionPolicyVersion,
		MaximumDuration: maximum, Completion: native,
	})
	if err != nil {
		return "", nil, nil, err
	}
	return schema, native, application, nil
}
