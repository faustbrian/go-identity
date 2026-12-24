package reference

import (
	"context"
	"fmt"
	"io"
	"sync"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

// OrganizationDeletionConfiguration selects native organization deletion up
// to deletion-pending. It requires Lifecycle. Primary must select
// identity.organization.delete with the lifecycle audience, bearer transport
// and no CSRF keys. Profile is the immutable deletion consumer manifest. Hold
// selects the membership-free, tenant-bound privacy administrator that alone
// initializes, places and releases a legal hold; it adds no HTTP route.
// CascadeKey is the nonzero deployment secret the plan route derives cascade
// IDs with; keep it stable. Closure selects the deployment reconciler that
// records consumer acknowledgements and closes admitted deletions; it adds no
// HTTP route.
type OrganizationDeletionConfiguration struct {
	Primary    passwordpg.ActionPrimaryConfig
	Profile    organization.DeletionPreparationConfig
	Hold       organization.OrganizationHoldConfig
	CascadeKey [32]byte
	Closure    OrganizationDeletionClosureConfiguration
}

// OrganizationDeletionClosureConfiguration selects the deployment service
// account that closes admitted deletions. Authorization must allow exactly
// that account organization.deletion.close on the organization resource. The
// closure reads the deletion's own consumer manifest, Profile.
type OrganizationDeletionClosureConfiguration struct {
	ActorID       identity.ActorID
	Authorization authorization.Service
}

// Format redacts retained primary configuration and keys.
func (OrganizationDeletionConfiguration) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.OrganizationDeletionConfiguration(redacted)")
}

// MarshalJSON rejects export of deployment custody.
func (OrganizationDeletionConfiguration) MarshalJSON() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}

// MarshalText rejects implicit export of deployment custody.
func (OrganizationDeletionConfiguration) MarshalText() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}

// organizationDeletionState owns the native deletion and legal-hold services.
// The plan service checks its guarded index at construction, so it is built
// on first use, after migration, and kept only once construction succeeds.
type organizationDeletionState struct {
	operations *organizationpg.OperationService
	config     organizationpg.DeletionPlanConfig
	holds      *organizationpg.OrganizationHoldService
	closure    *organizationpg.DeletionClosureService
	cascadeKey [32]byte
	mu         sync.Mutex
	plans      *organizationpg.DeletionPlanService
}

func composeOrganizationDeletion(n OrganizationConfiguration, proofs *passwordVerificationState, operations *organizationpg.OperationService) (*organizationDeletionState, error) {
	d := n.Deletion
	primary := d.Primary
	if n.Lifecycle == nil || d.CascadeKey == ([32]byte{}) || proofs == nil || proofs.native == nil || primary.Action != string(organization.Delete) || primary.Audience != n.Core.Lifecycle.ProofAudience || primary.Transport != session.CredentialBearer || len(primary.CSRFKeys) != 0 {
		return nil, identity.InvalidInputError{Field: "reference_organization_deletion"}
	}
	source, err := passwordpg.NewActionPrimarySource(proofs.native, primary)
	if err != nil {
		return nil, identity.InvalidInputError{Field: "reference_organization_deletion_primary"}
	}
	config := organizationpg.DeletionPlanConfig{Profile: d.Profile, Primary: source}
	// Every check that needs no database runs now, so misconfiguration fails
	// startup instead of every request.
	if d.Profile.ProofAudience != n.Core.Lifecycle.ProofAudience || organizationpg.ValidateDeletionPlanConfig(operations, config) != nil {
		return nil, identity.InvalidInputError{Field: "reference_organization_deletion_profile"}
	}
	holds, err := organizationpg.NewOrganizationHoldService(operations, d.Hold)
	if err != nil {
		return nil, identity.InvalidInputError{Field: "reference_organization_legal_hold"}
	}
	closure, err := organizationpg.NewDeletionClosureService(operations, organizationpg.DeletionClosureConfig{ActorID: d.Closure.ActorID, Authorization: d.Closure.Authorization, Profile: d.Profile})
	if err != nil {
		return nil, identity.InvalidInputError{Field: "reference_organization_deletion_closure"}
	}
	return &organizationDeletionState{operations: operations, config: config, holds: holds, closure: closure, cascadeKey: d.CascadeKey}, nil
}

func (s *organizationDeletionState) service(ctx context.Context) (*organizationpg.DeletionPlanService, error) {
	s.mu.Lock()
	plans := s.plans
	s.mu.Unlock()
	if plans != nil {
		return plans, nil
	}
	// The readiness query runs outside the lock. Configuration was validated
	// at startup, so any failure here is the database not being ready.
	built, err := organizationpg.NewDeletionPlanService(ctx, s.operations, s.config)
	if err != nil {
		return nil, organization.ErrUnavailable
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.plans == nil {
		s.plans = built
	}
	return s.plans, nil
}

// RetainDeletionPlan implements organizationhttp.DeletionPlanner.
func (s *organizationDeletionState) RetainDeletionPlan(ctx context.Context, r organizationhttp.DeletionPlanOperationRequest) (organization.DeletionPlan, error) {
	plans, err := s.service(ctx)
	if err != nil {
		return organization.DeletionPlan{}, err
	}
	custody, err := plans.Retain(ctx, organizationpg.DeletionPlanRequest{Authentication: r.Authentication, IdempotencyKey: r.IdempotencyKey, Key: r.Key, OrganizationVersion: r.OrganizationVersion, CorrelationID: r.CorrelationID, Proof: r.Proof})
	if err != nil {
		return organization.DeletionPlan{}, err
	}
	_, plan, err := custody.Original()
	return plan, err
}

// Delete implements organizationhttp.Deleter.
func (s *organizationDeletionState) Delete(ctx context.Context, r organizationhttp.DeletionOperationRequest, network string) (organization.StoreResult, *organization.LifecycleCascadeResult, error) {
	plans, err := s.service(ctx)
	if err != nil {
		return organization.StoreResult{}, nil, err
	}
	result, err := plans.Admit(ctx, organizationpg.DeletionAdmissionRequest{Authentication: r.Authentication, IdempotencyKey: r.IdempotencyKey, OrganizationID: r.OrganizationID, OrganizationVersion: r.OrganizationVersion, PlanDigest: r.PlanDigest, Proof: r.Proof, Reason: r.Reason, CorrelationID: r.CorrelationID}, network)
	return result.StoreResult, result.Cascade, err
}

// OrganizationLegalHolds returns the native legal-hold owner selected by
// OrganizationConfiguration.Deletion. It performs no IO. Holds are
// administered in Go only; no HTTP route places, releases or initializes them.
func (f FeatureSet) OrganizationLegalHolds() (*organizationpg.OrganizationHoldService, error) {
	if err := organizationSelected(f.state, false); err != nil {
		return nil, err
	}
	if f.state.features.organization.deletion == nil {
		return nil, identity.InvalidInputError{Field: "reference_organization_deletion"}
	}
	return f.state.features.organization.deletion.holds, nil
}

// OrganizationDeletionClosure returns the native deletion reconciler selected
// by OrganizationConfiguration.Deletion. It performs no IO. Closure runs in Go
// or a worker only; no HTTP route acknowledges or closes a deletion.
func (f FeatureSet) OrganizationDeletionClosure() (*organizationpg.DeletionClosureService, error) {
	if err := organizationSelected(f.state, false); err != nil {
		return nil, err
	}
	if f.state.features.organization.deletion == nil {
		return nil, identity.InvalidInputError{Field: "reference_organization_deletion"}
	}
	return f.state.features.organization.deletion.closure, nil
}

// deletionPorts keeps an unselected deletion owner a nil interface, so the
// HTTP feature refuses a route without its native owner.
func deletionPorts(s *organizationDeletionState) interface {
	organizationhttp.DeletionPlanner
	organizationhttp.Deleter
} {
	if s == nil {
		return nil
	}
	return s
}

func deletionCascadeKey(s *organizationDeletionState) [32]byte {
	if s == nil {
		return [32]byte{}
	}
	return s.cascadeKey
}
