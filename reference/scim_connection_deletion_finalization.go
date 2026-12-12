package reference

import (
	"context"
	"fmt"
	"io"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	scimpg "github.com/faustbrian/go-scim/postgres"
)

const scimConnectionDeletionFinalizationField = "reference_scim_connection_deletion_finalization"

// SCIMConnectionDeletionFinalizationConfiguration selects only the trusted
// native finalization owner. Native supplies the existing managed connection
// authority and retained credential/profile configuration, independently of
// any HTTP route. All four consumer histories must be retained, independently
// keyed, and identical to their corresponding checkpoint producers.
//
// Privacy authorizes exact native privacy-administrator hold decisions;
// MaterialDisposition is the independent exact-material retention policy,
// never a substitute for managed administration. Advance the same kernel actor
// authorization version when either effective permission changes. Selection
// neither invokes material disposal nor creates another approval authority.
//
// Install all selected native finalization, material inventory, provenance,
// retirement and cutover prerequisites before use. This boundary consumes
// separately completed native SSO, organization, audit, Bulk and material
// checkpoints; it does not produce those checkpoints or erase their inputs.
type SCIMConnectionDeletionFinalizationConfiguration struct {
	Native                     ManagedSCIMConnectionConfiguration
	Privacy                    authorization.Service
	MaterialDisposition        authorization.Service
	SCIMCurrentVersion         uint32
	SCIMKeys                   map[uint32]identity.LifecycleAcknowledgementEvidenceKey
	OrganizationCurrentVersion uint32
	OrganizationKeys           map[uint32]identity.LifecycleAcknowledgementEvidenceKey
	SSOKeys                    map[uint32]identity.LifecycleAcknowledgementEvidenceKey
	AuditCurrentVersion        uint32
	AuditKeys                  map[uint32]identity.LifecycleAcknowledgementEvidenceKey
}

func (SCIMConnectionDeletionFinalizationConfiguration) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "reference.SCIMConnectionDeletionFinalizationConfiguration(redacted)")
}

func (SCIMConnectionDeletionFinalizationConfiguration) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: scimConnectionDeletionFinalizationField}
}

func (c SCIMConnectionDeletionFinalizationConfiguration) MarshalText() ([]byte, error) {
	return c.MarshalJSON()
}

type scimConnectionDeletionFinalizationState struct {
	native *scimpg.ManagedConnectionService
}

func composeSCIMConnectionDeletionFinalization(c StoreConfiguration, d ReferenceDependencies, sessions *sessionState, org *organizationState) (*scimConnectionDeletionFinalizationState, error) {
	n := c.SCIMConnectionDeletionFinalization
	if n == nil {
		return nil, nil
	}
	native, err := composeManagedSCIMConnection(c, d, sessions, org, n.Native)
	if err != nil {
		return nil, err
	}
	native, err = native.WithConnectionDeletionSCIMAcknowledgements(n.SCIMCurrentVersion, n.SCIMKeys)
	if err != nil {
		return nil, err
	}
	native, err = native.WithConnectionDeletionSSOAcknowledgements(n.SSOKeys)
	if err != nil {
		return nil, err
	}
	native, err = native.WithConnectionDeletionOrganizationAcknowledgements(n.OrganizationCurrentVersion, n.OrganizationKeys)
	if err != nil {
		return nil, err
	}
	native, err = native.WithConnectionDeletionAuditAcknowledgements(n.AuditCurrentVersion, n.AuditKeys)
	if err != nil {
		return nil, err
	}
	native, err = native.WithConnectionDeletionHoldDecisions(n.Privacy)
	if err != nil {
		return nil, err
	}
	native, err = native.WithUnstartedStandalonePatchPreparationRetirement()
	if err != nil {
		return nil, err
	}
	native, err = native.WithConnectionDeletionStandalonePreparationDisposition(n.MaterialDisposition)
	if err != nil {
		return nil, err
	}
	native, err = native.WithConnectionDeletionSettlement()
	if err != nil {
		return nil, err
	}
	return &scimConnectionDeletionFinalizationState{native: native}, nil
}

// SCIMConnectionDeletionFinalizationService borrows the initialized Reference
// graph and its shutdown lifetime. Independent calls are concurrent-safe.
// Operations preserve the caller's native authentication, original scope and
// idempotency key, including native UnknownCommit recovery semantics.
type SCIMConnectionDeletionFinalizationService struct{ state *storeState }

func (SCIMConnectionDeletionFinalizationService) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "reference.SCIMConnectionDeletionFinalizationService(redacted)")
}

func (SCIMConnectionDeletionFinalizationService) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: scimConnectionDeletionFinalizationField}
}

func (s SCIMConnectionDeletionFinalizationService) MarshalText() ([]byte, error) {
	return s.MarshalJSON()
}

// SCIMConnectionDeletionFinalization returns the explicitly selected typed
// owner without performing IO, starting a dispatcher or enabling HTTP.
func (f FeatureSet) SCIMConnectionDeletionFinalization() (*SCIMConnectionDeletionFinalizationService, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	if f.state.closed || f.state.features == nil || !f.state.features.composed ||
		f.state.features.scimConnectionDeletionFinalization == nil {
		return nil, identity.UnavailableError{}
	}
	return &SCIMConnectionDeletionFinalizationService{state: f.state}, nil
}

func (s *SCIMConnectionDeletionFinalizationService) enter(ctx context.Context, auth organization.Authentication, tenant identity.TenantID) (context.Context, func(), *scimpg.ManagedConnectionService, error) {
	if s == nil || s.state == nil {
		return nil, nil, nil, identity.UnavailableError{}
	}
	bounded, done, err := s.state.enterFeature(ctx, true)
	if err != nil {
		return nil, nil, nil, err
	}
	selected := s.state.features.scimConnectionDeletionFinalization
	if selected == nil || selected.native == nil || s.state.tenants[string(tenant)] == nil {
		done()
		return nil, nil, nil, identity.UnavailableError{}
	}
	if auth.TenantID != tenant {
		done()
		return nil, nil, nil, identity.ForbiddenError{}
	}
	return bounded, done, selected.native, nil
}

// ObserveConnectionDeletionMaterialReady performs a read-only native readiness
// observation, not an acknowledgement or mutation admission. Native current
// org:scim-read authorization for the exact connection is checked before and
// after observation because the native observer requires an already-authorized
// trusted dispatcher. A later mutation independently rechecks all native fences.
func (s *SCIMConnectionDeletionFinalizationService) ObserveConnectionDeletionMaterialReady(ctx context.Context, auth organization.Authentication, scope scimpg.ConnectionDeletionStandalonePreparationInventoryScope) (bool, error) {
	work, done, native, err := s.enter(ctx, auth, scope.Inventory.Connection.TenantID)
	if err != nil {
		return false, err
	}
	defer done()
	request := scimpg.ConnectionGetRequest{Authentication: auth, ConnectionID: scope.Inventory.Connection.ProviderConnectionID}
	connection, err := native.ConnectionGet(work, request)
	if err != nil {
		return false, err
	}
	if connection.Scope() != scope.Inventory.Connection {
		return false, identity.ForbiddenError{}
	}
	ready, err := native.ObserveConnectionDeletionMaterialReady(work, scope)
	if err != nil {
		return false, err
	}
	connection, err = native.ConnectionGet(work, request)
	if err != nil {
		return false, err
	}
	if connection.Scope() != scope.Inventory.Connection {
		return false, identity.ForbiddenError{}
	}
	return ready, nil
}

// RecordConnectionDeletionHold records an explicit native privacy decision.
// It neither disposes material nor acknowledges or settles the deletion.
func (s *SCIMConnectionDeletionFinalizationService) RecordConnectionDeletionHold(ctx context.Context, auth organization.Authentication, request scimpg.ConnectionDeletionHoldRequest, key identity.IdempotencyKey) (scimpg.ConnectionDeletionHoldResult, error) {
	work, done, native, err := s.enter(ctx, auth, request.Scope.Connection.TenantID)
	if err != nil {
		return scimpg.ConnectionDeletionHoldResult{}, err
	}
	defer done()
	return native.RecordConnectionDeletionHold(work, auth, request, key)
}

// AcknowledgeConnectionDeletionSCIM preserves the native signed local material
// checkpoint. No detached readiness result is accepted as mutation authority.
// Retry uncertain outcomes with the exact original scope, key and session.
func (s *SCIMConnectionDeletionFinalizationService) AcknowledgeConnectionDeletionSCIM(ctx context.Context, auth organization.Authentication, scope scimpg.ConnectionDeletionStandalonePreparationInventoryScope, key identity.IdempotencyKey) (scimpg.ConnectionDeletionSCIMAcknowledgement, error) {
	work, done, native, err := s.enter(ctx, auth, scope.Inventory.Connection.TenantID)
	if err != nil {
		return scimpg.ConnectionDeletionSCIMAcknowledgement{}, err
	}
	defer done()
	return native.AcknowledgeConnectionDeletionSCIM(work, auth, scope, key)
}

// SettleConnectionDeletion returns native terminal custody only after the
// native owner authenticates all four retained consumer checkpoints and actual
// material readiness. It never erases identities or synthesizes acceptance.
// Retry uncertain outcomes with the exact original scope, key and session.
func (s *SCIMConnectionDeletionFinalizationService) SettleConnectionDeletion(ctx context.Context, auth organization.Authentication, scope scimpg.ConnectionDeletionStandalonePreparationInventoryScope, key identity.IdempotencyKey) (scimpg.ConnectionDeletionSettlementResult, error) {
	work, done, native, err := s.enter(ctx, auth, scope.Inventory.Connection.TenantID)
	if err != nil {
		return scimpg.ConnectionDeletionSettlementResult{}, err
	}
	defer done()
	return native.SettleConnectionDeletion(work, auth, scope, key)
}
