package reference

import (
	"context"
	"fmt"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-scim"
	scimorganization "github.com/faustbrian/go-scim/organization"
	scimpg "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// DirectoryMixedConfiguration selects native User membership and successor
// histories for the existing Group source. Leave Apply nil while installing
// the schema. Selecting mixed execution exposes no HTTP route or permission
// reader; configure GroupSource.Roles independently if needed.
type DirectoryMixedConfiguration struct {
	Apply *DirectoryMixedApplyConfiguration
	// RetainPendingInputHistory keeps the installed native custody history
	// without permitting ID-only resume on an unselected worker.
	RetainPendingInputHistory bool
	// RetainSourcePassHistory installs or retains the native frontier and
	// SCIM epoch before or after selecting the runtime. It does not enable
	// source-pass Starts or allow any worker to execute them.
	RetainSourcePassHistory bool
	// SourcePassGroupWithdrawalSchema installs or retains the native
	// ordinary-Group withdrawal history. It does not select execution.
	SourcePassGroupWithdrawalSchema DirectorySourcePassGroupWithdrawalSchema
}

// DirectorySourcePassGroupWithdrawalSchema selects a forward schema phase.
type DirectorySourcePassGroupWithdrawalSchema uint8

const (
	// DirectorySourcePassGroupWithdrawalExpand installs the native CHECK
	// replacement. The preparation graph cannot initialize for serving.
	DirectorySourcePassGroupWithdrawalExpand DirectorySourcePassGroupWithdrawalSchema = iota + 1
	// DirectorySourcePassGroupWithdrawalValidate checks the committed expansion
	// before enabling explicitly selected retained ordinary-Group withdrawals.
	DirectorySourcePassGroupWithdrawalValidate
)

// DirectoryMixedApplyConfiguration freezes explicit User and at least one
// Group or role mapping at the same source and version. Mixed generation
// authorization and original-child admission/recovery are separate policies.
// Membership limits apply to new grants. Role mapping requires GroupSource.Roles.
type DirectoryMixedApplyConfiguration struct {
	Users              scimorganization.DirectoryUserMappingConfig
	Groups             *scimorganization.DirectoryMappingConfig
	Roles              *scimorganization.DirectoryRoleMappingConfig
	Authorization      authorization.Service
	ApplyAuthorization ssopg.DirectorySyncGroupAuthorization
	MaximumMembers     uint64
	MaximumPerUser     uint64
	// RetainPendingInput enables sealed custody of the original mixed batch
	// until settlement, plus fresh service-account resume by generation ID.
	RetainPendingInput bool
	// SourcePass opts new Starts into a retained pass over the configured
	// SCIM source and enables direct page advancement and completion. It
	// requires RetainPendingInput and is mutually exclusive with the separate
	// managed-connection Start selector. It adds no routes or background work.
	SourcePass bool
	// SourcePassGroupWithdrawal opts new source passes into the additional
	// retained ordinary-Group phase. It requires a Group mapping, SourcePass,
	// and validated withdrawal and member-inventory schema selections.
	SourcePassGroupWithdrawal bool
}

type directoryMixedSource struct {
	executor          *ssopg.DirectoryMixedSyncService
	retained          bool
	custodyHistory    bool
	roleMapping       bool
	sourcePass        bool
	sourcePassHistory bool
	groupWithdrawal   bool
	withdrawalSchema  DirectorySourcePassGroupWithdrawalSchema
}

func composeDirectoryMixedSource(d ReferenceDependencies, scope DirectorySyncConfiguration, provider ssopg.ProviderServiceConfig, source *scimpg.GroupsService) (*directoryMixedSource, error) {
	selected := scope.GroupSource
	invalid := identity.InvalidInputError{Field: "reference_directory_mixed_apply"}
	history := selected.Mixed.SourcePassGroupWithdrawalSchema
	if history > DirectorySourcePassGroupWithdrawalValidate {
		return nil, invalid
	}
	sourcePassHistory := selected.Mixed.RetainSourcePassHistory || history != 0
	mixed := &directoryMixedSource{
		custodyHistory:    selected.Mixed.RetainPendingInputHistory || sourcePassHistory,
		sourcePassHistory: sourcePassHistory,
		withdrawalSchema:  history,
	}
	if selected.Mixed.Apply == nil {
		return mixed, nil
	}
	apply := *selected.Mixed.Apply
	if apply.SourcePass && (!apply.RetainPendingInput || scope.RequireSCIMSourceForStart) {
		return nil, invalid
	}
	if apply.SourcePassGroupWithdrawal && (!apply.SourcePass || apply.Groups == nil || history != DirectorySourcePassGroupWithdrawalValidate) {
		return nil, invalid
	}
	if apply.Roles != nil && selected.Roles == nil {
		return nil, invalid
	}
	if nilServerDependency(apply.Authorization) || nilServerDependency(apply.ApplyAuthorization) {
		return nil, invalid
	}
	mapping, native := apply.Users, selected.SCIM.Scope
	if mapping.TenantID != native.TenantID || mapping.OrganizationID != native.OrganizationID ||
		string(mapping.ProviderID) != native.ProviderID || mapping.ConnectionID != native.ConnectionID {
		return nil, invalid
	}
	mapper, err := newReferenceDirectoryMixedMapper(apply)
	if err != nil {
		return nil, invalid
	}
	nativeScope := ssopg.DirectoryGroupSyncConfig{
		TenantID: scope.TenantID, OrganizationID: organization.ID(scope.OrganizationID), ConnectionID: scope.ConnectionID,
		Clock: provider.Clock, MaximumDuration: provider.MaximumDuration, PolicyID: provider.PolicyID,
		PolicyVersion: provider.PolicyVersion, Coordinator: provider.Coordinator,
	}
	nativeApply := ssopg.DirectorySyncMixedConfig{
		Source: source, Mapping: mapper, AuthorityNamespace: selected.SCIM.AuthorityNamespace,
		Authorization: apply.Authorization, ApplyAuthorization: apply.ApplyAuthorization,
		MaximumMembers: apply.MaximumMembers, MaximumPerUser: apply.MaximumPerUser,
	}
	if apply.RetainPendingInput {
		mixed.executor, err = ssopg.NewRetainedDirectoryMixedSyncService(d.PostgreSQL, nativeScope, nativeApply, provider.Envelope, provider.KeyReference)
		mixed.retained, mixed.custodyHistory = true, true
	} else {
		mixed.executor, err = ssopg.NewDirectoryMixedSyncService(d.PostgreSQL, nativeScope, nativeApply)
	}
	if err != nil {
		return nil, invalid
	}
	mixed.roleMapping = apply.Roles != nil
	mixed.sourcePass = apply.SourcePass
	mixed.groupWithdrawal = apply.SourcePassGroupWithdrawal
	mixed.sourcePassHistory = mixed.sourcePassHistory || apply.SourcePass
	return mixed, nil
}

func newReferenceDirectoryMixedMapper(apply DirectoryMixedApplyConfiguration) (scimorganization.DirectoryMixedMapper, error) {
	var selected scimorganization.DirectoryMixedMappingConfig
	var err error
	selected.Users, err = scimorganization.NewDirectoryUserMapper(apply.Users)
	if err != nil {
		return scimorganization.DirectoryMixedMapper{}, err
	}
	if apply.Groups != nil {
		selected.Groups, err = scimorganization.NewDirectoryMapper(*apply.Groups)
		if err != nil {
			return scimorganization.DirectoryMixedMapper{}, err
		}
	}
	if apply.Roles != nil {
		selected.Roles, err = scimorganization.NewDirectoryRoleMapper(*apply.Roles)
		if err != nil {
			return scimorganization.DirectoryMixedMapper{}, err
		}
	}
	return scimorganization.NewDirectoryMixedMapper(selected)
}

// DirectoryMixedApplyService is the direct Go worker handle for a single
// configured source. Copies share the initialized graph and its shutdown.
type DirectoryMixedApplyService struct {
	state                  *storeState
	tenant                 identity.TenantID
	executor               *ssopg.DirectoryMixedSyncService
	retained               bool
	sourcePass             bool
	groupWithdrawalEnabled bool
	roleWithdrawalEnabled  bool
}

// DirectoryMixedApply returns the explicitly selected mixed executor. It does
// no I/O and retains no browser credential.
func (f FeatureSet) DirectoryMixedApply() (*DirectoryMixedApplyService, error) {
	state := f.state
	if state == nil {
		return nil, identity.InvalidInputError{Field: "reference_directory_mixed_apply"}
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.closed || state.features == nil || !state.features.composed || state.features.directorySync == nil {
		return nil, identity.UnavailableError{}
	}
	native := state.features.directorySync
	mixed := native.mixedSource()
	if mixed == nil || mixed.executor == nil {
		return nil, identity.UnavailableError{}
	}
	return &DirectoryMixedApplyService{
		state: state, tenant: native.scope.TenantID, executor: mixed.executor, retained: mixed.retained, sourcePass: mixed.sourcePass,
		groupWithdrawalEnabled: native.memberInventorySchema == DirectoryMemberInventoryValidate,
		roleWithdrawalEnabled:  mixed.roleMapping && native.roleInventorySchema == DirectoryRoleInventoryValidate,
	}, nil
}

// AdvanceSourcePassPage advances or recovers one bounded page under the
// configured native service account. Retain the original generation,
// provider and expected version for an exact retry. No browser credential or
// replacement source is accepted by this direct Go worker.
func (s *DirectoryMixedApplyService) AdvanceSourcePassPage(ctx context.Context, req ssopg.DirectorySourcePassAdvanceRequest) (ssopg.DirectorySourcePassAdvanceResult, error) {
	bounded, done, err := s.beginSourcePass(ctx)
	if err != nil {
		return ssopg.DirectorySourcePassAdvanceResult{}, err
	}
	defer done()
	return s.executor.AdvanceSourcePassPage(bounded, req)
}

// FinishSourcePass finishes or recovers the original selected generation after
// the native worker has settled both source inventories. It neither asserts
// full directory equality nor permits a new page or replacement source.
func (s *DirectoryMixedApplyService) FinishSourcePass(ctx context.Context, id identity.CommandID, provider sso.ProviderID) (ssopg.DirectorySourcePassFinishResult, error) {
	bounded, done, err := s.beginSourcePass(ctx)
	if err != nil {
		return ssopg.DirectorySourcePassFinishResult{}, err
	}
	defer done()
	return s.executor.FinishSourcePass(bounded, id, provider)
}

func (s *DirectoryMixedApplyService) beginSourcePass(ctx context.Context) (context.Context, func(), error) {
	if s == nil || s.executor == nil {
		return nil, nil, identity.InvalidInputError{Field: "reference_directory_source_pass"}
	}
	if !s.sourcePass {
		return nil, nil, sso.ErrForbidden
	}
	return (composedPasswordReset{state: s.state}).enter(ctx, s.tenant)
}

// Apply runs or recovers the exact ordered generation request. Keep the
// original ordered child commands and predecessor after an unknown result.
func (s *DirectoryMixedApplyService) Apply(ctx context.Context, request ssopg.DirectoryMixedApplyRequest) (sso.DirectoryApplyResult, error) {
	if s == nil || s.executor == nil {
		return sso.DirectoryApplyResult{}, identity.InvalidInputError{Field: "reference_directory_mixed_apply"}
	}
	bounded, done, err := (composedPasswordReset{state: s.state}).enter(ctx, s.tenant)
	if err != nil {
		return sso.DirectoryApplyResult{}, err
	}
	defer done()
	return s.executor.ApplyGeneration(bounded, request)
}

// ResumeGeneration runs an opted-in original pending batch by ID alone. The
// native executor rechecks current service-account authority and uses the
// original child receipts. Disabled or settled custody returns ErrForbidden.
func (s *DirectoryMixedApplyService) ResumeGeneration(ctx context.Context, id identity.CommandID) (sso.DirectoryApplyResult, error) {
	bounded, done, err := s.beginRetainedRecovery(ctx)
	if err != nil {
		return sso.DirectoryApplyResult{}, err
	}
	defer done()
	return s.executor.ResumeGeneration(bounded, id)
}

// ResumePendingGeneration recovers the open retained original for a known
// provider on this configured connection without a caller-retained generation
// ID. It uses the same current authority and recovery limits as ResumeGeneration
// and does not list providers, return generation IDs, or accept replacement input.
func (s *DirectoryMixedApplyService) ResumePendingGeneration(ctx context.Context, provider sso.ProviderID) (sso.DirectoryApplyResult, error) {
	bounded, done, err := s.beginRetainedRecovery(ctx)
	if err != nil {
		return sso.DirectoryApplyResult{}, err
	}
	defer done()
	return s.executor.ResumePendingGeneration(bounded, provider)
}

// ApplyDiscoveredWithdrawal selects or resumes one original withdrawal from
// explicit inactive or deleted User evidence for the configured source. It
// requires retained input, current native authorization and bounded snapshot
// limits. Missing Users do not authorize a withdrawal. After an uncertain
// result retry the same provider; do not make a replacement child.
func (s *DirectoryMixedApplyService) ApplyDiscoveredWithdrawal(ctx context.Context, provider sso.ProviderID, budget scim.SnapshotBudget) (sso.DirectoryApplyResult, error) {
	bounded, done, err := s.beginRetainedRecovery(ctx)
	if err != nil {
		return sso.DirectoryApplyResult{}, err
	}
	defer done()
	return s.executor.ApplyDiscoveredWithdrawal(bounded, provider, budget)
}

// ApplyDiscoveredWithdrawalPages finds at most one explicitly inactive or
// deleted User through bounded native pages of the configured source, or
// resumes the existing original before paging. The retained graph must be
// initialized with the Directory User preview epoch history installed. The
// page and traversal budgets cannot authorize withdrawal from absence or
// certify that the directory has converged. Retry the same provider after
// uncertainty, even when a smaller page limit no longer reaches its User.
func (s *DirectoryMixedApplyService) ApplyDiscoveredWithdrawalPages(ctx context.Context, provider sso.ProviderID, budget scim.SnapshotBudget, maximumPages uint16) (sso.DirectoryApplyResult, error) {
	bounded, done, err := s.beginRetainedRecovery(ctx)
	if err != nil {
		return sso.DirectoryApplyResult{}, err
	}
	defer done()
	return s.executor.ApplyDiscoveredWithdrawalPages(bounded, provider, budget, maximumPages)
}

// ApplyDiscoveredGroupWithdrawal selects or resumes one ordinary contribution
// backed by an absent direct Group edge. Use a retained mixed graph with
// validated member inventory. The native owner verifies current authority,
// exact provenance and its original command; this does not withdraw other
// grants or certify that the directory has converged.
func (s *DirectoryMixedApplyService) ApplyDiscoveredGroupWithdrawal(ctx context.Context, provider sso.ProviderID, limit uint16) (sso.DirectoryApplyResult, error) {
	bounded, done, err := s.beginRetainedRecovery(ctx)
	if err != nil {
		return sso.DirectoryApplyResult{}, err
	}
	defer done()
	if !s.groupWithdrawalEnabled {
		return sso.DirectoryApplyResult{}, sso.ErrForbidden
	}
	return s.executor.ApplyDiscoveredGroupWithdrawal(bounded, provider, limit)
}

// ApplyPagedDiscoveredGroupWithdrawal selects or resumes one ordinary
// attributed Group withdrawal across bounded retained inventory pages. It
// requires retained mixed input and the selected member-inventory authority.
// The native owner checks exact current source and recovery authority; page
// exhaustion does not establish that the directory has converged.
func (s *DirectoryMixedApplyService) ApplyPagedDiscoveredGroupWithdrawal(ctx context.Context, provider sso.ProviderID, pageLimit, maximumPages uint16) (sso.DirectoryApplyResult, error) {
	bounded, done, err := s.beginRetainedRecovery(ctx)
	if err != nil {
		return sso.DirectoryApplyResult{}, err
	}
	defer done()
	if !s.groupWithdrawalEnabled {
		return sso.DirectoryApplyResult{}, sso.ErrForbidden
	}
	return s.executor.ApplyPagedDiscoveredGroupWithdrawal(bounded, provider, pageLimit, maximumPages)
}

// ApplyDiscoveredRoleWithdrawal applies or recovers one role-backed source
// contribution whose exact Group edge is absent and whose User remains active.
// This direct Go operation requires retained mixed input, a role mapping and
// validated role inventory. The native owner checks current authority and uses
// the original command on retry. It does not withdraw independent grants or
// certify that the directory has converged.
func (s *DirectoryMixedApplyService) ApplyDiscoveredRoleWithdrawal(ctx context.Context, provider sso.ProviderID, limit uint16) (sso.DirectoryApplyResult, error) {
	bounded, done, err := s.beginRetainedRecovery(ctx)
	if err != nil {
		return sso.DirectoryApplyResult{}, err
	}
	defer done()
	if !s.roleWithdrawalEnabled {
		return sso.DirectoryApplyResult{}, sso.ErrForbidden
	}
	return s.executor.ApplyDiscoveredRoleWithdrawal(bounded, provider, limit)
}

// ApplyPagedDiscoveredRoleWithdrawal selects or resumes one attributed
// role-backed Group withdrawal across bounded retained inventory pages. It
// requires retained mixed input and the selected role-inventory authority.
// The native owner checks exact current source and recovery authority; page
// exhaustion does not establish that the directory has converged.
func (s *DirectoryMixedApplyService) ApplyPagedDiscoveredRoleWithdrawal(ctx context.Context, provider sso.ProviderID, pageLimit, maximumPages uint16) (sso.DirectoryApplyResult, error) {
	bounded, done, err := s.beginRetainedRecovery(ctx)
	if err != nil {
		return sso.DirectoryApplyResult{}, err
	}
	defer done()
	if !s.roleWithdrawalEnabled {
		return sso.DirectoryApplyResult{}, sso.ErrForbidden
	}
	return s.executor.ApplyPagedDiscoveredRoleWithdrawal(bounded, provider, pageLimit, maximumPages)
}

func (s *DirectoryMixedApplyService) beginRetainedRecovery(ctx context.Context) (context.Context, func(), error) {
	if s == nil || s.executor == nil {
		return nil, nil, identity.InvalidInputError{Field: "reference_directory_mixed_resume"}
	}
	if !s.retained {
		return nil, nil, sso.ErrForbidden
	}
	return (composedPasswordReset{state: s.state}).enter(ctx, s.tenant)
}

// ObserveBatchDrift previews the current state of the mapped children at the
// running checkpoint in request order. It requires separate inspection
// authorization, does not apply changes or advance the generation, and
// returns no report on failure. Do not mutate request.Deltas concurrently.
func (s *DirectoryMixedApplyService) ObserveBatchDrift(ctx context.Context, request ssopg.DirectoryMixedApplyRequest) ([]ssopg.DirectoryMixedDrift, error) {
	if s == nil || s.executor == nil {
		return nil, identity.InvalidInputError{Field: "reference_directory_mixed_drift"}
	}
	bounded, done, err := (composedPasswordReset{state: s.state}).enter(ctx, s.tenant)
	if err != nil {
		return nil, err
	}
	defer done()
	return s.executor.ObserveBatchDrift(bounded, request)
}

func (DirectoryMixedConfiguration) Format(s fmt.State, _ rune) {
	_, _ = fmt.Fprint(s, "reference.DirectoryMixedConfiguration(redacted)")
}

func (DirectoryMixedConfiguration) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (DirectoryMixedConfiguration) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

func (DirectoryMixedApplyConfiguration) Format(s fmt.State, _ rune) {
	_, _ = fmt.Fprint(s, "reference.DirectoryMixedApplyConfiguration(redacted)")
}

func (DirectoryMixedApplyConfiguration) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (DirectoryMixedApplyConfiguration) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

func (DirectoryMixedApplyService) Format(s fmt.State, _ rune) {
	_, _ = fmt.Fprint(s, "reference.DirectoryMixedApplyService(redacted)")
}

func (DirectoryMixedApplyService) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (DirectoryMixedApplyService) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
