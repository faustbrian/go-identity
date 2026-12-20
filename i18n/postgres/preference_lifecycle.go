package postgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/i18n"
	kernel "github.com/faustbrian/go-identity/postgres"
)

var _ i18n.PreferenceLifecycleContributor = (*UserAnonymizePreferenceContributor)(nil)
var _ i18n.PreferenceLifecycleContributor = (*DeletionPreferenceContributor)(nil)
var _ i18n.PreferenceLifecycleContributor = (*preferenceExportLifecycleInvocation)(nil)

// ContributePreferenceLifecycle uses the original native anonymization owner.
// Shape alone grants no authority: the original committed command, epoch and
// preference cut are checked under its admission lock before effects commit.
func (s *UserAnonymizePreferenceContributor) ContributePreferenceLifecycle(ctx context.Context, c i18n.PreferenceLifecycleCommand) (i18n.PreferenceLifecycleResult, error) {
	if ctx == nil || c.Operation != i18n.PreferenceLifecycleAnonymize || c.Validate() != nil {
		return i18n.PreferenceLifecycleResult{}, i18n.PreferenceInputError{}
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: c.Key.TenantID, UserID: c.Key.SubjectID, CascadeID: c.CascadeID, Generation: c.Generation}
	result, err := s.contributeLifecycle(ctx, scope, c.Limit, &c)
	if err != nil && result.State != PreferenceAnonymizationOutcomeUnknown {
		return i18n.PreferenceLifecycleResult{}, err
	}
	return i18n.PreferenceLifecycleResult{Command: c, State: i18n.PreferenceLifecycleState(result.State), Held: result.Held, Acknowledgement: result.Acknowledgement}, err
}

// ContributePreferenceLifecycle uses the original native deletion owner and
// leaves its separate consumer completion/application guard unchanged.
func (s *DeletionPreferenceContributor) ContributePreferenceLifecycle(ctx context.Context, c i18n.PreferenceLifecycleCommand) (i18n.PreferenceLifecycleResult, error) {
	if ctx == nil || c.Operation != i18n.PreferenceLifecycleDelete || c.Validate() != nil {
		return i18n.PreferenceLifecycleResult{}, i18n.PreferenceInputError{}
	}
	scope := kernel.DeletionCascadeScope{TenantID: c.Key.TenantID, UserID: c.Key.SubjectID, CascadeID: c.CascadeID, Generation: c.Generation}
	result, err := s.contributeLifecycle(ctx, scope, c.Limit, &c)
	if err != nil && result.State != PreferenceDeletionOutcomeUnknown {
		return i18n.PreferenceLifecycleResult{}, err
	}
	return i18n.PreferenceLifecycleResult{Command: c, State: i18n.PreferenceLifecycleState(result.State), Held: result.Held, Acknowledgement: result.Acknowledgement}, err
}

func validatePreferenceLifecycleAdmission(c *i18n.PreferenceLifecycleCommand, command identity.CommandID, manifest string, epoch uint64) error {
	if c != nil && (c.CommandID != command || c.ManifestVersion != manifest || c.PrivacyEpoch != epoch) {
		return i18n.PreferenceConflictError{}
	}
	return nil
}

func validatePreferenceLifecycleCut(c *i18n.PreferenceLifecycleCommand, prior uint64) error {
	if c != nil && c.ExpectedVersion != prior {
		return i18n.PreferenceConflictError{}
	}
	return nil
}

// This adapter exists only during the native journal callback. The borrowed
// handle and exact registered instance remain the sole source of authority;
// no caller callback, caller SQL, alternate sink or copied snapshot can grant it.
type preferenceExportLifecycleInvocation struct {
	owner *PreferenceExportCutContributor
	work  kernel.PrivacyExportJournalWork
}

func (p *preferenceExportLifecycleInvocation) ContributePreferenceLifecycle(ctx context.Context, c i18n.PreferenceLifecycleCommand) (i18n.PreferenceLifecycleResult, error) {
	var zero i18n.PreferenceLifecycleResult
	if p == nil || p.owner == nil || !p.owner.initialized || ctx == nil || c.Operation != i18n.PreferenceLifecycleExport || c.Validate() != nil {
		return zero, i18n.PreferenceInputError{}
	}
	snapshot, maximum, err := p.work.Scope(p.owner)
	if err != nil {
		return zero, err
	}
	if snapshot.Record().Digest != c.Snapshot.Record().Digest {
		return zero, i18n.PreferenceConflictError{}
	}
	fragment, content, err := readPreferenceExportFragment(ctx, preferenceExportJournalQuery{p.work, p.owner}, snapshot, maximum)
	if err != nil {
		return zero, err
	}
	defer clear(content)
	state := i18n.PreferenceLifecycleNotApplicable
	if fragment.Classification == identity.PrivacyExportFragmentData {
		if err := p.work.Stage(ctx, p.owner, content); err != nil {
			return zero, err
		}
		state = i18n.PreferenceLifecycleApplied
	}
	return i18n.PreferenceLifecycleResult{Command: c, State: state, Fragment: fragment}, nil
}
