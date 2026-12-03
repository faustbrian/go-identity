package postgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
)

// ReadTrackedLifecyclePosition reads the selected subject's positive native
// lifecycle position inside the original staged-projection cut. It requires
// tracking on the original coordinator. It does not qualify previously
// untracked history or authorize using current state for a journal cut.
func (h PrivacyExportCutWork) ReadTrackedLifecyclePosition(ctx context.Context, p PrivacyExportCutContributor) (uint64, error) {
	tenant, subject, projection, err := h.Scope(p)
	if err != nil {
		return 0, err
	}
	if projection.ProjectionID != identity.PrivacyExportStagedSubjectV1 || ctx == nil {
		return 0, h.deny()
	}
	w := h.state.work
	if !privacyExportLifecycleTrackingEnabled(w) {
		return 0, w.fail(w.state.ctx, identity.InvalidInputError{Field: "privacy_export_lifecycle_tracking"})
	}
	rows, err := h.Query(ctx, p, privacyIdentifierFrontierSQL, string(tenant), string(subject))
	if err != nil {
		return 0, err
	}
	position, err := readPrivacyIdentifierFrontier(rows)
	if err != nil {
		return 0, w.fail(ctx, err)
	}
	return position, nil
}

// ReadTrackedLifecyclePosition rechecks that this staged contributor still
// sees the exact positive position captured for it. It cannot recapture a new
// position or substitute one for an unproved bound checkpoint.
func (h PrivacyExportFragmentWork) ReadTrackedLifecyclePosition(ctx context.Context, p PrivacyExportStagedContributor) (uint64, error) {
	_, _, binding, err := h.Scope(p)
	if err != nil {
		return 0, err
	}
	access := h.state.access
	if binding.ProjectionID != identity.PrivacyExportStagedSubjectV1 || binding.ContributorID != access.state.projection.ContributorID ||
		binding.Checkpoint.Major != 1 || binding.Checkpoint.Minor != 0 || binding.Checkpoint.Position == 0 {
		return 0, access.deny()
	}
	position, err := access.ReadTrackedLifecyclePosition(ctx, p)
	if err != nil {
		return 0, err
	}
	if position != binding.Checkpoint.Position {
		w := access.state.work
		return 0, w.fail(ctx, identity.ConflictError{})
	}
	return position, nil
}

func privacyExportLifecycleTrackingEnabled(w Work) bool {
	return w.state != nil && w.state.execution != nil && w.state.execution.coordinator != nil && w.state.execution.coordinator.trackLifecyclePositions
}
