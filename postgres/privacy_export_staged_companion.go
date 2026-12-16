package postgres

import identity "github.com/faustbrian/go-identity"

// RequireStagedCompanion verifies that this invocation and the exact companion
// are distinct staged owners on the same original export. A matching descriptor
// alone is not enough. This does not invoke the companion, expose its cut, or
// grant any additional Work authority. A denial poisons the original Work.
func (h PrivacyExportCutWork) RequireStagedCompanion(p, companion PrivacyExportStagedContributor) error {
	if err := h.usable(p); err != nil {
		return err
	}
	s := h.state
	if s.projection.ProjectionID != identity.PrivacyExportStagedSubjectV1 ||
		!sameParticipant(companion, companion) || sameParticipant(p, companion) {
		return h.deny()
	}
	// Consult only the admission-owned selection and the frozen registry. Do not
	// call Descriptor again on an adapter or accept a journal-only projection.
	registry := s.capture.registry
	for _, projection := range s.capture.admission.command.Projections {
		if projection.ContributorID == s.projection.ContributorID || projection.ProjectionID != identity.PrivacyExportStagedSubjectV1 {
			continue
		}
		d := ContributorDescriptor{Owner: projection.ContributorID, ContractID: projection.ContributorID + "/privacy-cut-v1", Version: 1}
		if i, ok := registry.byID[d.ContractID]; ok {
			entry := registry.entries[i]
			if entry.descriptor == d && sameParticipant(entry.contributor, companion) {
				return nil
			}
		}
	}
	return h.deny()
}

// RequireStagedCompanion enforces the same exact-owner requirement during
// staging, before the current owner omits data belonging to that companion.
func (h PrivacyExportFragmentWork) RequireStagedCompanion(p, companion PrivacyExportStagedContributor) error {
	if h.state == nil {
		return invalidWork()
	}
	return h.state.access.RequireStagedCompanion(p, companion)
}
