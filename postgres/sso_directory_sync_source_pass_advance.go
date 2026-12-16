package postgres

import identity "github.com/faustbrian/go-identity"

const ssoDirectorySyncSourcePassAdvancedEvent = "directory_sync.source_pass_advanced.v1"

// SSODirectorySyncSourcePassAdvanceRegistration selects the exact native SSO
// contributor for a record-scoped nonterminal source page advancement. The
// contributor owns page custody and current source/service authority. This
// registration grants neither authority nor permission to execute effects.
func SSODirectorySyncSourcePassAdvanceRegistration() FeatureRegistration {
	return FeatureRegistration{
		Operation:   identity.SSODirectorySyncSourcePassAdvanceOperation(),
		Contributor: ContributorDescriptor{Owner: "sso/postgres", ContractID: "sso.directory-sync-source-pass-advance", Version: 1},
	}
}

// Only these exact native registrations own record-subject generation events;
// a finish must not be relabeled as nonterminal advancement or vice versa.
func ssoDirectorySyncRecordEvent(registration FeatureRegistration) string {
	switch registration {
	case SSODirectorySyncSourcePassFinishRegistration():
		return ssoDirectorySyncSourcePassFinishedEvent
	case SSODirectorySyncSourcePassAdvanceRegistration():
		return ssoDirectorySyncSourcePassAdvancedEvent
	default:
		return ""
	}
}
