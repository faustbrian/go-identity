package postgres

import identity "github.com/faustbrian/go-identity"

// SSODirectorySyncGenerationResource is the authorization resource type for
// an exact SSO directory synchronization generation. Use its RecordID as the
// resource ID; it is not the initiating administrator's user resource.
const SSODirectorySyncGenerationResource = "sso.directory-sync-generation"

const (
	ssoDirectorySyncGenerationSubject       = "directory_sync_generation"
	ssoDirectorySyncSourcePassFinishedEvent = "directory_sync.source_pass_finished.v1"
)

// SSODirectorySyncSourcePassFinishRegistration selects the exact native SSO
// contributor for a record-scoped source pass finish. It does not grant current
// generation, service-account or source authority.
func SSODirectorySyncSourcePassFinishRegistration() FeatureRegistration {
	return FeatureRegistration{
		Operation:   identity.SSODirectorySyncSourcePassFinishOperation(),
		Contributor: ContributorDescriptor{Owner: "sso/postgres", ContractID: "sso.directory-sync-source-pass-finish", Version: 1},
	}
}
