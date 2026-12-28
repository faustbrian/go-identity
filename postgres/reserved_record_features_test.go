package postgres

import (
	"testing"

	identity "github.com/faustbrian/go-identity"
)

// Every record feature owns its operation ID and schema: only its exact
// registration is accepted. The generic-owner aliases, which the generic
// same-owner rule would otherwise admit, are refused, as are the other
// subject, owner, contract and policy aliases.
func TestReservedRecordFeaturesRefuseAliases(t *testing.T) {
	// The subjects recordFeatureSubject answered before it read the table.
	wantSubjects := map[string]string{
		RiskPolicyChangeRegistration().Operation.OperationID:                                "risk_policy",
		HIBPConfigurationChangeRegistration().Operation.OperationID:                         "hibp_configuration",
		HIBPCacheResetRegistration().Operation.OperationID:                                  "hibp_configuration",
		CaptchaSiteSecretRotateRegistration().Operation.OperationID:                         "captcha_site",
		CaptchaSiteConfigurationChangeRegistration().Operation.OperationID:                  "captcha_site",
		CaptchaSiteDisableRegistration().Operation.OperationID:                              "captcha_site",
		TenantDisableRegistration().Operation.OperationID:                                   tenantLifecycleSubject,
		TenantRestoreRegistration().Operation.OperationID:                                   tenantLifecycleSubject,
		OrganizationDeletionCloseRegistration().Operation.OperationID:                       organizationDeletionCloseSubject,
		SSODirectorySyncSourcePassFinishRegistration().Operation.OperationID:                ssoDirectorySyncGenerationSubject,
		SSODirectorySyncSourcePassAdvanceRegistration().Operation.OperationID:               ssoDirectorySyncGenerationSubject,
		UserAnonymizeSettleRegistration().Operation.OperationID:                             userAnonymizeSettleSubject,
		SSOSCIMDeletionOrganizationDeletionRegistration().Operation.OperationID:             ssoSCIMDeletionSubject,
		SSODirectoryGenerationCloseOrganizationDeletionRegistration().Operation.OperationID: ssoDirectorySyncGenerationSubject,
	}
	for _, reg := range SCIMConnectionOrganizationDeletionRegistrations() {
		wantSubjects[reg.Operation.OperationID] = scimOrganizationDeletionSubject
	}
	features := recordFeatureTable
	if len(features) != 14+len(SCIMConnectionOrganizationDeletionRegistrations()) {
		t.Fatal("record feature table changed size; reserve the new registration", len(features))
	}
	for _, f := range features {
		reg := f.registration
		if reg.Operation.SubjectRequirement != identity.FeatureSubjectRecord || f.event == "" || recordFeatureEvent(reg) != f.event || !featureContributorOwns(reg.Contributor, reg.Operation) {
			t.Fatal(reg.Operation.OperationID, "exact record registration not owned with its event")
		}
		if f.subject == "" || recordFeatureSubject(reg) != f.subject || recordFeatureSubject(reg) != wantSubjects[reg.Operation.OperationID] {
			t.Fatal(reg.Operation.OperationID, "record feature subject", recordFeatureSubject(reg), wantSubjects[reg.Operation.OperationID])
		}
		// genericOwner is the contributor the generic same-owner rule admits.
		genericOwner := func(r *FeatureRegistration) {
			r.Operation.SubjectRequirement = identity.FeatureSubjectUser
			r.Contributor = ContributorDescriptor{Owner: r.Operation.Owner + "/postgres", ContractID: "identity.alias", Version: 1}
		}
		for name, change := range map[string]func(*FeatureRegistration){
			"generic owner, user subject": genericOwner,
			"generic owner, other operation": func(r *FeatureRegistration) {
				genericOwner(r)
				r.Operation.OperationID += "-alias"
			},
			"generic owner, other schema": func(r *FeatureRegistration) {
				genericOwner(r)
				r.Operation.SchemaID += "-alias"
			},
			"other contract":   func(r *FeatureRegistration) { r.Contributor.ContractID = "identity.other" },
			"other owner":      func(r *FeatureRegistration) { r.Contributor.Owner += "-alias" },
			"anonymous flow":   func(r *FeatureRegistration) { r.Operation.SubjectRequirement = identity.FeatureSubjectAnonymousFlow },
			"schema version":   func(r *FeatureRegistration) { r.Operation.SchemaVersion++ },
			"omitted record":   func(r *FeatureRegistration) { r.Operation.RecordRequirement = identity.FeatureRecordOmitted },
			"snapshot version": func(r *FeatureRegistration) { r.Operation.VersionPolicy = identity.FeatureVersionSnapshotImport },
		} {
			changed := reg
			change(&changed)
			if featureContributorOwns(changed.Contributor, changed.Operation) {
				t.Fatal(reg.Operation.OperationID, name, "acquired a reserved record feature")
			}
		}
	}
}
