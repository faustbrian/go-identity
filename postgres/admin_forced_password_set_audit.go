package postgres

import identity "github.com/faustbrian/go-identity"

// Only the registered original forced-generation owner can select this audit
// projection. The generic scalar parser remains unchanged and rejects true.
// Mapping is checked against the original command's exact credential/epochs;
// this pure audit shape check grants no Work or administrative permission.
func selectedAdminPasswordSetCommandReason(entries []registeredContributor, feature *FeatureRegistration, command identity.Command) (string, bool, error) {
	forced, err := adminForcesPasswordChange(command)
	if err != nil {
		return "", true, invalidAudit()
	}
	if !forced {
		return adminPasswordSetCommandReason(command)
	}
	nativeDescriptor := ContributorDescriptor{Owner: "identity/password/postgres", ContractID: "identity.password", Version: 1}
	if feature == nil || feature.Operation != identity.AdminPasswordSetOperation() || feature.Contributor != nativeDescriptor {
		return "", true, invalidAudit()
	}
	spec, ok := command.AdminPasswordSetFeature()
	intent, err := decodeCredentialReplacement(spec)
	if !ok || err != nil {
		return "", true, invalidAudit()
	}
	var owner AdminForcedPasswordSetContributor
	for _, entry := range entries {
		if entry.descriptor == nativeDescriptor {
			owner, _ = entry.contributor.(AdminForcedPasswordSetContributor)
		}
	}
	if owner == nil || validateAdminForcedPasswordSet(owner, command, intent) != nil {
		return "", true, invalidAudit()
	}
	// This local parser input checks the unchanged reason/disposition grammar
	// only after exact true mapping above. The admitted command remains true;
	// no execution, fingerprint, retry metadata or native authority is rewritten.
	for index := range spec.Fields {
		if spec.Fields[index].Name == "admin.force-change" {
			spec.Fields[index].Value.Bool = false
		}
	}
	hash, ok := command.AdminPasswordSetHash()
	if !ok {
		return "", true, invalidAudit()
	}
	parserInput, err := identity.NewFeatureAdminPasswordSetCommand(spec, hash)
	if err != nil {
		return "", true, invalidAudit()
	}
	return adminPasswordSetCommandReason(parserInput)
}
