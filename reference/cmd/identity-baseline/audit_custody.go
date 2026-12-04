package main

import (
	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-identity/reference/internal/auditcustody"
)

type localAuditCustody = auditcustody.Custody

func openLocalAuditCustody(directory string, primary audit.Sink) (*localAuditCustody, error) {
	if primary == nil {
		return nil, errLocalProfile
	}
	// Re-entry cannot trust a serialized "redaction applied" marker. Reapply
	// the selected identity.security.v1 allowlist with the native policy owner,
	// and require that it leaves the original canonical bytes unchanged.
	privacy, err := audit.NewRedactor(audit.RedactionRules{DropDescription: true, DropNetworkOrigin: true, DropUserAgent: true, AllowedAttributes: []string{"identity.profile", "command.id", "retention.class", "provider.kind", "provider.profile", "provider.version", "provider.result", "aggregate.type", "aggregate.id", "aggregate.before_version", "aggregate.after_version", "scope.impersonation_grant_id"}})
	if err != nil {
		return nil, errLocalProfile
	}
	custody, err := auditcustody.Open(directory, "audit-custody", primary, privacy)
	if err != nil {
		return nil, errCredentials
	}
	return custody, nil
}
