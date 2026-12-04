package reference

import (
	"fmt"
	"maps"

	auditpg "github.com/faustbrian/go-audit/postgres"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	database "github.com/faustbrian/go-postgres"
)

// AuditExportConfiguration selects the protected native command owner. Apply
// Audit migration 12 and provision its optional roles before selecting it.
// Coordinator admission/recovery and RequestKeys policy must select the same
// deployment revision as AuditInvestigation; they do not grant audit fields.
type AuditExportConfiguration struct {
	PolicyID    string
	Coordinator kernel.CoordinatorConfig
	RequestKeys kernel.RequestKeyConfig
	// RetentionPolicyVersion is the protected event's audit retention policy.
	RetentionPolicyVersion uint64
	// Reasons contains 1..32 distinct registered reason codes.
	Reasons []string
}

// Format omits the retained fingerprint/correlation configuration.
func (AuditExportConfiguration) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("reference.AuditExportConfiguration(redacted)"))
}

// MarshalJSON denies implicit serialization of protected configuration.
func (AuditExportConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalText denies implicit serialization of protected configuration.
func (AuditExportConfiguration) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

type auditExportService struct {
	pool    *database.Pool
	session *sessionpg.CookieRevokeOneExecutor
	config  AuditExportConfiguration
	reasons map[string]struct{}
}

func composeAuditExport(owner AuditInvestigationConfiguration, d ReferenceDependencies, native *sessionpg.CookieRevokeOneExecutor) (*auditExportService, error) {
	if owner.Export == nil {
		return nil, nil
	}
	c := *owner.Export
	invalid := identity.InvalidInputError{Field: "reference_audit_export"}
	if !owner.RetainInvestigationIntents || d.PostgreSQL == nil || native == nil || !validAuditReadLabel(c.PolicyID) || c.RetentionPolicyVersion == 0 ||
		len(c.Reasons) == 0 || len(c.Reasons) > 32 || c.Coordinator.QueryPolicy == nil || c.Coordinator.AdmissionPolicy == nil ||
		c.Coordinator.MaximumDuration > owner.MaximumDuration || c.RequestKeys.Policy.PolicyVersion != uint64(owner.PolicyVersion) ||
		c.Coordinator.QueryPolicy.PolicyVersion != uint64(owner.PolicyVersion) || c.Coordinator.AdmissionPolicy.PolicyVersion != uint64(owner.PolicyVersion) {
		return nil, invalid
	}
	reasons := make(map[string]struct{}, len(c.Reasons))
	for _, reason := range c.Reasons {
		if _, present := reasons[reason]; present || !validAuditExportReason(reason) {
			return nil, invalid
		}
		reasons[reason] = struct{}{}
	}
	c.Reasons = nil
	c.Coordinator.RetainedFingerprintKeys = maps.Clone(c.Coordinator.RetainedFingerprintKeys)
	query, admission := *c.Coordinator.QueryPolicy, *c.Coordinator.AdmissionPolicy
	c.Coordinator.QueryPolicy, c.Coordinator.AdmissionPolicy = &query, &admission
	// The selected operation is not a new signin policy or lifecycle writer.
	c.Coordinator.FinalAuthentication = nil
	c.Coordinator.TrackLifecyclePositions = false
	s := &auditExportService{pool: d.PostgreSQL, session: native, config: c, reasons: reasons}
	if _, _, _, err := s.coordinator(); err != nil {
		return nil, invalid
	}
	return s, nil
}

func (s *auditExportService) coordinator() (*kernel.Coordinator, *kernel.ContributorRegistry, *auditExportExecution, error) {
	invalid := identity.InvalidInputError{Field: "reference_audit_export"}
	domain, err := kernel.NewRepository(s.pool, kernel.Config{MaximumDuration: s.config.Coordinator.MaximumDuration})
	if err != nil {
		return nil, nil, nil, invalid
	}
	audit, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return nil, nil, nil, invalid
	}
	phase := &auditExportExecution{IdentityContributor: audit}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{domain, phase})
	if err != nil {
		return nil, nil, nil, invalid
	}
	coordinator, err := kernel.NewCoordinatorWithRequestKeys(s.pool, registry, s.config.Coordinator, s.config.RequestKeys)
	return coordinator, registry, phase, err
}
