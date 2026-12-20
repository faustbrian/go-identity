package reference

import (
	"time"

	"github.com/faustbrian/go-sso"
)

// DomainProofPolicyMetadata is detached configuration metadata for the selected
// native Reference domain verification profile. It is not proof or readiness.
type DomainProofPolicyMetadata struct {
	// Method identifies the selected Reference proof method (DNS TXT).
	Method sso.DomainProofMethod
	// EvidenceMaximumAge is Organization's maximum original evidence lifetime,
	// not the expiration of any particular proof.
	EvidenceMaximumAge time.Duration
	// ChallengeTTL is the separate lifetime selected for initial challenges.
	ChallengeTTL time.Duration
}

// DomainProofPolicyMetadata reads the validated policy values retained by the
// composed Organization and SSO owners. A false result means this profile is
// not present. HTTP selection and initialization are not required. Closure
// leaves the metadata available. The read performs no I/O or native operations.
func (f FeatureSet) DomainProofPolicyMetadata() (DomainProofPolicyMetadata, bool) {
	if f.state == nil {
		return DomainProofPolicyMetadata{}, false
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	features := f.state.features
	if features == nil || !features.composed || features.organization == nil || features.ssoDomainVerification == nil {
		return DomainProofPolicyMetadata{}, false
	}

	// The selected Reference owner only composes the initial DNS profile via
	// ssopg.NewDomainChallengeBrowserService; no configurable method is lost.
	return DomainProofPolicyMetadata{
		Method:             sso.DomainProofDNS,
		EvidenceMaximumAge: features.organization.permissionConfig.Domains.EvidenceMaximumAge,
		ChallengeTTL:       features.ssoDomainVerification.scope.ChallengeTTL,
	}, true
}
