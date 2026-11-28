package impersonationhttp

import identityhttp "github.com/faustbrian/go-identity/http"

type directActivationProfile interface{ AllowsDirectActivation() bool }

func supportsDirectActivation(owner any) bool {
	selected, ok := owner.(directActivationProfile)
	return ok && !missingOwner(selected) && selected.AllowsDirectActivation()
}

// NewDirectStopFeature selects child-bound self-stop for a direct grant. Only
// the exact transition from active version 1 to terminal version 2 can clear
// the pair of child cookies. The original ordinary session is unaffected.
func NewDirectStopFeature(c StopConfig) (identityhttp.Feature, error) {
	if !supportsDirectActivation(c.Native) {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	return newStopFeatureForQuorum(c, 0)
}

// NewDirectRevokeFeature selects administrator revocation of active direct
// version 1 only. It is independent of browser Start and Stop.
func NewDirectRevokeFeature(c RevokeConfig) (identityhttp.Feature, error) {
	if !supportsDirectActivation(c.Native) {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	return newRevokeFeature(c, 1)
}

// NewDirectQuorumReadFeature exposes safe status with an explicit zero
// threshold and no reviewers. It does not select a writer or grant authority.
func NewDirectQuorumReadFeature(c QuorumConfig) (identityhttp.Feature, error) {
	if !supportsDirectActivation(c.Native) {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	return newQuorumReadFeature(c, directQuorum)
}
