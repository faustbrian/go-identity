package passwordpostgres

import (
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	primitive "github.com/faustbrian/go-password/v2"
)

// Only the two closed joint-custody profiles may share version-one persistence.
// Proof admission and one-use consumption remain with the selected native owner.
func firstPasswordMaterialProfile(c identity.Command) (identity.FeatureCommandSpec, kernel.FeatureRegistration, primitive.EncodedHash, bool) {
	if s, metadata := c.PasswordFirstSetFeature(); metadata {
		hash, _, _, custody := c.PasswordFirstSetCustody()
		registration := kernel.FirstPasswordRegistration()
		if custody && s.Operation == registration.Operation {
			return s, registration, hash, true
		}
		return identity.FeatureCommandSpec{}, kernel.FeatureRegistration{}, primitive.EncodedHash{}, false
	}
	if s, metadata := c.OAuthFirstPasswordFeature(); metadata {
		hash, _, _, custody := c.OAuthFirstPasswordCustody()
		registration := kernel.OAuthFirstPasswordRegistration()
		if custody && s.Operation == registration.Operation {
			return s, registration, hash, true
		}
	}
	return identity.FeatureCommandSpec{}, kernel.FeatureRegistration{}, primitive.EncodedHash{}, false
}
