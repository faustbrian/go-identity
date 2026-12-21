package reference_test

import (
	oauthpg "github.com/faustbrian/go-identity/oauth/postgres"
	"github.com/faustbrian/go-identity/reference"
)

// Select the operator-registered connection epoch, not an issuer claim or
// browser-selected provider. Other graph policy remains unchanged.
func ExampleOneTapConfiguration_providerAuthority() {
	selectEpoch := func(config *reference.OneTapConfiguration, authority *oauthpg.ProviderAuthority, key oauthpg.ProviderAuthorityKey, epoch uint64) error {
		selected, err := oauthpg.NewOneTapProviderAuthority(authority, key, epoch)
		if err != nil {
			return err
		}
		config.DirectAssertion = true
		config.Start.ProviderAuthority = selected
		return nil
	}
	_ = selectEpoch // The application supplies its already configured graph.
}
