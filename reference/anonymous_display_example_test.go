package reference_test

import "github.com/faustbrian/go-identity/reference"

func ExampleAnonymousUpgradeConfiguration() {
	// Start with an otherwise fully configured graph. Its actual guest signin
	// must already use a distinct admitted Public display schema; permanent
	// signup retains its existing schema and complete target document.
	selectTransfer := func(config reference.StoreConfiguration) reference.StoreConfiguration {
		anonymous := *config.Anonymous
		upgrade := *anonymous.Upgrade
		upgrade.DisplayNameTransfer = true
		// Keep this history selection when later setting runtime transfer false.
		upgrade.DisplayNameTransferHistory = true
		anonymous.Upgrade = &upgrade
		config.Anonymous = &anonymous
		return config
	}
	_ = selectTransfer
}
