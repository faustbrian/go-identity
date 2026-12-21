package reference_test

import (
	"fmt"

	"github.com/faustbrian/go-identity/reference"
)

func ExampleFeatureSet_LocalizationConfigurationMetadata() {
	var features reference.FeatureSet // Use the deployment's composed FeatureSet.
	if metadata, present := features.LocalizationConfigurationMetadata(); present {
		fmt.Println(metadata.DefaultLocale, metadata.Locales)
	} else {
		fmt.Println("localization configuration unavailable")
	}
	// Output: localization configuration unavailable
}
