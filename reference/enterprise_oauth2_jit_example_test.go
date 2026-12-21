package reference_test

import (
	"fmt"

	identifier "github.com/faustbrian/go-identifier/v2"
	"github.com/faustbrian/go-identity/email"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
)

func ExampleEnterpriseOAuth2JITConfiguration() {
	profile, err := identifier.NewNormalizationProfile(identifier.NormalizationProfileSpec{
		ID: "email-v1", Version: 1, Unicode: identifier.UnicodeNormalizationNFC, CaseFold: true, MaximumBytes: 254,
	})
	if err != nil {
		panic(err)
	}
	parser, err := email.NewAddressParser(email.AddressPolicy{MaximumBytes: 254, Canonicalization: profile})
	if err != nil {
		panic(err)
	}
	// Illustrative tenant settings only; use the existing directory's retained
	// comparison/key configuration in the configured application graph.
	policy := &reference.EnterpriseOAuth2JITConfiguration{Address: parser, PolicyVersion: 1,
		Directory: kernel.SSOOAuth2JITDomainConfig{ComparisonProfile: "canonical-email-v1", CurrentIdentifierKeyVersion: 1,
			RetainedIdentifierKeys: map[uint32][32]byte{1: {1}}}}
	selected := reference.EnterpriseOAuth2Configuration{JIT: policy}
	fmt.Println(selected.JIT)
	selected.JIT, selected.RetainJITHistory = nil, true
	fmt.Println("linked-only:", selected.JIT == nil, "retain installed history:", selected.RetainJITHistory)
	// Output:
	// reference.EnterpriseOAuth2JITConfiguration(redacted)
	// linked-only: true retain installed history: true
}
