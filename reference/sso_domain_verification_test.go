package reference

import (
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func TestSSODomainVerificationRequiresExplicitNativeAndHTTPSelection(t *testing.T) {
	if err := validateSSODomainVerificationSelection(StoreConfiguration{}); err != nil {
		t.Fatal("unselected graph changed", err)
	}
	if err := validateSSODomainVerificationSelection(StoreConfiguration{HTTPSSODomainVerification: &HTTPSSODomainVerificationConfiguration{}}); err == nil {
		t.Fatal("HTTP selected without native provider-bound owner")
	}
	if service, err := (FeatureSet{}).SSODomains(); err == nil || service != nil {
		t.Fatal("unselected feature exposed native domain authority")
	}
	for _, server := range []*Server{nil, {}} {
		features, err := server.appendSSODomainVerificationFeature(nil, identityhttp.NetworkConfig{})
		if err != nil || len(features) != 0 {
			t.Fatal("unselected server changed HTTP contribution", err)
		}
	}
}
