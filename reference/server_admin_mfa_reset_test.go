package reference

import (
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
)

func TestAdminMFAResetHTTPSelectionIsIndependentAndFailClosed(t *testing.T) {
	if state, err := composeAdminMFAResetHTTP(StoreConfiguration{}, nil, nil, nil, nil); state != nil || err != nil {
		t.Fatal("unselected HTTP altered graph", err)
	}
	var invalid identity.InvalidInputError
	for name, timeout := range map[string]time.Duration{"in bounds": time.Second, "zero": 0, "too long": 6 * time.Second} {
		selected := StoreConfiguration{HTTPAdminMFAReset: &HTTPAdminMFAResetConfiguration{TrustedOrigins: []identityhttp.Origin{"https://login.example"}, Timeout: timeout}}
		if state, err := composeAdminMFAResetHTTP(selected, nil, nil, nil, nil); state != nil || !errors.As(err, &invalid) {
			t.Fatal("HTTP selection invented native/session/quota owners", name, err)
		}
	}
	server := &Server{state: &storeState{features: &featureState{}}}
	if config, err := server.adminMFAResetHTTPConfig(identityhttp.NetworkConfig{}, FeatureSet{state: server.state}); config != nil || err != nil {
		t.Fatal("unselected HTTP produced an adapter", err)
	}
	if feature, err := server.mfaFeature(identityhttp.NetworkConfig{}, FeatureSet{state: server.state}); feature != nil || err != nil {
		t.Fatal("unselected reset changed existing empty MFA selection", err)
	}
}

func TestAdminMFAResetHTTPConfigurationDoesNotExportCustody(t *testing.T) {
	config := HTTPAdminMFAResetConfiguration{AdminNamespace: "sensitive-namespace", AdminKey: [32]byte{1}}
	if fmt.Sprintf("%+v", config) != "reference.HTTPAdminMFAResetConfiguration(redacted)" {
		t.Fatal("configuration formatting disclosed deployment custody")
	}
	if wire, err := json.Marshal(config); err == nil || len(wire) != 0 {
		t.Fatal("configuration exported JSON")
	}
	if wire, err := config.MarshalText(); err == nil || len(wire) != 0 {
		t.Fatal("configuration exported text")
	}
}
