package reference

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-sso"
)

func TestEnterpriseSSODiscoveryRequiresNativeSelection(t *testing.T) {
	c := StoreConfiguration{EnterpriseOIDC: &EnterpriseOIDCConfiguration{},
		Session: &SessionConfiguration{}, Organization: &OrganizationConfiguration{}, OTP: &OTPSendConfiguration{}}
	if err := validateEnterpriseOIDCSelection(c); err != nil {
		t.Fatal("ordinary enterprise configuration unexpectedly requires discovery", err)
	}
	c.HTTPEnterpriseOIDC = &HTTPEnterpriseOIDCConfiguration{Discovery: true}
	if err := validateEnterpriseOIDCSelection(c); err == nil {
		t.Fatal("browser discovery accepted absent native policy")
	}
}

func TestEnterpriseSSODiscoveryRequestRedactsBrowserCustody(t *testing.T) {
	r := SSODiscoveryRequest{TenantID: "private-tenant", DeviceID: "private-device",
		Input: sso.DiscoverRequest{EmailOrDomain: "private@example.invalid"}}
	for _, verb := range []string{"%v", "%+v", "%#v"} {
		if output := fmt.Sprintf(verb, r); strings.Contains(output, "private") {
			t.Fatal("request formatting disclosed browser custody")
		}
	}
	if _, err := json.Marshal(r); !errors.Is(err, sso.ErrSensitiveSerialization) {
		t.Fatal("request allowed implicit custody serialization", err)
	}
}

func TestEnterpriseSSODiscoveryDeniesUninitializedGraph(t *testing.T) {
	_, err := (FeatureSet{}).DiscoverSSO(t.Context(), SSODiscoveryRequest{})
	var invalid identity.InvalidInputError
	if !errors.As(err, &invalid) {
		t.Fatal("zero graph did not fail closed", err)
	}
}

func TestEnterpriseSSODiscoveryChecksGraphLifetimeBeforeLookup(t *testing.T) {
	for _, state := range []*storeState{
		{features: &featureState{composed: true}},
		{closed: true, features: &featureState{composed: true, ready: true}},
	} {
		_, err := (FeatureSet{state: state}).DiscoverSSO(t.Context(), SSODiscoveryRequest{})
		var unavailable identity.UnavailableError
		if !errors.As(err, &unavailable) {
			t.Fatal("unavailable graph admitted discovery", err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := (FeatureSet{state: &storeState{}}).DiscoverSSO(ctx, SSODiscoveryRequest{}); !errors.Is(err, context.Canceled) {
		t.Fatal("discovery discarded caller cancellation", err)
	}
}
