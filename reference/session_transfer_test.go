package reference

import (
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func TestReferenceSessionTransferDoesNotSelectWithoutActualOwners(t *testing.T) {
	if got, err := composeSessionTransfer(StoreConfiguration{}, ReferenceDependencies{}, nil, nil); got != nil || err != nil {
		t.Fatal("an absent transfer selection changed ordinary composition", err)
	}
	c := StoreConfiguration{HTTPSession: &HTTPSessionConfiguration{Transfer: &HTTPSessionTransferConfiguration{TargetOrigin: "https://transfer.example"}}}
	if got, err := composeSessionTransfer(c, ReferenceDependencies{}, nil, nil); got != nil || err == nil {
		t.Fatal("an incomplete selection exposed session-transfer authority")
	}
}

func TestReferenceSessionTransferRequiresSeparateCookieHostsInOneTenant(t *testing.T) {
	c := identityhttp.NetworkConfig{TenantHosts: []identityhttp.TenantHost{
		{Host: "source.example", TenantID: "tenant-a"}, {Host: "target.example", TenantID: "tenant-a"},
		{Host: "other.example", TenantID: "tenant-b"},
	}}
	for _, variant := range []struct {
		origin identityhttp.Origin
		allow  bool
	}{{"https://target.example", true}, {"https://source.example:444", false}, {"https://other.example", false}, {"https://unmapped.example", false}} {
		if got := transferOriginPairAllowed(c, "https://source.example", variant.origin); got != variant.allow {
			t.Fatal("target must be mapped to the same tenant on a separate cookie host", variant.origin)
		}
	}
}
