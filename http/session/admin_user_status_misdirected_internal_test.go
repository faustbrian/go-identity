package sessionhttp

import "testing"

// The misdirected-request error names its class without host details.
func TestAdminStatusMisdirectedNamesItsClass(t *testing.T) {
	if got := (adminStatusMisdirected{}).Error(); got != "identity.http.misdirected_request" {
		t.Fatal("misdirected error text changed", got)
	}
}
