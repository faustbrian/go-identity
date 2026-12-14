package mfapostgres

import "testing"

func TestTrustedDeviceListRequiresExplicitNativeOwners(t *testing.T) {
	for _, factors := range []*TOTPListReader{nil, {}} {
		for _, issuer := range []*TrustedDeviceTOTPCompletionIssuer{nil, {}} {
			if reader, err := NewTrustedDeviceListReader(factors, issuer); err == nil || reader != nil {
				t.Fatal("missing selected native owners manufactured device authority")
			}
		}
	}
}
