package reference

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestTrustedDeviceListingRequiresSelectedTOTPInventory(t *testing.T) {
	c := StoreConfiguration{MFAEnrollment: &MFAEnrollmentConfiguration{TrustedDeviceListing: true}}
	listing, err := composeMFAListing(c, nil, nil, nil, nil)
	var invalid identity.InvalidInputError
	if !errors.As(err, &invalid) || listing != nil {
		t.Fatal("explicit device inventory without factor listing was silently ignored", err)
	}
}
