package reference

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
)

func TestOrganizationCookieReadSelectionRejectsUnselectedOwners(t *testing.T) {
	for _, tt := range []struct {
		name    string
		profile OrganizationCookieReadProfile
		get     bool
	}{
		{name: "unknown profile", get: true},
		{name: "no selected operation", profile: OrganizationReadPasskey},
		{name: "no passkey owner", profile: OrganizationReadPasskey, get: true},
		{name: "no social OAuth owner", profile: OrganizationReadSocialOAuth, get: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// These are selection-time checks; the empty handle must not be used.
			config := StoreConfiguration{
				OTP: &OTPSendConfiguration{}, Session: &SessionConfiguration{}, HTTPRate: &HTTPRateConfiguration{},
			}
			deps := ReferenceDependencies{PostgreSQL: &database.Pool{}}
			_, err := ComposeStoresWithOrganizationCookieReads(config, deps, OrganizationCookieReadConfiguration{Profile: tt.profile, Get: tt.get})
			var invalid identity.InvalidInputError
			if !errors.As(err, &invalid) || invalid.Field != "reference_http_organization_cookie_reads" {
				t.Fatalf("unselected organization cookie read reached graph construction: %v", err)
			}
		})
	}
}
