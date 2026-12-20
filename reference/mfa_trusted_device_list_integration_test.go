//go:build integration

package reference_test

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

func TestReferenceTrustedDeviceListingFromRealPasswordTOTP(t *testing.T) {
	for _, selected := range []bool{false, true} {
		name := "unchanged-default"
		if selected {
			name = "selected-native-inventory"
		}
		t.Run(name, func(t *testing.T) {
			fixture := &referenceTrustedDeviceListingFixture{selected: selected}
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
				postgresBaseline: true, mfaEnrollment: true, activeStepUp: true,
				trustedDeviceRevokeStepUp: true, passwordMFA: true,
				passwordTOTPTrustedDevice: &referencePasswordTOTPTrustedDeviceFixture{trustRequested: true},
				trustedDeviceRevocation:   &referenceTrustedDeviceRevokeFixture{},
				trustedDeviceListing:      fixture,
			}, true)
			if fixture.observations == 0 {
				t.Fatal("device inventory was never checked after genuine password/TOTP issuance")
			}
		})
	}
}

func TestReferenceCombinedOTPTrustedDeviceListing(t *testing.T) {
	fixture := &referenceTrustedDeviceListingFixture{selected: true, combinedOTP: true}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, activeStepUp: true,
		trustedDeviceRevokeStepUp: true, passwordMFA: true,
		passwordTOTPTrustedDevice: &referencePasswordTOTPTrustedDeviceFixture{trustRequested: true},
		trustedDeviceRevocation:   &referenceTrustedDeviceRevokeFixture{},
		trustedDeviceListing:      fixture,
	}, true)
	if fixture.observations == 0 {
		t.Fatal("combined inventory was never checked")
	}
}

type referenceTrustedDeviceListingContextKey struct{}

type referenceTrustedDeviceListingFixture struct {
	selected     bool
	combinedOTP  bool
	observations int
}

func (f *referenceTrustedDeviceListingFixture) configure(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	if c.MFAEnrollment == nil || c.MFAEnrollment.TrustedDeviceRevoke == nil || c.PasswordSignin == nil || c.PasswordSignin.TrustedDevice == nil {
		t.Fatal("device inventory fixture requires actual native issuance and indexed revocation owners")
	}
	c.MFAEnrollment.Listing = true
	c.MFAEnrollment.TrustedDeviceListing = f.selected
	if f.combinedOTP {
		c.MFAOTPEnrollment = referenceMFAOTPEnrollmentConfig(t, c, 3)
		c.MFAOTPEnrollment.Listing = true
	}
}

func (f *referenceTrustedDeviceListingFixture) prove(t *testing.T, ctx context.Context, stores liveStores, features reference.FeatureSet, client *http.Client, base, origin string, factor mfa.FactorID, secret []byte, bearer string) {
	t.Helper()
	listing, err := features.MFAListing()
	if err != nil {
		t.Fatal("selected factor inventory unavailable", err)
	}
	token, err := session.ParseToken(bearer)
	if err != nil {
		t.Fatal("original authenticated listing credential unavailable")
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	current, err := sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
	if err != nil || !current.Authenticated {
		t.Fatal("original authenticated listing session unavailable", err)
	}
	owner, err := current.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	issued := issueReferenceTrustedDeviceRevokeDevice(t, ctx, stores, client, base, origin, factor, secret, owner.UserID)
	request := mfa.ListRequest{TenantID: otpTenant, Credential: credential, CorrelationID: "reference-device-list"}
	listed, err := listing.List(ctx, request)
	if err != nil || len(listed.Factors) != 1 || listed.Factors[0].ID != factor || listed.Factors[0].State != mfa.FactorActive || listed.RecoveryCodeCount != 10 {
		t.Fatal("device selection lost original factor/recovery inventory", err)
	}
	var id mfa.TrustedDeviceID
	var expires time.Time
	var version uint64
	if err := stores.pool.Raw().QueryRow(ctx, `SELECT device_id,expires_at,version FROM identity_mfa.trusted_devices WHERE tenant_id=$1 AND factor_id=$2 AND state='active'`, otpTenant, string(factor)).Scan(&id, &expires, &version); err != nil || id != issued {
		t.Fatal("genuine completion did not retain the expected active native device", err)
	}
	if f.selected {
		if len(listed.TrustedDevices) != 1 || listed.TrustedDevices[0].ID != id || !listed.TrustedDevices[0].ExpiresAt.Equal(expires) || listed.TrustedDevices[0].Version != version || listed.TrustedDevices[0].Label != "" || !listed.TrustedDevices[0].LastUsedAt.IsZero() {
			t.Fatal("explicit inventory did not disclose exactly the original safe native device metadata")
		}
	} else if len(listed.TrustedDevices) != 0 {
		t.Fatal("default factor listing silently enabled native device inventory")
	}
	if f.combinedOTP {
		proveReferenceCombinedOTPTrustedDeviceListing(t, ctx, stores, listing, request, listed, owner.UserID, factor)
		f.observations++
		return
	}
	request.TenantID = "AAAAAAAAAAAAAAAAAAAAAg"
	foreign, err := listing.List(ctx, request)
	var unavailable identity.UnavailableError
	if !errors.As(err, &unavailable) || len(foreign.Factors) != 0 || len(foreign.TrustedDevices) != 0 || foreign.RecoveryCodeCount != 0 {
		t.Fatal("foreign tenant disclosed device or factor metadata", err)
	}
	f.observations++
}

// The selected mutation owners still enroll one active factor. Use a retained
// revoked OTP metadata fixture alongside genuine TOTP/device state, without
// manufacturing any additional authenticator or changing the factor generation.
func proveReferenceCombinedOTPTrustedDeviceListing(t *testing.T, ctx context.Context, stores liveStores, listing mfa.FactorListingService, request mfa.ListRequest, original mfa.ListResult, user identity.UserID, factor mfa.FactorID) {
	t.Helper()
	otpID, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	inserted, err := stores.pool.Raw().Exec(ctx, `INSERT INTO identity_mfa.otp_factors
 (tenant_id,user_id,factor_id,state,enrollment_version,row_version,channel,created_command_id,created_purpose,created_at,enrollment_expires_at)
 SELECT tenant_id,user_id,$4,3,1,1,'email',created_command_id,created_purpose,created_at,enrollment_expires_at
 FROM identity_mfa.totp_factors WHERE tenant_id=$1 AND user_id=$2 AND factor_id=$3`, otpTenant, string(user), string(factor), string(otpID))
	if err != nil || inserted.RowsAffected() != 1 {
		t.Fatal("retained OTP metadata fixture", err)
	}
	defer func() {
		if _, err := stores.pool.Raw().Exec(ctx, `DELETE FROM identity_mfa.otp_factors WHERE tenant_id=$1 AND factor_id=$2`, otpTenant, string(otpID)); err != nil {
			t.Error("retained OTP metadata cleanup", err)
		}
		if _, err := stores.pool.Raw().Exec(ctx, `DELETE FROM identity_mfa.factor_references WHERE tenant_id=$1 AND factor_id=$2`, otpTenant, string(otpID)); err != nil {
			t.Error("retained OTP reference cleanup", err)
		}
	}()
	combined, err := listing.List(ctx, request)
	if err != nil || len(combined.Factors) != 2 || len(combined.TrustedDevices) != 1 || combined.RecoveryCodeCount != original.RecoveryCodeCount {
		t.Fatal("selected combined inventory lost factor, device, or recovery metadata", err)
	}
	if combined.TrustedDevices[0] != original.TrustedDevices[0] {
		t.Fatal("combined inventory changed safe device metadata")
	}
	seenTOTP, seenOTP := false, false
	for _, item := range combined.Factors {
		switch item.ID {
		case factor:
			if seenTOTP || item != original.Factors[0] {
				t.Fatal("combined inventory changed safe TOTP metadata")
			}
			seenTOTP = true
		case mfa.FactorID(otpID):
			if seenOTP || item.Method != "otp" || item.State != mfa.FactorRevoked || item.Version != 1 || item.Label != "" || !item.LastUsedAt.IsZero() {
				t.Fatal("combined inventory lost retained OTP metadata")
			}
			seenOTP = true
		default:
			t.Fatal("combined inventory returned an unexpected factor")
		}
	}
	if !seenOTP || !seenTOTP {
		t.Fatal("combined inventory omitted a selected factor")
	}
}
