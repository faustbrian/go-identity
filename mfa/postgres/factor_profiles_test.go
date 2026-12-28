package mfapostgres

import (
	"strings"
	"testing"
)

func TestFactorProfilesReferenceOnlySelectedStorage(t *testing.T) {
	for _, c := range []struct {
		profiles    FactorProfiles
		otp, secure bool
	}{{FactorProfiles{}, false, false}, {FactorProfiles{OTP: true}, true, false}, {FactorProfiles{SecurityKeys: true}, false, true}, {FactorProfiles{OTP: true, SecurityKeys: true}, true, true}} {
		for _, sql := range []string{c.profiles.livePendingCountSQL("$3"), c.profiles.livePendingFactorsExistSQL()} {
			if !strings.Contains(sql, "identity_mfa.totp_factors") || strings.Contains(sql, "identity_mfa.otp_factors") != c.otp || strings.Contains(sql, "security_key") != c.secure {
				t.Fatalf("profiles %+v referenced the wrong storage: %s", c.profiles, sql)
			}
		}
	}
	// The ordinary email-OTP reset fence counts only live pending enrollments.
	if emailOTPResetPendingFactorsSQL != `SELECT EXISTS(SELECT 1 FROM identity_mfa.totp_factors WHERE tenant_id=$1 AND user_id=$2 AND state=1 AND enrollment_expires_at>clock_timestamp())
OR EXISTS(SELECT 1 FROM identity_mfa.otp_factors WHERE tenant_id=$1 AND user_id=$2 AND state=1 AND enrollment_expires_at>clock_timestamp())` {
		t.Fatal("unselected reset SQL changed", emailOTPResetPendingFactorsSQL)
	}
}
