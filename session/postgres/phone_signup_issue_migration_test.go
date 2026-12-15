package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestPhoneSignupIssuanceMigrationPreservesInstalledPurposePredicate(t *testing.T) {
	for _, predecessor := range []string{"session_issuances_purpose_v2", "session_issuances_purpose_phone_otp_v1", "session_issuances_purpose_sso_saml_idp_v1", "session_issuances_purpose_device_use_v1", "session_issuances_purpose_session_transfer_v1"} {
		t.Run(predecessor, func(t *testing.T) {
			source := PhoneSignupIssuanceMigrationSource{Schema: "session_store", Version: 120, ValidationVersion: 121, PreviousConstraint: predecessor}
			steps, err := source.Load(t.Context())
			if err != nil || len(steps) != 2 {
				t.Fatal("phone signup history did not retain separate expansion/validation", err)
			}
			for _, required := range []string{"SET LOCAL lock_timeout = '5s'", "pg_catalog.pg_get_expr(c.conbin,c.conrelid)", "c.conname='" + predecessor + "'", "AND c.convalidated", "c.conkey=ARRAY[a.attnum]", "session_issuances_purpose_phone_signup_v1 CHECK ((%s) OR purpose=%L) NOT VALID", "'identity.phone.verify'"} {
				if !strings.Contains(steps[0].UpSQL(), required) {
					t.Fatalf("expansion omitted %q", required)
				}
			}
			if strings.Contains(steps[0].UpSQL(), "VALIDATE CONSTRAINT") || steps[0].DownSQL() != "" || steps[1].DownSQL() != "" {
				t.Fatal("expansion scanned old records or allowed destructive rollback")
			}
			if !strings.Contains(steps[1].UpSQL(), "VALIDATE CONSTRAINT session_issuances_purpose_phone_signup_v1") {
				t.Fatal("separate validation did not select exact new constraint")
			}
		})
	}
}

func TestPhoneSignupIssuanceMigrationRejectsUnknownHistory(t *testing.T) {
	valid := PhoneSignupIssuanceMigrationSource{Schema: "session_store", Version: 120, ValidationVersion: 121, PreviousConstraint: "session_issuances_purpose_phone_otp_v1"}
	for _, source := range []PhoneSignupIssuanceMigrationSource{{}, {Schema: "session_store", Version: 120, ValidationVersion: 121, PreviousConstraint: "arbitrary_check"}, {Schema: "session_store", Version: 120, ValidationVersion: 121, PreviousConstraint: "session_issuances_purpose_phone_signup_v1"}, {Schema: "session_store", Version: 120, ValidationVersion: 120, PreviousConstraint: valid.PreviousConstraint}} {
		if steps, err := source.Load(t.Context()); err == nil || steps != nil {
			t.Fatal("invalid migration history admitted")
		}
	}
	if steps, err := valid.Load(nil); err == nil || steps != nil {
		t.Fatal("nil migration context admitted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if steps, err := valid.Load(ctx); !errors.Is(err, context.Canceled) || steps != nil {
		t.Fatal("migration lost cancellation", err)
	}
}
