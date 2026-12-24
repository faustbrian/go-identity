package postgres

import (
	"strings"
	"testing"
)

func TestOrganizationMFAPasswordRecordMigrationSelectsKnownPredecessors(t *testing.T) {
	for _, previous := range []string{"session_record_binding_v7", "session_record_binding_v8", "session_record_binding_v9", "session_record_binding_passkey_mfa_v1", "session_record_binding_trusted_device_v1", "session_record_binding_password_mfa_v1", "session_record_binding_security_key_mfa_v1", "session_record_binding_phone_otp_mfa_v1"} {
		history, err := (OrganizationMFAPasswordRecordMigrationSource{Schema: "session_store", Version: 50, PreviousConstraint: previous}).Load(t.Context())
		if err != nil || len(history) != 3 {
			t.Fatal("known predecessor refused", previous, err)
		}
		expand := history[0].UpSQL()
		if !strings.Contains(expand, previous) || !strings.Contains(expand, "session_record_binding_organization_mfa_password_v1") || strings.Contains(expand, "security_key_mfa_v1 CHECK") || !strings.Contains(history[2].UpSQL(), "DROP CONSTRAINT "+previous+";") {
			t.Fatal("expansion does not extend the named predecessor", previous)
		}
	}
	for _, bad := range []OrganizationMFAPasswordRecordMigrationSource{
		{Schema: "session_store", Version: 50, PreviousConstraint: "session_record_binding_v6"},
		{Schema: "session_store", Version: 50},
		{Schema: "session_store", PreviousConstraint: "session_record_binding_password_mfa_v1"},
		{Schema: "bad schema", Version: 50, PreviousConstraint: "session_record_binding_password_mfa_v1"},
	} {
		if _, err := bad.Load(t.Context()); err == nil {
			t.Fatal("invalid organization MFA password migration admitted", bad)
		}
	}
}

func TestOrganizationMFAPasswordRecordBranchRequiresTOTPBearerOrganization(t *testing.T) {
	branch, err := organizationMFAPasswordRecordBranch()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"'Organization'->'Present'='true'::jsonb", "record->>'Schema'='11'", "NOT record ? 'CSRF'", "record->'MFA'->>'Method'='totp'", "NOT record ? 'TrustedDevice'"} {
		if !strings.Contains(branch, want) {
			t.Fatal("branch lost", want)
		}
	}
	if strings.Contains(branch, "'Organization'->'Present'='false'") {
		t.Fatal("branch still requires an empty organization")
	}
}
