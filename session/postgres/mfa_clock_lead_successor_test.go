package postgres

import (
	"errors"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestMFAClockLeadSuccessorSourcesRejectUnknownPredecessors(t *testing.T) {
	for name, source := range map[string]migrations.Source{
		"recovery foreign predecessor":      MFARecoveryMigrationSource{Schema: "session_store", Version: 30, PreviousConstraint: "session_record_binding_v7"},
		"otp foreign predecessor":           MFAOTPRecordMigrationSource{Schema: "session_store", Version: 30, PreviousConstraint: "session_record_binding_v8"},
		"passkey lead without continuation": PasskeyMFAMigrationSource{Schema: "session_store", Version: 30, PreviousConstraint: mfaClockLeadConstraint},
		"passkey lead foreign continuation": PasskeyMFAMigrationSource{Schema: "session_store", Version: 30, PreviousConstraint: mfaClockLeadConstraint, PreviousContinuation: "session_credential_continuation_v2"},
		"passkey static with continuation":  PasskeyMFAMigrationSource{Schema: "session_store", Version: 30, PreviousConstraint: "session_record_binding_v9", PreviousContinuation: "session_credential_continuation_v6"},
		"device lead without continuation":  TrustedDeviceRecordMigrationSource{Schema: "session_store", Version: 30, PreviousConstraint: mfaClockLeadConstraint},
		"device static with continuation":   TrustedDeviceRecordMigrationSource{Schema: "session_store", Version: 30, PreviousConstraint: "session_record_binding_v9", PreviousContinuation: "session_credential_continuation_v6"},
		"device lead foreign continuation":  TrustedDeviceRecordMigrationSource{Schema: "session_store", Version: 30, PreviousConstraint: mfaClockLeadConstraint, PreviousContinuation: "session_credential_continuation_trusted_device_v1"},
	} {
		t.Run(name, func(t *testing.T) {
			history, err := source.Load(t.Context())
			if !errors.As(err, new(identity.InvalidInputError)) || history != nil {
				t.Fatal("unknown clock-lead successor predecessor produced history", err)
			}
		})
	}
}

// A successor keeps the clock-lead CHECK's name and adds only lead-relaxed
// cross-clock clauses, never the strict ones the original sources install.
func TestMFAClockLeadSuccessorSourcesKeepTheLeadName(t *testing.T) {
	for name, source := range map[string]migrations.Source{
		"recovery": MFARecoveryMigrationSource{Schema: "session_store", Version: 30, PreviousConstraint: mfaClockLeadConstraint},
		"otp":      MFAOTPRecordMigrationSource{Schema: "session_store", Version: 30, PreviousConstraint: mfaClockLeadConstraint},
		"passkey":  PasskeyMFAMigrationSource{Schema: "session_store", Version: 30, PreviousConstraint: mfaClockLeadConstraint, PreviousContinuation: "session_credential_continuation_v6"},
		"device":   TrustedDeviceRecordMigrationSource{Schema: "session_store", Version: 30, PreviousConstraint: mfaClockLeadConstraint, PreviousContinuation: "session_credential_continuation_passkey_mfa_v1"},
	} {
		t.Run(name, func(t *testing.T) {
			history, err := source.Load(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			var sql strings.Builder
			for _, step := range history {
				sql.WriteString(step.UpSQL())
			}
			all := strings.ReplaceAll(sql.String(), "''", "'")
			for _, strict := range []string{
				"ADD CONSTRAINT session_record_binding_v8", "ADD CONSTRAINT session_record_binding_v9",
				"ADD CONSTRAINT session_record_binding_passkey_mfa_v1", "ADD CONSTRAINT session_record_binding_trusted_device_v1",
				"5 minutes'", "->>'IssuedAt')::timestamptz<=(record->'MFA'->>'VerifiedAt')::timestamptz\n",
			} {
				if strings.Contains(all, strict) {
					t.Fatal("successor reinstalls a strict or superseded record CHECK", strict)
				}
			}
			if !strings.Contains(all, mfaClockLeadConstraint) {
				t.Fatal("successor does not keep the clock-lead CHECK name")
			}
		})
	}
}
