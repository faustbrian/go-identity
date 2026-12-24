package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestMFAClockLeadMigrationStagesAndLocks(t *testing.T) {
	history, err := (MFAClockLeadMigrationSource{Schema: "session_store", Version: 90}).Load(t.Context())
	if err != nil || len(history) != 3 {
		t.Fatal(err)
	}
	for i, want := range []string{"ACCESS EXCLUSIVE", "SHARE UPDATE EXCLUSIVE", "ACCESS EXCLUSIVE"} {
		sql := history[i].UpSQL()
		if int(history[i].Version()) != 90+i || !strings.Contains(sql, "lock_timeout = '2s'") || !strings.Contains(sql, "IN "+want+" MODE") || strings.Contains(sql, "@") {
			t.Fatal("stage lock, version or placeholder", i)
		}
	}
	expand, validate, cutover := history[0].UpSQL(), history[1].UpSQL(), history[2].UpSQL()
	if !strings.Contains(expand, "ADD CONSTRAINT session_record_binding_clock_lead_v1 CHECK (%s) NOT VALID") || strings.Contains(expand, "VALIDATE CONSTRAINT") || strings.Contains(expand, "DROP CONSTRAINT") {
		t.Fatal("expansion must only add NOT VALID")
	}
	for _, want := range []string{"requires OAuthMFAMigrationSource, or record binding v9, passkey_mfa_v1 or trusted_device_v1", "requires MFAOTPRecordMigrationSource", "session_credential_continuation_v6", "session_credential_continuation_trusted_device_v1"} {
		if !strings.Contains(expand, want) {
			t.Fatal("expansion lost an install-order refusal", want)
		}
	}
	if !strings.Contains(validate, "VALIDATE CONSTRAINT session_record_binding_clock_lead_v1") || strings.Contains(validate, "DROP CONSTRAINT") {
		t.Fatal("validation changed")
	}
	if !strings.Contains(cutover, "DROP CONSTRAINT IF EXISTS %I") || !strings.Contains(cutover, "RENAME CONSTRAINT") || !strings.Contains(validate, "VALIDATE CONSTRAINT session_record_binding_clock_lead_guard_v1") {
		t.Fatal("cutover changed")
	}
	for _, bad := range []MFAClockLeadMigrationSource{{Schema: "session_store"}, {Schema: "bad schema", Version: 90}} {
		if _, err := bad.Load(t.Context()); err == nil {
			t.Fatal("invalid clock-lead migration admitted", bad)
		}
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := (MFAClockLeadMigrationSource{Schema: "session_store", Version: 90}).Load(cancelled); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation lost", err)
	}
}

// The lead in the generated SQL is identity.MaximumStampLead.
func TestMFAClockLeadClausesDeriveTheLead(t *testing.T) {
	if identity.MaximumStampLead != 5*time.Second {
		t.Fatal("update the expected literals with identity.MaximumStampLead")
	}
	clauses := mfaClockLeadClauses(identity.MaximumStampLead)
	if len(clauses) != 4 || !strings.Contains(clauses[0][1], "+ '00:00:05'::interval))") || !strings.Contains(clauses[1][1], "'00:05:05'::interval)") ||
		!strings.Contains(clauses[2][1], "+ '00:00:05'::interval)") || !strings.Contains(clauses[3][1], "+ '00:05:05'::interval)") || !strings.Contains(clauses[2][0], `COLLATE "C"`) {
		t.Fatal("clause literals", clauses)
	}
}
