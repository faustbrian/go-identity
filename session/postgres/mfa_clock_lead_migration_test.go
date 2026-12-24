package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestMFAClockLeadMigrationSelectsKnownPredecessors(t *testing.T) {
	for previous := range mfaClockLeadPredecessors {
		history, err := (MFAClockLeadMigrationSource{Schema: "session_store", Version: 90, PreviousConstraint: previous}).Load(t.Context())
		if err != nil || len(history) != 3 {
			t.Fatal("known predecessor refused", previous, err)
		}
		for i, want := range []string{"ACCESS EXCLUSIVE", "SHARE UPDATE EXCLUSIVE", "ACCESS EXCLUSIVE"} {
			sql := history[i].UpSQL()
			if int(history[i].Version()) != 90+i || !strings.Contains(sql, "lock_timeout = '2s'") || !strings.Contains(sql, "IN "+want+" MODE") {
				t.Fatal("stage lock or version changed", previous, i)
			}
		}
		if !strings.Contains(history[0].UpSQL(), "ADD CONSTRAINT session_record_binding_clock_lead_v1 CHECK (%s) NOT VALID") || strings.Contains(history[0].UpSQL(), "VALIDATE CONSTRAINT") {
			t.Fatal("expansion validates or is not NOT VALID", previous)
		}
		if !strings.Contains(history[1].UpSQL(), "VALIDATE CONSTRAINT session_record_binding_clock_lead_v1") || !strings.Contains(history[2].UpSQL(), "DROP CONSTRAINT IF EXISTS "+previous+";") {
			t.Fatal("validation or cutover lost", previous)
		}
	}
	for _, bad := range []MFAClockLeadMigrationSource{
		{Schema: "session_store", Version: 90, PreviousConstraint: "session_record_binding_v6"},
		{Schema: "session_store", Version: 90, PreviousConstraint: mfaClockLeadConstraint},
		{Schema: "session_store", Version: 90},
		{Schema: "session_store", PreviousConstraint: "session_record_binding_v9"},
		{Schema: "bad schema", Version: 90, PreviousConstraint: "session_record_binding_v9"},
	} {
		if _, err := bad.Load(t.Context()); err == nil {
			t.Fatal("invalid clock-lead migration admitted", bad)
		}
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := (MFAClockLeadMigrationSource{Schema: "session_store", Version: 90, PreviousConstraint: "session_record_binding_v9"}).Load(cancelled); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation lost", err)
	}
}

// The lead in the generated SQL is identity.MaximumStampLead.
func TestMFAClockLeadClausesDeriveTheLead(t *testing.T) {
	if identity.MaximumStampLead != 5*time.Second {
		t.Fatal("update the expected literals with identity.MaximumStampLead")
	}
	clauses := mfaClockLeadClauses(identity.MaximumStampLead)
	if !strings.Contains(clauses[0][1], "+ '00:00:05'::interval))") || !strings.Contains(clauses[1][0], "'00:05:00'::interval)") || !strings.Contains(clauses[1][1], "'00:05:05'::interval)") {
		t.Fatal("clause literals", clauses)
	}
}

func TestMFAClockLeadMigrationLeavesNoPlaceholders(t *testing.T) {
	history, err := (MFAClockLeadMigrationSource{Schema: "session_store", Version: 90, PreviousConstraint: "session_record_binding_v9"}).Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range history {
		if strings.Contains(step.UpSQL(), "@") {
			t.Fatal("unreplaced placeholder", step.Name())
		}
	}
}
