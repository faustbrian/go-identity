package reference

import (
	"errors"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func clockLeadRecordHistory(namespace, schema, constraint string) migrationHistory {
	return migrationHistory{namespace: namespace, owners: map[migrations.Version]ModuleID{1: "identity/session/postgres"},
		guards: []migrationGuard{{version: 1, schema: schema, constraints: []string{"sessions." + constraint, "sessions.session_credential_continuation_v4"}}}}
}

func TestMFAClockLeadCatalogFollowsTheLastRecordCheck(t *testing.T) {
	for _, previous := range mfaClockLeadPredecessors {
		t.Run(previous, func(t *testing.T) {
			catalog := []migrationHistory{
				clockLeadRecordHistory("identity_magiclink_mfa_session", "reference_sessions", "session_record_binding_v6"),
				clockLeadRecordHistory("selected", "reference_sessions", previous),
			}
			got, err := mfaClockLeadMigrationCatalog(t.Context(), catalog)
			if err != nil || len(got) != 3 {
				t.Fatal("clock-lead history not appended after the record predecessors", err)
			}
			last := got[2]
			if last.namespace != mfaClockLeadHistory || len(last.history) != 3 || len(last.owners) != 3 || mfaClockLeadCatalogSchema(got) != "reference_sessions" {
				t.Fatal("clock-lead history lost its three owned stages or schema")
			}
			if !reflect.DeepEqual(last.guards[0].constraints, []string{"sessions.session_record_binding_clock_lead_v1"}) {
				t.Fatal("clock-lead guard is not its replacement", last.guards)
			}
			guards := mfaClockLeadReadinessGuards(catalog[1].guards, "reference_sessions")
			if !reflect.DeepEqual(guards[0].constraints, []string{"sessions.session_record_binding_clock_lead_v1", "sessions.session_credential_continuation_v4"}) {
				t.Fatal("readiness still requires the dropped record CHECK", guards)
			}
			if !reflect.DeepEqual(catalog[1].guards[0].constraints, []string{"sessions." + previous, "sessions.session_credential_continuation_v4"}) {
				t.Fatal("readiness changed the historical guard")
			}
		})
	}
}

func TestMFAClockLeadCatalogLeavesCatalogsWithoutAnMFAPrimary(t *testing.T) {
	for _, catalog := range [][]migrationHistory{
		nil,
		{clockLeadRecordHistory("identity_magiclink_mfa_session", "reference_sessions", "session_record_binding_v6")},
	} {
		got, err := mfaClockLeadMigrationCatalog(t.Context(), catalog)
		if err != nil || !reflect.DeepEqual(got, catalog) {
			t.Fatal("catalog without an MFA primary record changed", err)
		}
	}
	if guards := mfaClockLeadReadinessGuards([]migrationGuard{{schema: "reference_sessions", constraints: []string{"sessions.session_record_binding_v7"}}}, ""); guards[0].constraints[0] != "sessions.session_record_binding_v7" {
		t.Fatal("readiness rewritten without a clock-lead history")
	}
}

func TestMFAClockLeadCatalogRefusesAmbiguousOrRepeatedHistory(t *testing.T) {
	for name, catalog := range map[string][]migrationHistory{
		"two schemas": {clockLeadRecordHistory("a", "sessions_a", "session_record_binding_v7"), clockLeadRecordHistory("b", "sessions_b", "session_record_binding_v8")},
		"repeated":    {clockLeadRecordHistory("a", "reference_sessions", "session_record_binding_v7"), {namespace: mfaClockLeadHistory}},
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := mfaClockLeadMigrationCatalog(t.Context(), catalog); !errors.As(err, new(identity.InvalidInputError)) || got != nil {
				t.Fatal("ambiguous clock-lead selection admitted", err)
			}
		})
	}
}

// A record history appended after the clock lead names its CHECK. It must not
// change the inputs of any history already applied before the clock lead,
// including the clock lead's own predecessor and so its checksum.
func TestMFAClockLeadSuccessorGuardKeepsOriginalPredecessors(t *testing.T) {
	successor := clockLeadRecordHistory("identity_mfa_recovery_session", "reference_sessions", "session_record_binding_clock_lead_v1")
	successor.guards[0].constraints[1] = "sessions.session_credential_continuation_v5"
	catalog := []migrationHistory{clockLeadRecordHistory("identity_password_mfa_session", "reference_sessions", "session_record_binding_v7"), successor}
	record, continuation := sessionRecordPredecessors(catalog, "reference_sessions")
	if record != "session_record_binding_v7" || continuation != "session_credential_continuation_v5" {
		t.Fatal("successor guard changed the original record predecessor", record, continuation)
	}
	original, err := mfaClockLeadMigrationCatalog(t.Context(), catalog[:1])
	if err != nil {
		t.Fatal(err)
	}
	extended, err := mfaClockLeadMigrationCatalog(t.Context(), catalog)
	if err != nil || len(extended) != 3 {
		t.Fatal("clock-lead history dropped after a successor", err)
	}
	for i, step := range original[1].history {
		if step.Checksum() != extended[2].history[i].Checksum() {
			t.Fatal("clock-lead checksum changed after a successor was enabled")
		}
	}
	stores := StoreSet{state: &storeState{}}
	same, err := stores.withMFAClockLeadSuccessor(t.Context(), catalog, "reference_sessions", "identity_mfa_recovery_session", nil)
	if err != nil || !reflect.DeepEqual(same, catalog) {
		t.Fatal("no installed clock lead must keep the original history", err)
	}
}
