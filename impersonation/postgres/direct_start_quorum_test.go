package impersonationpostgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
)

func TestDirectQuorumProjectsOnlyReviewerFreeRetainedState(t *testing.T) {
	started := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	grant := impersonation.GrantID("AAAAAAAAAAAAAAAAAAAAAQ")
	for _, test := range []struct {
		name             string
		state            impersonation.Status
		version          int16
		stopped, revoked bool
		at               time.Time
		want             impersonation.Status
	}{
		{"active", impersonation.StatusActive, 1, false, false, started, impersonation.StatusActive},
		{"before exclusive expiry", impersonation.StatusActive, 1, false, false, started.Add(2*time.Minute - time.Nanosecond), impersonation.StatusActive},
		{"exact exclusive expiry", impersonation.StatusActive, 1, false, false, started.Add(2 * time.Minute), impersonation.StatusExpired},
		{"elapsed active", impersonation.StatusActive, 1, false, false, started.Add(time.Hour), impersonation.StatusExpired},
		{"retained expired", impersonation.StatusExpired, 2, false, false, started.Add(2 * time.Minute), impersonation.StatusExpired},
		{"stopped stays stopped", impersonation.StatusStopped, 2, true, false, started.Add(time.Hour), impersonation.StatusStopped},
		{"revoked stays revoked", impersonation.StatusRevoked, 2, false, true, started.Add(time.Hour), impersonation.StatusRevoked},
	} {
		t.Run(test.name, func(t *testing.T) {
			values := directQuorumStoredValues()
			values[8], values[9] = sql.NullString{String: string(test.state), Valid: true}, sql.NullInt16{Int16: test.version, Valid: true}
			values[15], values[17] = test.revoked, test.stopped
			rows := &directActivationRows{values: [][]any{values}}
			got, err := decodeDirectQuorumSnapshot(t.Context(), rows, grant, test.at)
			if err != nil || got.GrantID != grant || got.Status != test.want || got.RequiredApprovals != 0 || got.Approvals == nil || len(got.Approvals) != 0 || got.version != uint64(test.version) || !rows.closed {
				t.Fatalf("direct observation = %#v, closed=%t, error=%v", got, rows.closed, err)
			}
			wire, err := json.Marshal(got)
			want := `{"grantID":"AAAAAAAAAAAAAAAAAAAAAQ","requiredApprovals":0,"approvals":[],"status":"` + string(test.want) + `"}`
			if err != nil || string(wire) != want {
				t.Fatal("direct observation exposed metadata or invented reviewer evidence", string(wire), err)
			}
			got.Approvals = append(got.Approvals, QuorumApproval{ApproverID: "local-copy"})
			again, err := decodeDirectQuorumSnapshot(t.Context(), &directActivationRows{values: [][]any{values}}, grant, test.at)
			if err != nil || again.Approvals == nil || len(again.Approvals) != 0 || again.version != uint64(test.version) {
				t.Fatal("caller mutation changed a later direct observation", err)
			}
		})
	}
}

func TestDirectQuorumRejectsMissingOrContradictoryLineage(t *testing.T) {
	for _, test := range []struct {
		name   string
		column int
		value  any
	}{
		{"invalid requester", 0, "invalid requester"}, {"same actor and target", 1, "Actor.Admin"},
		{"inexact request time", 2, time.Date(2026, 11, 28, 12, 0, 0, 1, time.UTC)},
		{"empty lifetime", 3, time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)},
		{"excess lifetime", 3, time.Date(2026, 11, 28, 12, 16, 0, 0, time.UTC)},
		{"positive original state", 4, "approved"}, {"wrong original version", 5, int16(2)},
		{"positive threshold", 6, int16(1)}, {"negative threshold", 6, int16(-1)},
		{"invalid digest or encrypted intent", 7, false},
		{"absent activation state", 8, sql.NullString{}}, {"unknown activation state", 8, sql.NullString{String: "requested", Valid: true}},
		{"absent activation version", 9, sql.NullInt16{}}, {"positive activation version", 9, sql.NullInt16{Int16: 3, Valid: true}},
		{"zero activation version", 9, sql.NullInt16{Int16: 0, Valid: true}}, {"negative activation version", 9, sql.NullInt16{Int16: -1, Valid: true}},
		{"active with terminal version", 9, sql.NullInt16{Int16: 2, Valid: true}},
		{"absent activation start", 10, sql.NullTime{}}, {"absent activation expiry", 11, sql.NullTime{}},
		{"substituted activation start", 10, sql.NullTime{Time: time.Date(2026, 11, 28, 12, 0, 1, 0, time.UTC), Valid: true}},
		{"substituted activation expiry", 11, sql.NullTime{Time: time.Date(2026, 11, 28, 12, 1, 0, 0, time.UTC), Valid: true}},
		{"detached actor target digest command or reviewer custody", 12, false},
		{"approval exists", 13, true}, {"denial exists", 14, true},
		{"unapplied revocation", 15, true}, {"unbound revocation", 16, false},
		{"unapplied stop", 17, true}, {"unbound stop", 18, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			values := directQuorumStoredValues()
			values[test.column] = test.value
			rows := &directActivationRows{values: [][]any{values}}
			got, err := decodeDirectQuorumSnapshot(t.Context(), rows, "AAAAAAAAAAAAAAAAAAAAAQ", time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC))
			if !errors.Is(err, identity.UnavailableError{}) || !reflect.DeepEqual(got, quorumObservation{}) || !rows.closed {
				t.Fatalf("corrupt lineage returned metadata or leaked rows: %#v, closed=%t, error=%v", got, rows.closed, err)
			}
		})
	}
	for _, state := range []impersonation.Status{impersonation.StatusStopped, impersonation.StatusRevoked, impersonation.StatusExpired} {
		t.Run("unmarked or premature "+string(state), func(t *testing.T) {
			values := directQuorumStoredValues()
			values[8], values[9] = sql.NullString{String: string(state), Valid: true}, sql.NullInt16{Int16: 2, Valid: true}
			if got, err := decodeDirectQuorumSnapshot(t.Context(), &directActivationRows{values: [][]any{values}}, "AAAAAAAAAAAAAAAAAAAAAQ", time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)); !errors.Is(err, identity.UnavailableError{}) || !reflect.DeepEqual(got, quorumObservation{}) {
				t.Fatal("unmarked or premature terminal state became visible", got, err)
			}
		})
	}
	values := directQuorumStoredValues()
	values[8], values[9], values[15], values[17] = sql.NullString{String: "stopped", Valid: true}, sql.NullInt16{Int16: 2, Valid: true}, true, true
	if got, err := decodeDirectQuorumSnapshot(t.Context(), &directActivationRows{values: [][]any{values}}, "AAAAAAAAAAAAAAAAAAAAAQ", time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)); !errors.Is(err, identity.UnavailableError{}) || !reflect.DeepEqual(got, quorumObservation{}) {
		t.Fatal("crossed terminal markers became visible", err)
	}
}

func TestDirectQuorumBoundsAndClosesFailedReads(t *testing.T) {
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	for _, test := range []struct {
		name string
		rows directActivationRows
		want error
	}{
		{"absent", directActivationRows{}, identity.ForbiddenError{}},
		{"duplicate", directActivationRows{values: [][]any{directQuorumStoredValues(), directQuorumStoredValues()}}, identity.UnavailableError{}},
		{"scan failure", directActivationRows{values: [][]any{{}}}, identity.UnavailableError{}},
		{"iteration failure", directActivationRows{err: errors.New("synthetic failure")}, identity.UnavailableError{}},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := decodeDirectQuorumSnapshot(t.Context(), &test.rows, "AAAAAAAAAAAAAAAAAAAAAQ", now)
			if !errors.Is(err, test.want) || !reflect.DeepEqual(got, quorumObservation{}) || !test.rows.closed || test.rows.index > 2 {
				t.Fatalf("failed read = %#v, closed=%t, advanced=%d, error=%v", got, test.rows.closed, test.rows.index, err)
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, values := range [][][]any{nil, {directQuorumStoredValues()}} {
		rows := &directActivationRows{values: values}
		if got, err := decodeDirectQuorumSnapshot(ctx, rows, "AAAAAAAAAAAAAAAAAAAAAQ", now); !errors.Is(err, context.Canceled) || !reflect.DeepEqual(got, quorumObservation{}) || !rows.closed {
			t.Fatal("canceled read exposed metadata or leaked rows", got, err)
		}
	}
	rows := &directActivationRows{}
	if got, err := decodeDirectQuorumSnapshot(nil, rows, "AAAAAAAAAAAAAAAAAAAAAQ", now); err == nil || !reflect.DeepEqual(got, quorumObservation{}) || !rows.closed {
		t.Fatal("nil context accepted or leaked rows", err)
	}
	if got, err := loadDirectQuorumSnapshot(t.Context(), nil, "tenant", "AAAAAAAAAAAAAAAAAAAAAQ", now, directQuorumSnapshotSQL); err == nil || !reflect.DeepEqual(got, quorumObservation{}) {
		t.Fatal("nil pool accepted")
	}
}

func directQuorumStoredValues() []any {
	started := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	return []any{
		"Actor.Admin", "Target:User", started, started.Add(2 * time.Minute), "requested", int16(1), int16(0), true,
		sql.NullString{String: "active", Valid: true}, sql.NullInt16{Int16: 1, Valid: true},
		sql.NullTime{Time: started, Valid: true}, sql.NullTime{Time: started.Add(2 * time.Minute), Valid: true}, true,
		false, false, false, true, false, true,
	}
}
