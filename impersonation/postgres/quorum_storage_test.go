package impersonationpostgres

import (
	"database/sql"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/impersonation"
)

func TestQuorumSnapshotUsesExactExpiryAndRetainsTerminalState(t *testing.T) {
	requested := time.Date(2026, 11, 28, 8, 0, 0, 0, time.UTC)
	expires := requested.Add(impersonation.ApprovalLifetime)
	activated := expires.Add(-time.Minute)
	activeExpiry := activated.Add(2 * time.Minute)
	approved := quorumSnapshot{
		requester: "requester", target: "target", requestedAt: requested, expiresAt: expires,
		state: "approved", version: 2, digestValid: true,
		approvalID:    sql.NullString{String: "AgICAgICAgICAgICAgICAg", Valid: true},
		approver:      sql.NullString{String: "approver", Valid: true},
		decidedAt:     sql.NullTime{Time: requested.Add(time.Minute), Valid: true},
		approvalBound: true, activeBound: true, denialBound: true, revocationBound: true, stopBound: true,
	}
	active := approved
	active.activeState = sql.NullString{String: "active", Valid: true}
	active.activeVersion = sql.NullInt16{Int16: 3, Valid: true}
	active.startedAt = sql.NullTime{Time: activated, Valid: true}
	active.activeExpiresAt = sql.NullTime{Time: activeExpiry, Valid: true}
	stopped := active
	stopped.activeState.String, stopped.activeVersion.Int16, stopped.stopped = "stopped", 4, true
	expired := active
	expired.activeState.String, expired.activeVersion.Int16 = "expired", 4
	revoked := approved
	revoked.revoked, revoked.revocationVersion = true, sql.NullInt16{Int16: 3, Valid: true}
	pending := approved
	pending.state, pending.version = "pending_approval", 1
	pending.approvalID, pending.approver, pending.decidedAt = sql.NullString{}, sql.NullString{}, sql.NullTime{}
	denied := pending
	denied.denied, denied.denialVersion = true, sql.NullInt16{Int16: 2, Valid: true}
	wrongMarker := revoked
	wrongMarker.revocationVersion.Int16++
	orphanMarker := pending
	orphanMarker.denialVersion = denied.denialVersion
	contradiction := stopped
	contradiction.revoked = true
	for _, tc := range []struct {
		name    string
		row     quorumSnapshot
		at      time.Time
		want    impersonation.Status
		version uint64
	}{
		{"pending natural expiry", pending, expires, impersonation.StatusExpired, 1},
		{"approved immediately before deadline", approved, expires.Add(-time.Microsecond), impersonation.StatusApproved, 2},
		{"approved natural expiry", approved, expires, impersonation.StatusExpired, 2},
		{"active outlives request deadline", active, expires, impersonation.StatusActive, 3},
		{"active natural expiry", active, activeExpiry, impersonation.StatusExpired, 3},
		{"persisted active expiry", expired, activeExpiry, impersonation.StatusExpired, 4},
		{"stopped retained after deadline", stopped, activeExpiry, impersonation.StatusStopped, 4},
		{"denied before approval", denied, expires, impersonation.StatusDenied, 2},
		{"revoked before activation", revoked, expires, impersonation.StatusRevoked, 3},
		{"wrong marker version", wrongMarker, expires, impersonation.StatusUnspecified, 0},
		{"orphan marker version", orphanMarker, expires, impersonation.StatusUnspecified, 0},
		{"contradictory terminal markers", contradiction, activeExpiry, impersonation.StatusUnspecified, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.row.observation("AAAAAAAAAAAAAAAAAAAAAQ", tc.at)
			if got.Status != tc.want || got.version != tc.version || (err != nil) != (tc.want == impersonation.StatusUnspecified) {
				t.Fatalf("status=%q, version=%d, error=%T; want %q v%d", got.Status, got.version, err, tc.want, tc.version)
			}
		})
	}
}
