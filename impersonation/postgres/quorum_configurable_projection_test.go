package impersonationpostgres

import (
	"database/sql"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/impersonation"
)

func TestConfigurableQuorumProjectsExactTerminalState(t *testing.T) {
	now := time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)
	pending := configurableQuorumGrantSnapshot{
		state: string(impersonation.StatusPendingApproval), version: 2, required: 2,
		requestedAt: now.Add(-time.Minute), expiresAt: now.Add(14 * time.Minute),
		activeBound: true, denialBound: true, revocationBound: true, stopBound: true,
	}
	approved := pending
	approved.state, approved.version = string(impersonation.StatusApproved), 3
	active := approved
	active.active = true
	active.activeState = sql.NullString{String: string(impersonation.StatusActive), Valid: true}
	active.activeVersion = sql.NullInt16{Int16: 4, Valid: true}
	active.startedAt = sql.NullTime{Time: now.Add(-30 * time.Second), Valid: true}
	active.activeExpiresAt = sql.NullTime{Time: now.Add(time.Minute), Valid: true}

	denied := pending
	denied.denied = true
	revoked := active
	revoked.revoked, revoked.activeVersion.Int16, revoked.activeState.String = true, 5, string(impersonation.StatusRevoked)
	stopped := active
	stopped.stopped, stopped.activeVersion.Int16, stopped.activeState.String = true, 5, string(impersonation.StatusStopped)
	for _, tc := range []struct {
		name  string
		state configurableQuorumGrantSnapshot
		at    time.Time
		want  impersonation.Status
	}{
		{"pending", pending, now, impersonation.StatusPendingApproval},
		{"approved", approved, now, impersonation.StatusApproved},
		{"active", active, now, impersonation.StatusActive},
		{"exact active expiry", active, active.activeExpiresAt.Time, impersonation.StatusExpired},
		{"partial denied", denied, now, impersonation.StatusDenied},
		{"revoked after expiry", revoked, now.Add(time.Hour), impersonation.StatusRevoked},
		{"stopped after expiry", stopped, now.Add(time.Hour), impersonation.StatusStopped},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := tc.state.projectStatus(tc.at)
			if !ok || got != tc.want {
				t.Fatalf("projection = %q, %t; want %q", got, ok, tc.want)
			}
		})
	}
	unmarked := stopped
	unmarked.stopped = false
	crossed := revoked
	crossed.stopped = true
	badVersion := active
	badVersion.activeVersion.Int16 = 3
	badBinding := denied
	badBinding.denialBound = false
	for name, state := range map[string]configurableQuorumGrantSnapshot{
		"unmarked stop": unmarked, "both terminal markers": crossed, "wrong active version": badVersion, "unbound denial": badBinding,
	} {
		t.Run(name, func(t *testing.T) {
			if _, ok := state.projectStatus(now); ok {
				t.Fatal("contradictory terminal evidence became visible")
			}
		})
	}
}
