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
	denied.deniedVersion = sql.NullInt16{Int16: 3, Valid: true}
	pendingRevoked := pending
	pendingRevoked.revoked = true
	pendingRevoked.revokedVersion = sql.NullInt16{Int16: 3, Valid: true}
	approvedRevoked := approved
	approvedRevoked.revoked = true
	approvedRevoked.revokedVersion = sql.NullInt16{Int16: 4, Valid: true}
	revoked := active
	revoked.revoked, revoked.activeVersion.Int16, revoked.activeState.String = true, 5, string(impersonation.StatusRevoked)
	revoked.revokedVersion = sql.NullInt16{Int16: 5, Valid: true}
	stopped := active
	stopped.stopped, stopped.activeVersion.Int16, stopped.activeState.String = true, 5, string(impersonation.StatusStopped)
	expired := active
	expired.activeVersion.Int16, expired.activeState.String = 5, string(impersonation.StatusExpired)
	for _, tc := range []struct {
		name    string
		state   configurableQuorumGrantSnapshot
		at      time.Time
		want    impersonation.Status
		version uint64
	}{
		{"pending", pending, now, impersonation.StatusPendingApproval, 2},
		{"approved", approved, now, impersonation.StatusApproved, 3},
		{"pending request expiry", pending, pending.expiresAt, impersonation.StatusExpired, 2},
		{"approved request expiry", approved, approved.expiresAt, impersonation.StatusExpired, 3},
		{"active", active, now, impersonation.StatusActive, 4},
		{"exact natural active expiry", active, active.activeExpiresAt.Time, impersonation.StatusExpired, 4},
		{"explicit active expiry", expired, expired.activeExpiresAt.Time, impersonation.StatusExpired, 5},
		{"partial denied", denied, now, impersonation.StatusDenied, 3},
		{"partial revoked", pendingRevoked, now, impersonation.StatusRevoked, 3},
		{"approved revoked", approvedRevoked, now, impersonation.StatusRevoked, 4},
		{"revoked after expiry", revoked, now.Add(time.Hour), impersonation.StatusRevoked, 5},
		{"stopped after expiry", stopped, now.Add(time.Hour), impersonation.StatusStopped, 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, version, ok := tc.state.projectStatus(tc.at)
			if !ok || got != tc.want || version != tc.version {
				t.Fatalf("projection = %q version %d, %t; want %q version %d", got, version, ok, tc.want, tc.version)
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
	missingDenialVersion := denied
	missingDenialVersion.deniedVersion.Valid = false
	orphanDenialVersion := pending
	orphanDenialVersion.deniedVersion = denied.deniedVersion
	wrongDenialVersion := denied
	wrongDenialVersion.deniedVersion.Int16++
	missingRevocationVersion := revoked
	missingRevocationVersion.revokedVersion.Valid = false
	orphanRevocationVersion := pending
	orphanRevocationVersion.revokedVersion = pendingRevoked.revokedVersion
	wrongRevocationVersion := approvedRevoked
	wrongRevocationVersion.revokedVersion.Int16++
	wrongActiveTerminalVersion := revoked
	wrongActiveTerminalVersion.revokedVersion.Int16--
	for name, state := range map[string]configurableQuorumGrantSnapshot{
		"unmarked stop": unmarked, "both terminal markers": crossed, "wrong active version": badVersion, "unbound denial": badBinding,
		"missing denial version": missingDenialVersion, "orphan denial version": orphanDenialVersion, "wrong denial version": wrongDenialVersion,
		"missing revocation version": missingRevocationVersion, "orphan revocation version": orphanRevocationVersion, "wrong revocation version": wrongRevocationVersion,
		"wrong active terminal version": wrongActiveTerminalVersion,
	} {
		t.Run(name, func(t *testing.T) {
			if _, version, ok := state.projectStatus(now); ok || version != 0 {
				t.Fatal("contradictory terminal evidence became visible")
			}
		})
	}
}
