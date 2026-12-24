package impersonationpostgres

import (
	"database/sql"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
)

// The activation start and a stored expiry are written on database time,
// while status and inventory read the application clock. A database clock
// leading the application by up to identity.MaximumStampLead projects the
// grant; one further ahead stays unavailable.
func TestConfigurableQuorumProjectsAcrossClocks(t *testing.T) {
	started := time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)
	active := configurableQuorumGrantSnapshot{
		state: string(impersonation.StatusApproved), version: 3, required: 2, active: true,
		requestedAt: started.Add(-time.Minute), expiresAt: started.Add(14 * time.Minute),
		activeBound: true, denialBound: true, revocationBound: true, stopBound: true,
		activeState:     sql.NullString{String: string(impersonation.StatusActive), Valid: true},
		activeVersion:   sql.NullInt16{Int16: 4, Valid: true},
		startedAt:       sql.NullTime{Time: started, Valid: true},
		activeExpiresAt: sql.NullTime{Time: started.Add(time.Minute), Valid: true},
	}
	expired := active
	expired.activeVersion.Int16, expired.activeState.String = 5, string(impersonation.StatusExpired)
	for _, tc := range []struct {
		name  string
		state configurableQuorumGrantSnapshot
		at    time.Time
		want  impersonation.Status
		ok    bool
	}{
		{"active with database leading by 2s", active, started.Add(-2 * time.Second), impersonation.StatusActive, true},
		{"active with database leading by 100ms", active, started.Add(-100 * time.Millisecond), impersonation.StatusActive, true},
		{"active with database trailing by 2s", active, started.Add(2 * time.Second), impersonation.StatusActive, true},
		{"active beyond the maximum lead", active, started.Add(-identity.MaximumStampLead - time.Second), "", false},
		{"stored expiry with database leading by 2s", expired, expired.activeExpiresAt.Time.Add(-2 * time.Second), impersonation.StatusExpired, true},
		{"stored expiry beyond the maximum lead", expired, expired.activeExpiresAt.Time.Add(-identity.MaximumStampLead - time.Second), "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, _, ok := tc.state.projectStatus(tc.at)
			if ok != tc.ok || got != tc.want {
				t.Fatalf("projection = %q, %t; want %q, %t", got, ok, tc.want, tc.ok)
			}
		})
	}
}

func TestDirectQuorumProjectsAcrossClocks(t *testing.T) {
	started := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	grant := impersonation.GrantID("AAAAAAAAAAAAAAAAAAAAAQ")
	for _, tc := range []struct {
		name    string
		state   impersonation.Status
		version int16
		at      time.Time
		want    impersonation.Status
	}{
		{"active with database leading by 2s", impersonation.StatusActive, 1, started.Add(-2 * time.Second), impersonation.StatusActive},
		{"active with database leading by 100ms", impersonation.StatusActive, 1, started.Add(-100 * time.Millisecond), impersonation.StatusActive},
		{"active with database trailing by 2s", impersonation.StatusActive, 1, started.Add(2 * time.Second), impersonation.StatusActive},
		{"active beyond the maximum lead", impersonation.StatusActive, 1, started.Add(-identity.MaximumStampLead - time.Second), ""},
		{"stored expiry with database leading by 2s", impersonation.StatusExpired, 2, started.Add(2*time.Minute - 2*time.Second), impersonation.StatusExpired},
		{"stored expiry beyond the maximum lead", impersonation.StatusExpired, 2, started.Add(2*time.Minute - identity.MaximumStampLead - time.Second), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			values := directQuorumStoredValues()
			values[8], values[9] = sql.NullString{String: string(tc.state), Valid: true}, sql.NullInt16{Int16: tc.version, Valid: true}
			got, err := decodeDirectQuorumSnapshot(t.Context(), &directActivationRows{values: [][]any{values}}, grant, tc.at)
			if tc.want == "" {
				if !errors.Is(err, identity.UnavailableError{}) {
					t.Fatal("a stamp beyond the maximum lead was projected", got.Status, err)
				}
				return
			}
			if err != nil || got.Status != tc.want {
				t.Fatalf("direct observation = %q, %v; want %q", got.Status, err, tc.want)
			}
		})
	}
}
