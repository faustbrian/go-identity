package postgres

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// skewedAdmissionRows serves one locked record row, then the database clock.
type skewedAdmissionRows struct {
	value any
	read  bool
}

func (r *skewedAdmissionRows) Next() bool {
	if r.read {
		return false
	}
	r.read = true
	return true
}

func (r *skewedAdmissionRows) Scan(dest ...any) error {
	switch target := dest[0].(type) {
	case *time.Time:
		*target = r.value.(time.Time)
	case *[]byte:
		*target = bytes.Clone(r.value.([]byte))
	default:
		return errors.New("unexpected scan target")
	}
	return nil
}

func (*skewedAdmissionRows) Err() error { return nil }
func (*skewedAdmissionRows) Close()     {}

// skewedAdmissionQuery answers the locking SELECT with the stored record and
// SELECT clock_timestamp() with a database clock the test controls.
type skewedAdmissionQuery struct {
	record   []byte
	database time.Time
}

func (q skewedAdmissionQuery) Query(_ context.Context, sql string, _ ...any) (*skewedAdmissionRows, error) {
	if strings.Contains(sql, "clock_timestamp()") {
		return &skewedAdmissionRows{value: q.database}, nil
	}
	return &skewedAdmissionRows{value: q.record}, nil
}

// Locked admission reads database time, while the application clock stamped
// IssuedAt. A database clock that trails IssuedAt within the bounded lead must
// not deny the flow, a stamp beyond that lead must, and the ExpiresAt
// deadline must still be decided on database time.
func TestRequirePreAuthJudgesIssuedAtOnlyThroughTheBoundedLead(t *testing.T) {
	issued := time.Date(2026, 10, 7, 0, 0, 0, 0, time.UTC)
	record := testPreAuth(t, issued)
	s, err := record.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	wire, err := encodePreAuth(record)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		database time.Time
		admitted bool
	}{
		{"database trails the application stamp", issued.Add(-100 * time.Millisecond), true},
		{"database trails by the maximum lead", issued.Add(-identity.MaximumStampLead), true},
		{"database trails beyond the maximum lead", issued.Add(-identity.MaximumStampLead - time.Nanosecond), false},
		{"database at the application stamp", issued, true},
		{"database leads the application stamp", issued.Add(100 * time.Millisecond), true},
		{"database just before expiry", s.Binding.ExpiresAt.Add(-time.Nanosecond), true},
		{"database at expiry", s.Binding.ExpiresAt, false},
		{"database after expiry", s.Binding.ExpiresAt.Add(time.Second), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := skewedAdmissionQuery{record: wire, database: tc.database}
			err := RequirePreAuth(t.Context(), q, Config{Schema: "session_store", MaximumDuration: time.Second}, record)
			if (err == nil) != tc.admitted {
				t.Fatalf("admitted=%v, want %v: %v", err == nil, tc.admitted, err)
			}
			if !tc.admitted && !errors.As(err, new(identity.ForbiddenError)) {
				t.Fatal("denial is not Forbidden", err)
			}
		})
	}
}

// Issuance judges IssuedAt on the application clock that stamped it, so a
// flow stamped after that clock is still denied before any database work.
func TestPreAuthIssueJudgesIssuedAtOnTheExecutorClock(t *testing.T) {
	issued := time.Date(2026, 10, 7, 0, 0, 0, 0, time.UTC)
	record := testPreAuth(t, issued)
	b := preAuthIssueBinding(record)
	profile := &preAuthIssueProfile{actor: b.ActorID, action: "identity.otp.signin", origin: "https://identity.test", callback: "https://app.test/return", policy: b.PolicyID, version: b.PolicyVersion}
	for _, tc := range []struct {
		name     string
		app      time.Time
		admitted bool
	}{
		{"application clock at the stamp", issued, true},
		{"application clock after the stamp", issued.Add(time.Second), true},
		{"application clock before the stamp", issued.Add(-time.Nanosecond), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := &PreAuthIssueExecutor{owned: &IssueExecutor{native: &Repository{preAuthIssue: profile}, clock: issueTestClock{now: tc.app}}}
			_, _, err := e.preparePreAuth(PreAuthIssueCommand{CommandID: b.CommandID, CorrelationID: b.CorrelationID, Record: record})
			if tc.admitted && err != nil {
				t.Fatal("flow stamped at or before the application clock denied", err)
			}
			if !tc.admitted && !errors.As(err, new(identity.ForbiddenError)) {
				t.Fatal("flow stamped after the application clock admitted", err)
			}
		})
	}
}
