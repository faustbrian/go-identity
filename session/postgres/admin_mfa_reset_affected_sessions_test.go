package postgres

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	"github.com/faustbrian/go-identity/session"
)

func adminResetAffectedFixture(t *testing.T, id string, factorVersion uint64) primaryStoredRow {
	t.Helper()
	base, _, _ := identifierSessionFixture(t)
	s, _ := base.Bindings()
	s.SessionID = id
	if factorVersion != 0 {
		passkey, _, _ := passkeySessionFixture(t)
		s, _ = passkey.Bindings()
		s.SessionID = id
		a, _ := s.Authority.Bindings()
		a.Factor.Binding.Version = factorVersion
		s.Authority, _ = session.NewAuthoritySnapshot(a)
	}
	record, err := session.NewSession(s)
	if err != nil {
		t.Fatal(err)
	}
	wire, expiry, err := encodeRecord(record)
	if err != nil {
		t.Fatal(err)
	}
	return primaryStoredRow{payload: wire, state: "active", familyState: "active", familyCurrent: strconv.FormatUint(s.FamilyVersion, 10), expiry: expiry, storedTenant: string(s.TenantID), storedID: s.SessionID, user: string(s.UserID), family: s.FamilyID, version: strconv.FormatUint(s.Version, 10), familyVersion: strconv.FormatUint(s.FamilyVersion, 10), digestVersion: int64(s.Lookup.KeyVersion), storedDigest: s.Lookup.Sum[:]}
}

type adminResetAffectedRows struct {
	items  []primaryStoredRow
	next   int
	closed bool
	err    error
}

func (r *adminResetAffectedRows) Next() bool {
	if r.next == len(r.items) {
		return false
	}
	r.next++
	return true
}
func (r *adminResetAffectedRows) Scan(dest ...any) error {
	source := r.items[r.next-1].destinations()
	if len(dest) != len(source) {
		return errors.New("wrong native row shape")
	}
	for i := range dest {
		reflect.ValueOf(dest[i]).Elem().Set(reflect.ValueOf(source[i]).Elem())
	}
	return nil
}
func (r *adminResetAffectedRows) Err() error { return r.err }
func (r *adminResetAffectedRows) Close()     { r.closed = true }

type adminResetAffectedQuery struct {
	t       *testing.T
	items   []primaryStoredRow
	calls   []*adminResetAffectedRows
	readErr error
}

func (q *adminResetAffectedQuery) Query(ctx context.Context, sql string, args ...any) (*adminResetAffectedRows, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if q.readErr != nil {
		return nil, q.readErr
	}
	if len(args) != 3 || args[0] != "tenant-a" || args[1] != "user-a" || !strings.Contains(sql, "FOR UPDATE OF s") {
		q.t.Fatal("selector lost exact subject scope or native row write fence")
	}
	cursor := args[2].(string)
	page := make([]primaryStoredRow, 0, 16)
	for _, row := range q.items {
		if row.storedID > cursor {
			page = append(page, row)
		}
		if len(page) == 16 {
			break
		}
	}
	r := &adminResetAffectedRows{items: page}
	q.calls = append(q.calls, r)
	return r, nil
}

func TestAdminMFAResetAffectedSetTraversesAllProfilesAndPreservesIndependentSessions(t *testing.T) {
	q := &adminResetAffectedQuery{t: t}
	var expected []adminMFAResetSessionRow
	for i := range 17 {
		factor := uint64(0)
		if i%2 == 0 {
			factor = 2
		}
		row := adminResetAffectedFixture(t, fmt.Sprintf("session-%04d", i), factor)
		q.items = append(q.items, row)
		if factor != 0 {
			version, _ := strconv.ParseUint(row.version, 10, 64)
			expected = append(expected, adminMFAResetSessionRow{ID: row.storedID, Version: version})
		}
	}
	got, err := readAdminMFAResetAffectedSessions(context.Background(), q, `"sessions"`, "tenant-a", "user-a", 7)
	if err != nil || !reflect.DeepEqual(got, expected) || len(q.calls) != 2 {
		t.Fatal("complete affected generations were not selected across pages", err)
	}
	for _, call := range q.calls {
		if !call.closed {
			t.Fatal("borrowed cursor leaked")
		}
	}
}

func TestAdminMFAResetAffectedSetFailsClosedWithoutPartialRows(t *testing.T) {
	for _, scenario := range []string{"corrupt record", "foreign indexed user", "future authority", "oversized scanned set", "read failure"} {
		t.Run(scenario, func(t *testing.T) {
			q := &adminResetAffectedQuery{t: t, items: []primaryStoredRow{adminResetAffectedFixture(t, "session-a", 2), adminResetAffectedFixture(t, "session-b", 2)}}
			switch scenario {
			case "corrupt record":
				q.items[1].payload = []byte(`{}`)
			case "foreign indexed user":
				q.items[1].user = "other"
			case "future authority":
				q.items[1] = adminResetAffectedFixture(t, "session-b", 8)
			case "oversized scanned set":
				q.items = nil
				for i := range 1025 {
					q.items = append(q.items, adminResetAffectedFixture(t, fmt.Sprintf("session-%04d", i), 0))
				}
			case "read failure":
				q.readErr = errors.New("native read failed")
			}
			got, err := readAdminMFAResetAffectedSessions(context.Background(), q, `"sessions"`, "tenant-a", "user-a", 7)
			if err == nil || got != nil {
				t.Fatal("unknown/incomplete set produced partial disposition")
			}
			for _, call := range q.calls {
				if !call.closed {
					t.Fatal("failed cursor leaked")
				}
			}
		})
	}
}

func TestAdminMFAResetAffectedClassificationUsesNativeAggregateNotSelectedEnrollment(t *testing.T) {
	base, _, _ := passkeySessionFixture(t)
	s, _ := base.Bindings()
	for _, version := range []uint64{1, 2, 7} {
		a, _ := s.Authority.Bindings()
		a.Factor.Binding.Version = version
		s.Authority, _ = session.NewAuthoritySnapshot(a)
		record, err := session.NewSession(s)
		if err != nil {
			t.Fatal(err)
		}
		affected, err := adminMFAResetSessionAffected(record, s.TenantID, s.UserID, 7)
		if err != nil || !affected {
			t.Fatal("older native factor authority was preserved", err)
		}
	}
	a, _ := s.Authority.Bindings()
	other, err := mfapg.FactorAuthorityKey(s.TenantID, identity.UserID("other"))
	if err != nil {
		t.Fatal(err)
	}
	a.Factor.Binding.ScopeKey = other
	s.Authority, _ = session.NewAuthoritySnapshot(a)
	record, err := session.NewSession(s)
	if err != nil {
		t.Fatal(err)
	}
	if affected, err := adminMFAResetSessionAffected(record, s.TenantID, s.UserID, 7); err == nil || affected {
		t.Fatal("foreign factor scope was silently preserved or selected")
	}
}

func TestAdminMFAResetAffectedClassificationPreservesOnlyKnownIndependentProfiles(t *testing.T) {
	password, _, _ := identifierSessionFixture(t)
	for _, record := range []session.Session{password, otpRecordFixture(t, false), magicLinkRecordFixture(t, false)} {
		s, _ := record.Bindings()
		if affected, err := adminMFAResetSessionAffected(record, s.TenantID, s.UserID, 7); err != nil || affected {
			t.Fatal("native factor-independent session was not preserved", err)
		}
	}
	s, _ := password.Bindings()
	s.Authentication.Proof.Method = "unknown-native-profile"
	unknown, err := session.NewSession(s)
	if err != nil {
		t.Fatal(err)
	}
	if affected, err := adminMFAResetSessionAffected(unknown, s.TenantID, s.UserID, 7); err == nil || affected {
		t.Fatal("unknown authentication profile was silently omitted")
	}
}
