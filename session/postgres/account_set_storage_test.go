package postgres

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	"github.com/jackc/pgx/v5/pgconn"
)

type accountSetTestRows struct {
	values [][]any
	index  int
	closed bool
}

func (r *accountSetTestRows) Next() bool {
	r.index++
	return r.index <= len(r.values)
}

func (r *accountSetTestRows) Scan(destinations ...any) error {
	values := r.values[r.index-1]
	if len(values) != len(destinations) {
		return fmt.Errorf("unexpected account set projection size")
	}
	for i, value := range values {
		switch destinations[i].(type) {
		case *string, *int16, *int64, *[]byte, *time.Time:
		default:
			return fmt.Errorf("destination outside closed Work scalar profile")
		}
		destination := reflect.ValueOf(destinations[i]).Elem()
		source := reflect.ValueOf(value)
		if !source.Type().ConvertibleTo(destination.Type()) {
			return fmt.Errorf("unexpected account set projection type")
		}
		destination.Set(source.Convert(destination.Type()))
	}
	return nil
}

func (r *accountSetTestRows) Err() error { return nil }
func (r *accountSetTestRows) Close()     { r.closed = true }

type accountSetTestQuery struct {
	rows      []*accountSetTestRows
	arguments [][]any
}

func (q *accountSetTestQuery) Query(_ context.Context, _ string, args ...any) (*accountSetTestRows, error) {
	q.arguments = append(q.arguments, args)
	if len(q.rows) == 0 {
		return nil, errors.New("unexpected account set query")
	}
	rows := q.rows[0]
	q.rows = q.rows[1:]
	return rows, nil
}

func accountSetStorageFixture(t *testing.T) (accountSetStoredParent, []session.SessionSetMember, session.SessionSetCredential, []session.DigestKey, time.Time) {
	t.Helper()
	now := time.Date(2026, 12, 3, 10, 0, 0, 123456789, time.UTC)
	credential, err := session.NewSessionSetCredential()
	if err != nil {
		t.Fatal(err)
	}
	oldKey, err := session.NewDigestKey(7, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	newKey, err := session.NewDigestKey(8, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	scope := session.SessionSetScope{TenantID: "tenant-a", ContainerID: "container-000001", Audience: "identity", Origin: "https://identity.test"}
	digest, err := credential.Digest(oldKey, scope)
	if err != nil {
		t.Fatal(err)
	}
	parent := accountSetStoredParent{
		tenant: string(scope.TenantID), container: scope.ContainerID, origin: scope.Origin, audience: scope.Audience,
		version: "18446744073709551615", digestVersion: int64(digest.KeyVersion), digest: digest.Sum[:],
		created: now.Add(-time.Minute).Format(storedTimeLayout), expires: now.Add(time.Hour).Format(storedTimeLayout), active: "session-a",
	}
	members := []session.SessionSetMember{
		{SessionID: "session-a", FamilyID: "family-a", UserID: "user-a", Slot: 1},
		{SessionID: "session-b", FamilyID: "family-b", UserID: "user-b", Slot: 2},
	}
	return parent, members, credential, []session.DigestKey{newKey, oldKey}, now
}

func accountSetTestProjection(parent accountSetStoredParent, members []session.SessionSetMember) [][]any {
	var values [][]any
	for _, member := range members {
		values = append(values, []any{parent.tenant, parent.container, parent.origin, parent.audience, parent.version, parent.digestVersion,
			parent.digest, parent.created, parent.expires, parent.active, int16(member.Slot), member.SessionID, member.FamilyID, string(member.UserID)})
	}
	return values
}

func TestAccountSetStorageReadPreservesOriginalCustodyAndLocators(t *testing.T) {
	parent, members, credential, keys, now := accountSetStorageFixture(t)
	want, err := parent.record(members)
	if err != nil {
		t.Fatal(err)
	}
	spec, _ := want.set.Bindings()
	setRows := &accountSetTestRows{values: accountSetTestProjection(parent, members)}
	clockRows := &accountSetTestRows{values: [][]any{{now}}}
	q := &accountSetTestQuery{rows: []*accountSetTestRows{setRows, clockRows}}
	got, err := readAccountSet(context.Background(), q, Config{Schema: "session_store", MaximumDuration: time.Second}, spec.Scope(), credential, keys)
	if err != nil || !equalAccountSets(got.set, want.set) || !equalAccountSetDigest(got.lookup, want.lookup) ||
		!got.createdAt.Equal(want.createdAt) || !got.expiresAt.Equal(want.expiresAt) {
		t.Fatal("original account set changed", err)
	}
	if !setRows.closed || !clockRows.closed || len(q.rows) != 0 {
		t.Fatal("borrowed account set results not closed")
	}
	for _, call := range q.arguments {
		for _, argument := range call {
			switch argument.(type) {
			case string, int64, []byte:
			default:
				t.Fatal("non-scalar or raw credential reached storage")
			}
		}
	}
}

func TestAccountSetStorageRejectsMalformedHistoricalProjection(t *testing.T) {
	parent, members, _, _, _ := accountSetStorageFixture(t)
	for _, mutate := range []func(*accountSetStoredParent){
		func(p *accountSetStoredParent) { p.version = "0" },
		func(p *accountSetStoredParent) { p.version = "01" },
		func(p *accountSetStoredParent) { p.version = "18446744073709551616" },
		func(p *accountSetStoredParent) { p.created = "2026-12-03T09:59:00Z" },
		func(p *accountSetStoredParent) { p.expires = p.created },
		func(p *accountSetStoredParent) { p.digestVersion = 0 },
		func(p *accountSetStoredParent) { p.digestVersion = 4294967296 },
		func(p *accountSetStoredParent) { p.digest = make([]byte, 32) },
		func(p *accountSetStoredParent) { p.active = "not-a-member" },
	} {
		corrupt := parent
		mutate(&corrupt)
		var unavailable identity.UnavailableError
		if _, err := corrupt.record(members); !errors.As(err, &unavailable) {
			t.Fatal("corrupt account set admitted", err)
		}
	}
	for _, bad := range [][]session.SessionSetMember{nil, {members[0], members[0]}, {members[0], {SessionID: "session-b", FamilyID: "family-b", UserID: "user-a", Slot: 2}}} {
		if _, err := parent.record(bad); err == nil {
			t.Fatal("ambiguous account membership admitted")
		}
	}
}

func TestAccountSetStorageReadDeniesExpiredAndMissingContainer(t *testing.T) {
	parent, members, credential, keys, now := accountSetStorageFixture(t)
	record, _ := parent.record(members)
	spec, _ := record.set.Bindings()
	for _, values := range [][][]any{nil, accountSetTestProjection(parent, members)} {
		q := &accountSetTestQuery{rows: []*accountSetTestRows{{values: values}, {values: [][]any{{now.Add(time.Hour)}}}}}
		if _, err := readAccountSet(context.Background(), q, Config{Schema: "session_store", MaximumDuration: time.Second}, spec.Scope(), credential, keys); !errors.Is(err, session.ErrSessionSetForbidden) {
			t.Fatal("expired or missing container admitted", err)
		}
	}
}

func TestAccountSetStorageReadRejectsDuplicateKeyVersionsBeforeIO(t *testing.T) {
	parent, members, credential, keys, _ := accountSetStorageFixture(t)
	record, _ := parent.record(members)
	spec, _ := record.set.Bindings()
	q := &accountSetTestQuery{}
	var invalid identity.InvalidInputError
	if _, err := readAccountSet(context.Background(), q, Config{Schema: "session_store", MaximumDuration: time.Second}, spec.Scope(), credential, []session.DigestKey{keys[0], keys[0]}); !errors.As(err, &invalid) || len(q.arguments) != 0 {
		t.Fatal("duplicate retained key versions admitted", err)
	}
}

func TestAccountSetStorageWriteFailureDoesNotReturnSuccess(t *testing.T) {
	for _, test := range []struct {
		count int64
		err   error
	}{{0, nil}, {2, nil}, {0, &pgconn.PgError{Code: "23505"}}} {
		var conflict identity.ConflictError
		if err := accountSetWriteResult(context.Background(), test.count, test.err); !errors.As(err, &conflict) {
			t.Fatal("non-unique write reported success", err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var cancelled identity.CancelledError
	if err := accountSetWriteResult(ctx, 1, nil); !errors.As(err, &cancelled) {
		t.Fatal("cancelled write reported success", err)
	}
}
