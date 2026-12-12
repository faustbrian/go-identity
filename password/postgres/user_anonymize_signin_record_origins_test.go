package passwordpostgres

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

var _ interface {
	ListUserAnonymizeSigninRecordOrigins(context.Context, pgx.Tx, kernel.UserAnonymizeCascadeScope, UserAnonymizeMaterialSelection, UserAnonymizeSigninRecordOriginPage) (UserAnonymizeSigninRecordOrigins, error)
} = (*Repository)(nil)

func TestUserAnonymizeSigninRecordOriginPageValidation(t *testing.T) {
	raw := make([]byte, 16)
	raw[0] = 251
	canonical := identity.CommandID(base64.RawURLEncoding.EncodeToString(raw))
	for _, page := range []UserAnonymizeSigninRecordOriginPage{
		{Limit: 1}, {Limit: 32, After: canonical},
	} {
		cursor, err := signinRecordOriginCursor(page)
		if err != nil || page.After != "" && !reflect.DeepEqual(cursor, raw) || page.After == "" && (cursor == nil || len(cursor) != 0) {
			t.Fatal("valid bounded page lost its native binary cursor", err)
		}
	}
	for _, page := range []UserAnonymizeSigninRecordOriginPage{
		{}, {Limit: -1}, {Limit: 33}, {Limit: 1, After: "bad"},
		{Limit: 1, After: canonical + "=="}, {Limit: 1, After: "AAAAAAAAAAAAAAAAAAAAAA"},
	} {
		if cursor, err := signinRecordOriginCursor(page); err == nil || cursor != nil {
			t.Fatal("invalid page obtained an inspection cursor")
		}
	}
	var repository *Repository
	if got, err := repository.ListUserAnonymizeSigninRecordOrigins(t.Context(), nil, kernel.UserAnonymizeCascadeScope{}, UserAnonymizeMaterialSelection{}, UserAnonymizeSigninRecordOriginPage{Limit: 1}); err == nil || !reflect.DeepEqual(got, UserAnonymizeSigninRecordOrigins{}) {
		t.Fatal("unconfigured work returned origin progress")
	}
}

func TestUserAnonymizeSigninRecordOriginsBinaryPages(t *testing.T) {
	var raw [][]byte
	var ids []identity.CommandID
	for _, first := range []byte{1, 208, 251} {
		key := make([]byte, 16)
		key[0] = first
		raw = append(raw, key)
		ids = append(ids, identity.CommandID(base64.RawURLEncoding.EncodeToString(key)))
	}
	for _, test := range []struct {
		name   string
		rows   [][]byte
		cursor []byte
		limit  int
		want   UserAnonymizeSigninRecordOrigins
	}{
		{"first", raw[:2], []byte{}, 1, UserAnonymizeSigninRecordOrigins{Commands: ids[:1], NextCursor: ids[0], HasMore: true}},
		{"after-lookahead", raw[1:], raw[0], 1, UserAnonymizeSigninRecordOrigins{Commands: ids[1:2], NextCursor: ids[1], HasMore: true}},
		{"tail", raw[2:], raw[1], 32, UserAnonymizeSigninRecordOrigins{Commands: ids[2:], NextCursor: ids[2]}},
		{"empty", nil, raw[2], 32, UserAnonymizeSigninRecordOrigins{}},
	} {
		t.Run(test.name, func(t *testing.T) {
			rows := &signinRecordOriginRows{raw: test.rows}
			got, err := collectSigninRecordOrigins(t.Context(), rows, test.cursor, test.limit)
			if err != nil || !reflect.DeepEqual(got, test.want) {
				t.Fatal("binary page skipped a candidate or advanced from lookahead", err)
			}
		})
	}
	for _, bad := range [][][]byte{
		{raw[0], raw[0]}, {raw[1], raw[0]}, {raw[0], raw[1], raw[2]},
		{make([]byte, 15)}, {make([]byte, 16)}, {make([]byte, 17)},
	} {
		got, err := collectSigninRecordOrigins(t.Context(), &signinRecordOriginRows{raw: bad}, []byte{}, 1)
		if err == nil || !reflect.DeepEqual(got, UserAnonymizeSigninRecordOrigins{}) {
			t.Fatal("corrupt, unordered or overbounded page returned partial progress")
		}
	}
	if got, err := collectSigninRecordOrigins(t.Context(), &signinRecordOriginRows{raw: raw[:1]}, raw[0], 1); err == nil || !reflect.DeepEqual(got, UserAnonymizeSigninRecordOrigins{}) {
		t.Fatal("exclusive cursor was included in a page")
	}
	for _, rows := range []*signinRecordOriginRows{
		{raw: raw[:1], scanErr: errors.New("sensitive scan")},
		{raw: raw[:1], rowsErr: errors.New("sensitive rows")},
	} {
		got, err := collectSigninRecordOrigins(t.Context(), rows, []byte{}, 1)
		if err == nil || !reflect.DeepEqual(got, UserAnonymizeSigninRecordOrigins{}) || err.Error() == "sensitive scan" || err.Error() == "sensitive rows" {
			t.Fatal("storage failure exposed material or returned partial progress")
		}
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := collectSigninRecordOrigins(canceled, &signinRecordOriginRows{raw: raw[:1]}, []byte{}, 1); !errors.Is(err, context.Canceled) || !reflect.DeepEqual(got, UserAnonymizeSigninRecordOrigins{}) {
		t.Fatal("cancellation returned origin progress", err)
	}
}

func TestUserAnonymizeSigninRecordOriginsRedacted(t *testing.T) {
	got := UserAnonymizeSigninRecordOrigins{Commands: []identity.CommandID{"sensitive"}, NextCursor: "sensitive", HasMore: true}
	if fmt.Sprintf("%+v", got) != "passwordpostgres.UserAnonymizeSigninRecordOrigins(redacted)" {
		t.Fatal("origin diagnostics exposed original command custody")
	}
}

type signinRecordOriginRows struct {
	pgx.Rows
	raw              [][]byte
	index            int
	scanErr, rowsErr error
}

func (r *signinRecordOriginRows) Next() bool {
	if r.index == len(r.raw) {
		return false
	}
	r.index++
	return true
}

func (r *signinRecordOriginRows) Scan(dest ...any) error {
	if r.scanErr != nil {
		return r.scanErr
	}
	*dest[0].(*[]byte) = r.raw[r.index-1]
	return nil
}

func (r *signinRecordOriginRows) Err() error { return r.rowsErr }
