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
	ListUserAnonymizeReauthenticationRecordOrigins(context.Context, pgx.Tx, kernel.UserAnonymizeCascadeScope, UserAnonymizeMaterialSelection, UserAnonymizeReauthenticationRecordOriginPage) (UserAnonymizeReauthenticationRecordOrigins, error)
} = (*Repository)(nil)

func TestUserAnonymizeReauthenticationRecordOriginPageValidation(t *testing.T) {
	raw := make([]byte, 16)
	raw[0] = 251
	canonical := identity.CommandID(base64.RawURLEncoding.EncodeToString(raw))
	for _, page := range []UserAnonymizeReauthenticationRecordOriginPage{{Limit: 1}, {Limit: 32, After: canonical}} {
		cursor, err := reauthenticationRecordOriginCursor(page)
		if err != nil || page.After != "" && !reflect.DeepEqual(cursor, raw) || page.After == "" && (cursor == nil || len(cursor) != 0) {
			t.Fatal("valid page lost its native binary cursor", err)
		}
	}
	for _, page := range []UserAnonymizeReauthenticationRecordOriginPage{
		{}, {Limit: -1}, {Limit: 33}, {Limit: 1, After: "bad"},
		{Limit: 1, After: canonical + "=="}, {Limit: 1, After: "AAAAAAAAAAAAAAAAAAAAAA"},
	} {
		if cursor, err := reauthenticationRecordOriginCursor(page); err == nil || cursor != nil {
			t.Fatal("invalid page obtained an inspection cursor")
		}
	}
	var repository *Repository
	if got, err := repository.ListUserAnonymizeReauthenticationRecordOrigins(t.Context(), nil, kernel.UserAnonymizeCascadeScope{}, UserAnonymizeMaterialSelection{}, UserAnonymizeReauthenticationRecordOriginPage{Limit: 1}); err == nil || !reflect.DeepEqual(got, UserAnonymizeReauthenticationRecordOrigins{}) {
		t.Fatal("unconfigured work returned origin progress")
	}
}

func TestUserAnonymizeReauthenticationRecordOriginsBinaryPages(t *testing.T) {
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
		want   UserAnonymizeReauthenticationRecordOrigins
	}{
		{"first", raw[:2], []byte{}, 1, UserAnonymizeReauthenticationRecordOrigins{Commands: ids[:1], NextCursor: ids[0], HasMore: true}},
		{"after-lookahead", raw[1:], raw[0], 1, UserAnonymizeReauthenticationRecordOrigins{Commands: ids[1:2], NextCursor: ids[1], HasMore: true}},
		{"tail", raw[2:], raw[1], 32, UserAnonymizeReauthenticationRecordOrigins{Commands: ids[2:], NextCursor: ids[2]}},
		{"empty", nil, raw[2], 32, UserAnonymizeReauthenticationRecordOrigins{}},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := collectReauthenticationRecordOrigins(t.Context(), &signinRecordOriginRows{raw: test.rows}, test.cursor, test.limit)
			if err != nil || !reflect.DeepEqual(got, test.want) {
				t.Fatal("binary page skipped a candidate or advanced from lookahead", err)
			}
		})
	}
	for _, bad := range [][][]byte{
		{raw[0], raw[0]}, {raw[1], raw[0]}, {raw[0], raw[1], raw[2]},
		{make([]byte, 15)}, {make([]byte, 16)}, {make([]byte, 17)},
	} {
		got, err := collectReauthenticationRecordOrigins(t.Context(), &signinRecordOriginRows{raw: bad}, []byte{}, 1)
		if err == nil || !reflect.DeepEqual(got, UserAnonymizeReauthenticationRecordOrigins{}) {
			t.Fatal("corrupt, unordered or overbounded page returned partial progress")
		}
	}
	if got, err := collectReauthenticationRecordOrigins(t.Context(), &signinRecordOriginRows{raw: raw[:1]}, raw[0], 1); err == nil || !reflect.DeepEqual(got, UserAnonymizeReauthenticationRecordOrigins{}) {
		t.Fatal("exclusive cursor was included in a page")
	}
	for _, rows := range []*signinRecordOriginRows{{raw: raw[:1], scanErr: errors.New("sensitive scan")}, {raw: raw[:1], rowsErr: errors.New("sensitive rows")}} {
		got, err := collectReauthenticationRecordOrigins(t.Context(), rows, []byte{}, 1)
		if err == nil || !reflect.DeepEqual(got, UserAnonymizeReauthenticationRecordOrigins{}) || err.Error() == "sensitive scan" || err.Error() == "sensitive rows" {
			t.Fatal("storage failure exposed material or returned partial progress")
		}
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := collectReauthenticationRecordOrigins(canceled, &signinRecordOriginRows{raw: raw[:1]}, []byte{}, 1); !errors.Is(err, context.Canceled) || !reflect.DeepEqual(got, UserAnonymizeReauthenticationRecordOrigins{}) {
		t.Fatal("cancellation returned origin progress", err)
	}
}

func TestUserAnonymizeReauthenticationRecordOriginsRedacted(t *testing.T) {
	got := UserAnonymizeReauthenticationRecordOrigins{Commands: []identity.CommandID{"sensitive"}, NextCursor: "sensitive", HasMore: true}
	if fmt.Sprintf("%+v", got) != "passwordpostgres.UserAnonymizeReauthenticationRecordOrigins(redacted)" {
		t.Fatal("origin diagnostics exposed original command custody")
	}
}
