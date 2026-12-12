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
	ListUserAnonymizeMFAPrimaryOrigins(context.Context, pgx.Tx, kernel.UserAnonymizeCascadeScope, UserAnonymizeMaterialSelection, UserAnonymizeMFAPrimaryOriginPage) (UserAnonymizeMFAPrimaryOrigins, error)
} = (*Repository)(nil)

func TestUserAnonymizeMFAPrimaryOriginPageValidation(t *testing.T) {
	raw := make([]byte, 16)
	raw[0] = 251
	canonical := identity.CommandID(base64.RawURLEncoding.EncodeToString(raw))
	for _, page := range []UserAnonymizeMFAPrimaryOriginPage{
		{Limit: 1}, {Limit: 32, After: canonical},
	} {
		cursor, err := signinRecordOriginCursor(UserAnonymizeSigninRecordOriginPage(page))
		if err != nil {
			t.Fatal("valid bounded MFA primary page was rejected", err)
		}
		if page.After == "" {
			if cursor == nil || len(cursor) != 0 {
				t.Fatal("initial MFA primary page did not start before native command IDs")
			}
		} else if !reflect.DeepEqual(cursor, raw) {
			t.Fatal("MFA primary cursor lost its native binary ordering")
		}
	}
	for _, page := range []UserAnonymizeMFAPrimaryOriginPage{
		{}, {Limit: -1}, {Limit: 33}, {Limit: 1, After: "bad"},
		{Limit: 1, After: canonical + "=="}, {Limit: 1, After: "AAAAAAAAAAAAAAAAAAAAAA"},
	} {
		if cursor, err := signinRecordOriginCursor(UserAnonymizeSigninRecordOriginPage(page)); err == nil || cursor != nil {
			t.Fatal("invalid MFA primary page obtained an inspection cursor")
		}
	}
	var repository *Repository
	if got, err := repository.ListUserAnonymizeMFAPrimaryOrigins(t.Context(), nil, kernel.UserAnonymizeCascadeScope{}, UserAnonymizeMaterialSelection{}, UserAnonymizeMFAPrimaryOriginPage{Limit: 1}); err == nil || !reflect.DeepEqual(got, UserAnonymizeMFAPrimaryOrigins{}) {
		t.Fatal("unconfigured work returned MFA primary origin progress")
	}
}

func TestUserAnonymizeMFAPrimaryOriginsBinaryPages(t *testing.T) {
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
		want   UserAnonymizeMFAPrimaryOrigins
	}{
		{"first", raw[:2], []byte{}, 1, UserAnonymizeMFAPrimaryOrigins{Commands: ids[:1], NextCursor: ids[0], HasMore: true}},
		{"after-lookahead", raw[1:], raw[0], 1, UserAnonymizeMFAPrimaryOrigins{Commands: ids[1:2], NextCursor: ids[1], HasMore: true}},
		{"tail", raw[2:], raw[1], 32, UserAnonymizeMFAPrimaryOrigins{Commands: ids[2:], NextCursor: ids[2]}},
		{"empty", nil, raw[2], 32, UserAnonymizeMFAPrimaryOrigins{}},
	} {
		t.Run(test.name, func(t *testing.T) {
			result, err := collectSigninRecordOrigins(t.Context(), &signinRecordOriginRows{raw: test.rows}, test.cursor, test.limit)
			if err != nil || !reflect.DeepEqual(UserAnonymizeMFAPrimaryOrigins(result), test.want) {
				t.Fatal("MFA primary binary page skipped a candidate or advanced from lookahead", err)
			}
		})
	}
	for _, bad := range [][][]byte{
		{raw[0], raw[0]}, {raw[1], raw[0]}, {raw[0], raw[1], raw[2]},
		{make([]byte, 15)}, {make([]byte, 16)}, {make([]byte, 17)},
	} {
		result, err := collectSigninRecordOrigins(t.Context(), &signinRecordOriginRows{raw: bad}, []byte{}, 1)
		if err == nil || !reflect.DeepEqual(UserAnonymizeMFAPrimaryOrigins(result), UserAnonymizeMFAPrimaryOrigins{}) {
			t.Fatal("corrupt, unordered or overbounded MFA primary page returned partial progress")
		}
	}
	if result, err := collectSigninRecordOrigins(t.Context(), &signinRecordOriginRows{raw: raw[:1]}, raw[0], 1); err == nil || !reflect.DeepEqual(UserAnonymizeMFAPrimaryOrigins(result), UserAnonymizeMFAPrimaryOrigins{}) {
		t.Fatal("exclusive MFA primary cursor was included in a page")
	}
	for _, rows := range []*signinRecordOriginRows{
		{raw: raw[:1], scanErr: errors.New("sensitive scan")},
		{raw: raw[:1], rowsErr: errors.New("sensitive rows")},
	} {
		result, err := collectSigninRecordOrigins(t.Context(), rows, []byte{}, 1)
		if err == nil || !reflect.DeepEqual(UserAnonymizeMFAPrimaryOrigins(result), UserAnonymizeMFAPrimaryOrigins{}) || err.Error() == "sensitive scan" || err.Error() == "sensitive rows" {
			t.Fatal("MFA primary storage failure exposed material or returned partial progress")
		}
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if result, err := collectSigninRecordOrigins(canceled, &signinRecordOriginRows{raw: raw[:1]}, []byte{}, 1); !errors.Is(err, context.Canceled) || !reflect.DeepEqual(UserAnonymizeMFAPrimaryOrigins(result), UserAnonymizeMFAPrimaryOrigins{}) {
		t.Fatal("cancellation returned MFA primary origin progress", err)
	}
}

func TestUserAnonymizeMFAPrimaryOriginsRedacted(t *testing.T) {
	got := UserAnonymizeMFAPrimaryOrigins{Commands: []identity.CommandID{"sensitive"}, NextCursor: "sensitive", HasMore: true}
	if fmt.Sprintf("%+v", got) != "passwordpostgres.UserAnonymizeMFAPrimaryOrigins(redacted)" {
		t.Fatal("MFA primary origin diagnostics exposed original command custody")
	}
}
