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
	ListUserAnonymizePasswordResetRequestOrigins(context.Context, pgx.Tx, kernel.UserAnonymizeCascadeScope, UserAnonymizeMaterialSelection, UserAnonymizePasswordResetRequestOriginPage) (UserAnonymizePasswordResetRequestOrigins, error)
} = (*Repository)(nil)

func TestUserAnonymizePasswordResetRequestOriginPageValidation(t *testing.T) {
	raw := make([]byte, 16)
	raw[0] = 251
	canonical := identity.CommandID(base64.RawURLEncoding.EncodeToString(raw))
	for _, page := range []UserAnonymizePasswordResetRequestOriginPage{
		{Limit: 1}, {Limit: 32, After: canonical},
	} {
		cursor, err := passwordResetRequestOriginCursor(page)
		if err != nil || cursor != string(page.After) {
			t.Fatal("valid bounded page lost its native text cursor", err)
		}
	}
	for _, page := range []UserAnonymizePasswordResetRequestOriginPage{
		{}, {Limit: -1}, {Limit: 33}, {Limit: 1, After: "bad"},
		{Limit: 1, After: canonical + "=="}, {Limit: 1, After: "AAAAAAAAAAAAAAAAAAAAAA"},
	} {
		if cursor, err := passwordResetRequestOriginCursor(page); err == nil || cursor != "" {
			t.Fatal("invalid page obtained an inspection cursor")
		}
	}
	var repository *Repository
	//glippy:ignore nil-flow -- this test proves absent native Work is rejected.
	if got, err := repository.ListUserAnonymizePasswordResetRequestOrigins(t.Context(), nil, kernel.UserAnonymizeCascadeScope{}, UserAnonymizeMaterialSelection{}, UserAnonymizePasswordResetRequestOriginPage{Limit: 1}); err == nil || !reflect.DeepEqual(got, UserAnonymizePasswordResetRequestOrigins{}) {
		t.Fatal("unconfigured work returned origin progress")
	}
}

func TestUserAnonymizePasswordResetRequestOriginsRedacted(t *testing.T) {
	got := UserAnonymizePasswordResetRequestOrigins{Commands: []identity.CommandID{"sensitive"}, NextCursor: "sensitive", HasMore: true}
	for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
		if fmt.Sprintf(format, got) != "passwordpostgres.UserAnonymizePasswordResetRequestOrigins(redacted)" {
			t.Fatal("origin diagnostics exposed original command custody")
		}
	}
}

func TestUserAnonymizePasswordResetRequestOriginsPage(t *testing.T) {
	// These native C-collation text keys order differently from their decoded
	// bytes. Discovery must preserve the database's ordering, not binary time.
	first := identity.CommandID("-wAAAAAAAAAAAAAAAAAAAA")
	second := identity.CommandID("AQAAAAAAAAAAAAAAAAAAAA")
	third := identity.CommandID("AgAAAAAAAAAAAAAAAAAAAA")
	for _, test := range []struct {
		name string
		rows []string
		page UserAnonymizePasswordResetRequestOriginPage
		want UserAnonymizePasswordResetRequestOrigins
	}{
		{name: "empty", page: UserAnonymizePasswordResetRequestOriginPage{Limit: 1}},
		{name: "exact limit", rows: []string{string(first)}, page: UserAnonymizePasswordResetRequestOriginPage{Limit: 1}, want: UserAnonymizePasswordResetRequestOrigins{Commands: []identity.CommandID{first}, NextCursor: first}},
		{name: "lookahead", rows: []string{string(first), string(second)}, page: UserAnonymizePasswordResetRequestOriginPage{Limit: 1}, want: UserAnonymizePasswordResetRequestOrigins{Commands: []identity.CommandID{first}, NextCursor: first, HasMore: true}},
		{name: "database text order", rows: []string{string(first), string(second), string(third)}, page: UserAnonymizePasswordResetRequestOriginPage{Limit: 3}, want: UserAnonymizePasswordResetRequestOrigins{Commands: []identity.CommandID{first, second, third}, NextCursor: third}},
		{name: "exclusive cursor", rows: []string{string(second)}, page: UserAnonymizePasswordResetRequestOriginPage{After: first, Limit: 1}, want: UserAnonymizePasswordResetRequestOrigins{Commands: []identity.CommandID{second}, NextCursor: second}},
	} {
		t.Run(test.name, func(t *testing.T) {
			rows := &passwordResetRequestOriginRows{values: test.rows}
			got, err := collectPasswordResetRequestOrigins(t.Context(), rows, test.page)
			if err != nil || !reflect.DeepEqual(got, test.want) {
				t.Fatal("wrong bounded origin page", err)
			}
		})
	}
}

func TestUserAnonymizePasswordResetRequestOriginsRejectsPartialProgress(t *testing.T) {
	first := "AQAAAAAAAAAAAAAAAAAAAA"
	second := "AgAAAAAAAAAAAAAAAAAAAA"
	third := "AwAAAAAAAAAAAAAAAAAAAA"
	for _, test := range []struct {
		name  string
		rows  passwordResetRequestOriginRows
		after identity.CommandID
	}{
		{name: "malformed returned origin", rows: passwordResetRequestOriginRows{values: []string{"malformed"}}},
		{name: "malformed lookahead", rows: passwordResetRequestOriginRows{values: []string{first, "malformed"}}},
		{name: "duplicate lookahead", rows: passwordResetRequestOriginRows{values: []string{first, first}}},
		{name: "cursor repeated", rows: passwordResetRequestOriginRows{values: []string{first}}, after: identity.CommandID(first)},
		{name: "excess rows", rows: passwordResetRequestOriginRows{values: []string{first, second, third}}},
		{name: "scan failure", rows: passwordResetRequestOriginRows{values: []string{first}, scanErr: errors.New("scan unavailable")}},
		{name: "late failure", rows: passwordResetRequestOriginRows{values: []string{first}, rowsErr: errors.New("rows unavailable")}},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := collectPasswordResetRequestOrigins(t.Context(), &test.rows, UserAnonymizePasswordResetRequestOriginPage{After: test.after, Limit: 1})
			if err == nil || !reflect.DeepEqual(got, UserAnonymizePasswordResetRequestOrigins{}) {
				t.Fatal("invalid rows returned partial progress")
			}
		})
	}
}

type passwordResetRequestOriginRows struct {
	pgx.Rows
	values  []string
	next    int
	scanErr error
	rowsErr error
}

func (r *passwordResetRequestOriginRows) Next() bool {
	if r.next == len(r.values) {
		return false
	}
	r.next++
	return true
}

func (r *passwordResetRequestOriginRows) Scan(dest ...any) error {
	if r.scanErr != nil {
		return r.scanErr
	}
	*dest[0].(*string) = r.values[r.next-1]
	return nil
}

func (r *passwordResetRequestOriginRows) Err() error { return r.rowsErr }
