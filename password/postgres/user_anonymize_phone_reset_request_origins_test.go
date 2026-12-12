package passwordpostgres

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

var _ interface {
	ListUserAnonymizePhoneResetRequestOrigins(context.Context, pgx.Tx, kernel.UserAnonymizeCascadeScope, UserAnonymizeMaterialSelection, UserAnonymizePhoneResetRequestOriginPage) (UserAnonymizePhoneResetRequestOrigins, error)
} = (*Repository)(nil)

func TestUserAnonymizePhoneResetRequestOriginsPageValidation(t *testing.T) {
	for _, page := range []UserAnonymizePhoneResetRequestOriginPage{{Limit: 1}, {Limit: 32, After: "-wAAAAAAAAAAAAAAAAAAAA"}} {
		cursor, err := phoneResetRequestOriginCursor(page)
		if err != nil || cursor != string(page.After) {
			t.Fatal("phone request candidate cursor lost canonical indexed text order", err)
		}
	}
	for _, page := range []UserAnonymizePhoneResetRequestOriginPage{
		{}, {Limit: -1}, {Limit: 33}, {Limit: 1, After: "bad"},
		{Limit: 1, After: "AQAAAAAAAAAAAAAAAAAAAA=="}, {Limit: 1, After: "AAAAAAAAAAAAAAAAAAAAAA"},
	} {
		if cursor, err := phoneResetRequestOriginCursor(page); err == nil || cursor != "" {
			t.Fatal("invalid phone request page obtained an inspection cursor")
		}
	}
	var repository *Repository
	got, err := repository.ListUserAnonymizePhoneResetRequestOrigins(t.Context(), nil, kernel.UserAnonymizeCascadeScope{}, UserAnonymizeMaterialSelection{}, UserAnonymizePhoneResetRequestOriginPage{Limit: 1})
	if err == nil || !reflect.DeepEqual(got, UserAnonymizePhoneResetRequestOrigins{}) {
		t.Fatal("unconfigured discovery returned progress")
	}
}

func TestUserAnonymizePhoneResetRequestOriginsCandidateWindow(t *testing.T) {
	first := identity.CommandID("-wAAAAAAAAAAAAAAAAAAAA")
	second := identity.CommandID("0AAAAAAAAAAAAAAAAAAAAA")
	third := identity.CommandID("AQAAAAAAAAAAAAAAAAAAAA")
	for _, test := range []struct {
		name string
		rows []phoneResetRequestOriginProjection
		page UserAnonymizePhoneResetRequestOriginPage
		want UserAnonymizePhoneResetRequestOrigins
	}{
		{"empty drained", nil, UserAnonymizePhoneResetRequestOriginPage{Limit: 1}, UserAnonymizePhoneResetRequestOrigins{Drained: true}},
		{"retained drained", []phoneResetRequestOriginProjection{{string(first), true, true}}, UserAnonymizePhoneResetRequestOriginPage{Limit: 1}, UserAnonymizePhoneResetRequestOrigins{Commands: []identity.CommandID{first}, NextCursor: first, Drained: true}},
		{"absent output advances without emitting", []phoneResetRequestOriginProjection{{string(first), true, false}, {string(second), true, true}}, UserAnonymizePhoneResetRequestOriginPage{Limit: 1}, UserAnonymizePhoneResetRequestOrigins{NextCursor: first}},
		{"lookahead never consumed", []phoneResetRequestOriginProjection{{string(first), true, true}, {string(second), true, false}}, UserAnonymizePhoneResetRequestOriginPage{Limit: 1}, UserAnonymizePhoneResetRequestOrigins{Commands: []identity.CommandID{first}, NextCursor: first}},
		{"text order not decoded bytes", []phoneResetRequestOriginProjection{{string(first), true, true}, {string(second), true, false}, {string(third), true, true}}, UserAnonymizePhoneResetRequestOriginPage{Limit: 3}, UserAnonymizePhoneResetRequestOrigins{Commands: []identity.CommandID{first, third}, NextCursor: third, Drained: true}},
		{"disposed tail drains with cursor", []phoneResetRequestOriginProjection{{string(third), true, false}}, UserAnonymizePhoneResetRequestOriginPage{After: second, Limit: 1}, UserAnonymizePhoneResetRequestOrigins{NextCursor: third, Drained: true}},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := collectPhoneResetRequestOrigins(t.Context(), &phoneResetRequestOriginProjectionRows{values: test.rows}, test.page)
			if err != nil || !reflect.DeepEqual(got, test.want) {
				t.Fatal("candidate-window output, continuation or drained state changed", err)
			}
		})
	}
}

func TestUserAnonymizePhoneResetRequestOriginsRejectsPartialProgress(t *testing.T) {
	first, second := "-wAAAAAAAAAAAAAAAAAAAA", "AQAAAAAAAAAAAAAAAAAAAA"
	for _, test := range []struct {
		name  string
		rows  phoneResetRequestOriginProjectionRows
		after identity.CommandID
	}{
		{name: "inconsistent original", rows: phoneResetRequestOriginProjectionRows{values: []phoneResetRequestOriginProjection{{first, false, false}}}},
		{name: "inconsistent lookahead", rows: phoneResetRequestOriginProjectionRows{values: []phoneResetRequestOriginProjection{{first, true, true}, {second, false, false}}}},
		{name: "duplicate origin", rows: phoneResetRequestOriginProjectionRows{values: []phoneResetRequestOriginProjection{{first, true, true}, {first, true, true}}}},
		{name: "out of indexed text order", rows: phoneResetRequestOriginProjectionRows{values: []phoneResetRequestOriginProjection{{second, true, true}, {first, true, true}}}},
		{name: "cursor repeated", after: identity.CommandID(first), rows: phoneResetRequestOriginProjectionRows{values: []phoneResetRequestOriginProjection{{first, true, true}}}},
		{name: "malformed origin", rows: phoneResetRequestOriginProjectionRows{values: []phoneResetRequestOriginProjection{{"bad", true, true}}}},
		{name: "too many rows", rows: phoneResetRequestOriginProjectionRows{values: []phoneResetRequestOriginProjection{{first, true, true}, {"0AAAAAAAAAAAAAAAAAAAAA", true, false}, {second, true, true}}}},
		{name: "scan failure", rows: phoneResetRequestOriginProjectionRows{values: []phoneResetRequestOriginProjection{{first, true, true}}, scanErr: errors.New("scan unavailable")}},
		{name: "late failure", rows: phoneResetRequestOriginProjectionRows{values: []phoneResetRequestOriginProjection{{first, true, true}}, rowsErr: errors.New("rows unavailable")}},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := collectPhoneResetRequestOrigins(t.Context(), &test.rows, UserAnonymizePhoneResetRequestOriginPage{After: test.after, Limit: 1})
			if err == nil || !reflect.DeepEqual(got, UserAnonymizePhoneResetRequestOrigins{}) {
				t.Fatal("ambiguous or unavailable origin projection returned progress")
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	got, err := collectPhoneResetRequestOrigins(ctx, &phoneResetRequestOriginProjectionRows{}, UserAnonymizePhoneResetRequestOriginPage{Limit: 1})
	if !errors.Is(err, context.Canceled) || !reflect.DeepEqual(got, UserAnonymizePhoneResetRequestOrigins{}) {
		t.Fatal("cancelled origin projection returned progress", err)
	}
}

func TestUserAnonymizePhoneResetRequestOriginsRedacted(t *testing.T) {
	value := UserAnonymizePhoneResetRequestOrigins{Commands: []identity.CommandID{"sensitive"}, NextCursor: "sensitive", Drained: true}
	for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
		if fmt.Sprintf(format, value) != "passwordpostgres.UserAnonymizePhoneResetRequestOrigins(redacted)" {
			t.Fatal("phone request origin diagnostics disclosed retained command custody")
		}
	}
}

type phoneResetRequestOriginProjection struct {
	origin          string
	exact, retained bool
}

type phoneResetRequestOriginProjectionRows struct {
	pgx.Rows
	values           []phoneResetRequestOriginProjection
	next             int
	scanErr, rowsErr error
}

func (r *phoneResetRequestOriginProjectionRows) Next() bool {
	if r.next == len(r.values) {
		return false
	}
	r.next++
	return true
}
func (r *phoneResetRequestOriginProjectionRows) Scan(dest ...any) error {
	if r.scanErr != nil {
		return r.scanErr
	}
	value := r.values[r.next-1]
	*dest[0].(*string), *dest[1].(*bool), *dest[2].(*bool) = value.origin, value.exact, value.retained
	return nil
}
func (r *phoneResetRequestOriginProjectionRows) Err() error { return r.rowsErr }
