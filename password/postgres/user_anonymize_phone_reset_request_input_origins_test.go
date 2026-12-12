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
	ListUserAnonymizePhoneResetRequestInputOrigins(context.Context, pgx.Tx, kernel.UserAnonymizeCascadeScope, UserAnonymizeMaterialSelection, UserAnonymizePhoneResetRequestOriginPage) (UserAnonymizePhoneResetRequestInputOrigins, error)
} = (*Repository)(nil)

func TestUserAnonymizePhoneResetRequestInputOriginsCandidateWindow(t *testing.T) {
	first := identity.CommandID("-wAAAAAAAAAAAAAAAAAAAA")
	second := identity.CommandID("0AAAAAAAAAAAAAAAAAAAAA")
	third := identity.CommandID("AQAAAAAAAAAAAAAAAAAAAA")
	for _, test := range []struct {
		name string
		rows []phoneResetRequestInputOriginProjection
		page UserAnonymizePhoneResetRequestOriginPage
		want UserAnonymizePhoneResetRequestInputOrigins
	}{
		{"empty drained", nil, UserAnonymizePhoneResetRequestOriginPage{Limit: 1}, UserAnonymizePhoneResetRequestInputOrigins{Drained: true}},
		{"original emitted without output or input disposition", []phoneResetRequestInputOriginProjection{{string(first), true}}, UserAnonymizePhoneResetRequestOriginPage{Limit: 1}, UserAnonymizePhoneResetRequestInputOrigins{Commands: []identity.CommandID{first}, NextCursor: first, Drained: true}},
		{"lookahead never consumed", []phoneResetRequestInputOriginProjection{{string(first), true}, {string(second), true}}, UserAnonymizePhoneResetRequestOriginPage{Limit: 1}, UserAnonymizePhoneResetRequestInputOrigins{Commands: []identity.CommandID{first}, NextCursor: first}},
		{"text order not decoded bytes", []phoneResetRequestInputOriginProjection{{string(first), true}, {string(second), true}, {string(third), true}}, UserAnonymizePhoneResetRequestOriginPage{Limit: 3}, UserAnonymizePhoneResetRequestInputOrigins{Commands: []identity.CommandID{first, second, third}, NextCursor: third, Drained: true}},
		{"continued tail drains", []phoneResetRequestInputOriginProjection{{string(third), true}}, UserAnonymizePhoneResetRequestOriginPage{After: second, Limit: 1}, UserAnonymizePhoneResetRequestInputOrigins{Commands: []identity.CommandID{third}, NextCursor: third, Drained: true}},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := collectPhoneResetRequestInputOrigins(t.Context(), &phoneResetRequestInputOriginRows{values: test.rows}, test.page)
			if err != nil || !reflect.DeepEqual(got, test.want) {
				t.Fatal("original candidate emission, continuation or drained state changed", err)
			}
		})
	}
}

func TestUserAnonymizePhoneResetRequestInputOriginsRejectsPartialProgress(t *testing.T) {
	first, second := "-wAAAAAAAAAAAAAAAAAAAA", "AQAAAAAAAAAAAAAAAAAAAA"
	for _, test := range []struct {
		name  string
		rows  phoneResetRequestInputOriginRows
		after identity.CommandID
	}{
		{name: "inconsistent original", rows: phoneResetRequestInputOriginRows{values: []phoneResetRequestInputOriginProjection{{first, false}}}},
		{name: "inconsistent lookahead", rows: phoneResetRequestInputOriginRows{values: []phoneResetRequestInputOriginProjection{{first, true}, {second, false}}}},
		{name: "duplicate origin", rows: phoneResetRequestInputOriginRows{values: []phoneResetRequestInputOriginProjection{{first, true}, {first, true}}}},
		{name: "out of indexed text order", rows: phoneResetRequestInputOriginRows{values: []phoneResetRequestInputOriginProjection{{second, true}, {first, true}}}},
		{name: "cursor repeated", after: identity.CommandID(first), rows: phoneResetRequestInputOriginRows{values: []phoneResetRequestInputOriginProjection{{first, true}}}},
		{name: "malformed origin", rows: phoneResetRequestInputOriginRows{values: []phoneResetRequestInputOriginProjection{{"bad", true}}}},
		{name: "too many rows", rows: phoneResetRequestInputOriginRows{values: []phoneResetRequestInputOriginProjection{{first, true}, {"0AAAAAAAAAAAAAAAAAAAAA", true}, {second, true}}}},
		{name: "scan failure", rows: phoneResetRequestInputOriginRows{values: []phoneResetRequestInputOriginProjection{{first, true}}, scanErr: errors.New("scan unavailable")}},
		{name: "late failure", rows: phoneResetRequestInputOriginRows{values: []phoneResetRequestInputOriginProjection{{first, true}}, rowsErr: errors.New("rows unavailable")}},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := collectPhoneResetRequestInputOrigins(t.Context(), &test.rows, UserAnonymizePhoneResetRequestOriginPage{After: test.after, Limit: 1})
			if err == nil || !reflect.DeepEqual(got, UserAnonymizePhoneResetRequestInputOrigins{}) {
				t.Fatal("ambiguous or unavailable original projection returned partial progress")
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	got, err := collectPhoneResetRequestInputOrigins(ctx, &phoneResetRequestInputOriginRows{}, UserAnonymizePhoneResetRequestOriginPage{Limit: 1})
	if !errors.Is(err, context.Canceled) || !reflect.DeepEqual(got, UserAnonymizePhoneResetRequestInputOrigins{}) {
		t.Fatal("cancelled original projection returned progress", err)
	}
}

func TestUserAnonymizePhoneResetRequestInputOriginsValidation(t *testing.T) {
	var repository *Repository
	got, err := repository.ListUserAnonymizePhoneResetRequestInputOrigins(t.Context(), nil, kernel.UserAnonymizeCascadeScope{}, UserAnonymizeMaterialSelection{}, UserAnonymizePhoneResetRequestOriginPage{Limit: 1})
	if err == nil || !reflect.DeepEqual(got, UserAnonymizePhoneResetRequestInputOrigins{}) {
		t.Fatal("unconfigured original discovery returned progress")
	}
}

func TestUserAnonymizePhoneResetRequestInputOriginsRedacted(t *testing.T) {
	value := UserAnonymizePhoneResetRequestInputOrigins{Commands: []identity.CommandID{"sensitive"}, NextCursor: "sensitive", Drained: true}
	for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
		if fmt.Sprintf(format, value) != "passwordpostgres.UserAnonymizePhoneResetRequestInputOrigins(redacted)" {
			t.Fatal("input origin diagnostics disclosed retained command custody")
		}
	}
}

type phoneResetRequestInputOriginProjection struct {
	origin string
	exact  bool
}

type phoneResetRequestInputOriginRows struct {
	pgx.Rows
	values           []phoneResetRequestInputOriginProjection
	next             int
	scanErr, rowsErr error
}

func (r *phoneResetRequestInputOriginRows) Next() bool {
	if r.next == len(r.values) {
		return false
	}
	r.next++
	return true
}

func (r *phoneResetRequestInputOriginRows) Scan(dest ...any) error {
	if r.scanErr != nil {
		return r.scanErr
	}
	value := r.values[r.next-1]
	*dest[0].(*string), *dest[1].(*bool) = value.origin, value.exact
	return nil
}

func (r *phoneResetRequestInputOriginRows) Err() error { return r.rowsErr }
