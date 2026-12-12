package passwordpostgres

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestUserAnonymizePhoneResetRequestOutputProgressRejectsUnusableWork(t *testing.T) {
	var repository *Repository
	for _, ctx := range []context.Context{nil, t.Context()} {
		got, err := repository.StageUserAnonymizePhoneResetRequestOutputProgress(ctx, nil, kernel.UserAnonymizeCascadeScope{}, UserAnonymizeMaterialSelection{}, "", 1)
		if err == nil || got != (UserAnonymizePhoneResetRequestOutputProgressResult{}) {
			t.Fatal("unconfigured work returned phone reset-request output progress")
		}
	}
}

func TestUserAnonymizePhoneResetRequestOutputProgressRedactsOriginalCursor(t *testing.T) {
	got := UserAnonymizePhoneResetRequestOutputProgressResult{After: "sensitive", Exhausted: true, Disposed: 1}
	for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
		if fmt.Sprintf(format, got) != "passwordpostgres.UserAnonymizePhoneResetRequestOutputProgressResult(redacted)" {
			t.Fatal("phone reset-request progress diagnostics exposed original command custody")
		}
	}
}

func TestPhoneResetRequestOutputProgressCountsInspectedWindow(t *testing.T) {
	first, second, third := identity.CommandID("-wAAAAAAAAAAAAAAAAAAAA"), identity.CommandID("0AAAAAAAAAAAAAAAAAAAAA"), identity.CommandID("AQAAAAAAAAAAAAAAAAAAAA")
	for _, test := range []struct {
		name  string
		rows  []phoneResetRequestOriginProjection
		limit int
		want  UserAnonymizePhoneResetRequestOrigins
		count int
	}{
		{"empty", nil, 1, UserAnonymizePhoneResetRequestOrigins{Drained: true}, 0},
		{"absent before retained lookahead", []phoneResetRequestOriginProjection{{string(first), true, false}, {string(second), true, true}}, 1, UserAnonymizePhoneResetRequestOrigins{NextCursor: first}, 1},
		{"retained before absent lookahead", []phoneResetRequestOriginProjection{{string(first), true, true}, {string(second), true, false}}, 1, UserAnonymizePhoneResetRequestOrigins{Commands: []identity.CommandID{first}, NextCursor: first}, 1},
		{"mixed C-collation window", []phoneResetRequestOriginProjection{{string(first), true, true}, {string(second), true, false}, {string(third), true, true}}, 3, UserAnonymizePhoneResetRequestOrigins{Commands: []identity.CommandID{first, third}, NextCursor: third, Drained: true}, 3},
		{"absent tail", []phoneResetRequestOriginProjection{{string(first), true, false}, {string(second), true, false}}, 2, UserAnonymizePhoneResetRequestOrigins{NextCursor: second, Drained: true}, 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, count, err := collectCountedPhoneResetRequestOrigins(t.Context(), &phoneResetRequestOriginProjectionRows{values: test.rows}, UserAnonymizePhoneResetRequestOriginPage{Limit: test.limit})
			if err != nil || count != test.count || !reflect.DeepEqual(got, test.want) {
				t.Fatal("inspected count included lookahead or omitted an absent original", err)
			}
		})
	}
	for _, rows := range []phoneResetRequestOriginProjectionRows{
		{values: []phoneResetRequestOriginProjection{{string(first), true, true}, {string(second), false, false}}},
		{values: []phoneResetRequestOriginProjection{{string(first), true, true}}, rowsErr: errors.New("late failure")},
	} {
		got, count, err := collectCountedPhoneResetRequestOrigins(t.Context(), &rows, UserAnonymizePhoneResetRequestOriginPage{Limit: 1})
		if err == nil || count != 0 || !reflect.DeepEqual(got, UserAnonymizePhoneResetRequestOrigins{}) {
			t.Fatal("failed window exposed a partial candidate count")
		}
	}
}
