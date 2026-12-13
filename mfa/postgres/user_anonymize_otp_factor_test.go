package mfapostgres

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

func TestUserAnonymizeOTPFactorPageRejectsUnboundAdmission(t *testing.T) {
	selection := kernel.UserAnonymizeConsumerSelection{ID: "identity/mfa"}
	for _, page := range []UserAnonymizeOTPFactorPage{{}, {Limit: 65}, {Limit: 1, AfterFactorID: "invalid"}, {Limit: 1}} {
		for _, ctx := range []context.Context{nil, context.Background()} {
			got, err := EraseUserAnonymizeOTPFactorPage(ctx, nil, kernel.UserAnonymizeCascadeScope{}, selection, page)
			if err == nil || got != (UserAnonymizeOTPFactorPageResult{}) {
				t.Fatal("invalid page or missing native transaction produced erasure authority", err)
			}
		}
	}
	selection.ID = "identity/session"
	if got, err := EraseUserAnonymizeOTPFactorPage(context.Background(), nil, kernel.UserAnonymizeCascadeScope{}, selection, UserAnonymizeOTPFactorPage{Limit: 1}); err == nil || got != (UserAnonymizeOTPFactorPageResult{}) {
		t.Fatal("another frozen consumer could select OTP erasure", err)
	}
}

func TestUserAnonymizeOTPFactorPageReaderPreservesFiniteOrderedMetadata(t *testing.T) {
	rows := &userAnonymizeOTPTestRows{values: []userAnonymizeOTPTestRow{
		{id: "AAAAAAAAAAAAAAAAAAAAAQ", version: "7", state: 1, material: true},
		{id: "AAAAAAAAAAAAAAAAAAAAAg", version: "18446744073709551615", state: 3},
	}}
	got, err := readUserAnonymizeOTPFactorPage(rows, UserAnonymizeOTPFactorPage{Limit: 1})
	want := []userAnonymizeOTPFactorRow{
		{id: "AAAAAAAAAAAAAAAAAAAAAQ", version: 7, state: 1, material: true},
		{id: "AAAAAAAAAAAAAAAAAAAAAg", version: ^uint64(0), state: 3},
	}
	if err != nil || !reflect.DeepEqual(got, want) || !rows.closed {
		t.Fatal("finite row reader lost native state, lookahead or cleanup", got, err)
	}
}

func TestUserAnonymizeOTPFactorPageReaderRejectsCorruptOrUnboundedMetadata(t *testing.T) {
	valid := userAnonymizeOTPTestRow{id: "AAAAAAAAAAAAAAAAAAAAAQ", version: "7", state: 2, material: true}
	for _, mode := range []string{"bad ID", "zero", "noncanonical", "overflow", "bad state", "duplicate", "before cursor", "too many", "scan failure", "stream failure"} {
		t.Run(mode, func(t *testing.T) {
			rows := &userAnonymizeOTPTestRows{values: []userAnonymizeOTPTestRow{valid}}
			page := UserAnonymizeOTPFactorPage{Limit: 1}
			switch mode {
			case "bad ID":
				rows.values[0].id = "invalid"
			case "zero":
				rows.values[0].version = "0"
			case "noncanonical":
				rows.values[0].version = "07"
			case "overflow":
				rows.values[0].version = "18446744073709551616"
			case "bad state":
				rows.values[0].state = 4
			case "duplicate":
				rows.values = append(rows.values, valid)
			case "before cursor":
				page.AfterFactorID = "AAAAAAAAAAAAAAAAAAAAAg"
			case "too many":
				second, third := valid, valid
				second.id, third.id = "AAAAAAAAAAAAAAAAAAAAAg", "AAAAAAAAAAAAAAAAAAAAAw"
				rows.values = append(rows.values, second, third)
			case "scan failure":
				rows.scanErr = errors.New("synthetic scan failure")
			case "stream failure":
				rows.rowErr = errors.New("synthetic stream failure")
			}
			if got, err := readUserAnonymizeOTPFactorPage(rows, page); err == nil || got != nil || !rows.closed {
				t.Fatal("untrusted native OTP metadata supplied an erasure page or leaked rows", got, err)
			}
		})
	}
}

func TestUserAnonymizeOTPFactorPageDiagnosticsRedactCursorAndState(t *testing.T) {
	for _, value := range []any{
		UserAnonymizeOTPFactorPage{AfterFactorID: "AAAAAAAAAAAAAAAAAAAAAQ", Limit: 17},
		UserAnonymizeOTPFactorPageResult{NextFactorID: "AAAAAAAAAAAAAAAAAAAAAQ", Erased: 17, Examined: 17, More: true},
	} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
			got := fmt.Sprintf(verb, value)
			if !strings.Contains(got, "(redacted)") || strings.Contains(got, "AAAAAAAAAAAAAAAAAAAAAQ") || strings.Contains(got, "17") {
				t.Fatal("OTP anonymization diagnostics exposed personal cursor or page state", got)
			}
		}
	}
}

type userAnonymizeOTPTestRow struct {
	id, version string
	state       int16
	material    bool
}

// Only row streaming is doubled here. Native SQL, locks, rollback and durable
// state are exercised by the separate PostgreSQL storage/Reference witnesses.
type userAnonymizeOTPTestRows struct {
	pgx.Rows
	values          []userAnonymizeOTPTestRow
	index           int
	closed          bool
	scanErr, rowErr error
}

func (r *userAnonymizeOTPTestRows) Next() bool {
	if r.closed || r.index == len(r.values) {
		return false
	}
	r.index++
	return true
}

func (r *userAnonymizeOTPTestRows) Scan(dest ...any) error {
	if r.scanErr != nil {
		return r.scanErr
	}
	v := r.values[r.index-1]
	*dest[0].(*string), *dest[1].(*string) = v.id, v.version
	*dest[2].(*int16), *dest[3].(*bool) = v.state, v.material
	return nil
}

func (r *userAnonymizeOTPTestRows) Close()     { r.closed = true }
func (r *userAnonymizeOTPTestRows) Err() error { return r.rowErr }
