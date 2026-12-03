package postgres

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestPrivacySessionExportRequiresNativeScopeAndTrackingWork(t *testing.T) {
	for _, config := range []Config{
		{}, {Schema: "session_schema", MaximumDuration: 0},
		{Schema: "foreign.schema", MaximumDuration: time.Second},
		{Schema: "session_schema", MaximumDuration: time.Minute + time.Nanosecond},
	} {
		if owner, err := NewSessionPrivacyExportContributor(config); err == nil || owner != nil {
			t.Fatal("invalid native session projection configuration was accepted")
		}
	}
	owner, err := NewSessionPrivacyExportContributor(Config{Schema: "session_schema", MaximumDuration: time.Second})
	if err != nil || owner == nil || owner.Descriptor() != (kernel.ContributorDescriptor{Owner: "identity/session", ContractID: "identity/session/privacy-cut-v1", Version: 1}) {
		t.Fatal("wrong native session projection descriptor", err)
	}
	if position, err := owner.CapturePrivacyExportCut(t.Context(), kernel.PrivacyExportCutWork{}); err == nil || position != 0 {
		t.Fatal("session contributor captured a cut outside the original Work")
	}
	if fragment, err := owner.CapturePrivacyExportFragment(t.Context(), kernel.PrivacyExportFragmentWork{}); err == nil || fragment != (kernel.PrivacyExportFragmentCapture{}) {
		t.Fatal("session contributor staged output outside the original Work")
	}
}

func privacySessionExportFixture(id string) privacySessionExportRow {
	return privacySessionExportRow{
		id:             id,
		issuedAt:       "2026-10-03T00:00:00.123456789Z",
		expiresAt:      "2026-10-03T01:00:00.000000000Z",
		lastActivityAt: "2026-10-03T00:30:00.123456789Z",
	}
}

func TestPrivacySessionExportRowsPreserveClosedOrderedProjection(t *testing.T) {
	rows := []privacySessionExportRow{
		privacySessionExportFixture(`Browser/opaque:"\`),
		privacySessionExportFixture("browser-010"),
		privacySessionExportFixture("browser-2"),
	}
	before := append([]privacySessionExportRow(nil), rows...)
	got, err := encodePrivacySessionExportRows(rows)
	if err != nil {
		t.Fatal(err)
	}
	want := `[{"id":"Browser/opaque:\"\\","created_at":"2026-10-03T00:00:00.123456789Z","expires_at":"2026-10-03T01:00:00Z","last_seen_at":"2026-10-03T00:30:00.123456789Z"},{"id":"browser-010","created_at":"2026-10-03T00:00:00.123456789Z","expires_at":"2026-10-03T01:00:00Z","last_seen_at":"2026-10-03T00:30:00.123456789Z"},{"id":"browser-2","created_at":"2026-10-03T00:00:00.123456789Z","expires_at":"2026-10-03T01:00:00Z","last_seen_at":"2026-10-03T00:30:00.123456789Z"}]`
	if string(got) != want {
		t.Fatalf("closed canonical session projection changed: %s", got)
	}
	if !reflect.DeepEqual(rows, before) {
		t.Fatal("projection changed selected native rows")
	}
}

func TestPrivacySessionExportRowsAcceptActualStoredRecordTimes(t *testing.T) {
	stored, expiry, err := encodeRecord(testSession(t))
	if err != nil {
		t.Fatal(err)
	}
	var selected struct {
		SessionID      string
		IssuedAt       string
		LastActivityAt string
	}
	if err = json.Unmarshal(stored, &selected); err != nil {
		t.Fatal(err)
	}
	got, err := encodePrivacySessionExportRows([]privacySessionExportRow{{
		id:             selected.SessionID,
		issuedAt:       selected.IssuedAt,
		expiresAt:      expiry,
		lastActivityAt: selected.LastActivityAt,
	}})
	if err != nil {
		t.Fatal(err)
	}
	want := `[{"id":"session-a","created_at":"2026-10-03T00:00:00.123456789Z","expires_at":"2026-10-03T01:00:00.12345679Z","last_seen_at":"2026-10-03T00:00:00.123456789Z"}]`
	if string(got) != want {
		t.Fatalf("native record lost its selected fields or nanoseconds: %s", got)
	}
}

func TestPrivacySessionExportRowsAbsenceHasNoMarker(t *testing.T) {
	for _, rows := range [][]privacySessionExportRow{nil, {}} {
		got, err := encodePrivacySessionExportRows(rows)
		if err != nil || got != nil {
			t.Fatalf("absence produced data or failure: %q, %v", got, err)
		}
	}
}

func TestPrivacySessionExportRowsRejectInvalidOrUnorderedIDs(t *testing.T) {
	for name, ids := range map[string][]string{
		"empty":                             {""},
		"space":                             {"browser id"},
		"control":                           {"browser\n"},
		"delete":                            {"browser\x7f"},
		"invalid UTF-8":                     {string([]byte{0xff})},
		"oversized":                         {strings.Repeat("x", 129)},
		"duplicate":                         {"browser-a", "browser-a"},
		"decreasing":                        {"browser-b", "browser-a"},
		"numeric instead of bytewise order": {"browser-2", "browser-010"},
		"case-folded order":                 {"browser-a", "Browser-z"},
	} {
		t.Run(name, func(t *testing.T) {
			rows := make([]privacySessionExportRow, len(ids))
			for i, id := range ids {
				rows[i] = privacySessionExportFixture(id)
			}
			before := append([]privacySessionExportRow(nil), rows...)
			got, err := encodePrivacySessionExportRows(rows)
			if !errors.Is(err, ErrInvalidRecord) || got != nil {
				t.Fatalf("invalid selected rows produced data or unsafe failure: %q, %v", got, err)
			}
			if err.Error() != ErrInvalidRecord.Error() {
				t.Fatal("failure disclosed selected session data")
			}
			if !reflect.DeepEqual(rows, before) {
				t.Fatal("invalid selected rows were repaired or sorted")
			}
		})
	}
}

func TestPrivacySessionExportRowsPreserveMaximumOpaqueID(t *testing.T) {
	id := strings.Repeat("x", 128)
	got, err := encodePrivacySessionExportRows([]privacySessionExportRow{privacySessionExportFixture(id)})
	if err != nil {
		t.Fatal(err)
	}
	var decoded []struct {
		ID string `json:"id"`
	}
	if err = json.Unmarshal(got, &decoded); err != nil || len(decoded) != 1 || decoded[0].ID != id {
		t.Fatalf("maximum native opaque ID changed: %v", err)
	}
}

func TestPrivacySessionExportRowsRejectMalformedNativeTimes(t *testing.T) {
	invalidJSONTimes := []string{
		"", "not-a-time", "0000-01-01T00:00:00Z", "0001-01-01T00:00:00Z",
		"2026-02-30T00:00:00Z", "2026-10-03T00:00:00.1234567890Z",
		"2026-10-03T00:00:00.100Z", "2026-10-03T00:00:00,1Z",
		"2026-10-03T00:00:00+00:00", "2026-10-03T01:00:00+01:00",
		"2026-10-03T0:00:00Z", "2026-10-03T00:00:00z",
		"2026-10-03T00:00:60Z", " 2026-10-03T00:00:00Z",
	}
	for _, field := range []string{"issued_at", "last_activity_at"} {
		for i, value := range invalidJSONTimes {
			t.Run(fmt.Sprintf("%s/%d", field, i), func(t *testing.T) {
				row := privacySessionExportFixture("browser-a")
				if field == "issued_at" {
					row.issuedAt = value
				} else {
					row.lastActivityAt = value
				}
				assertPrivacySessionExportInvalid(t, []privacySessionExportRow{row})
			})
		}
	}
	for i, value := range []string{
		"", "not-a-time", "0000-01-01T00:00:00.000000000Z", "0001-01-01T00:00:00.000000000Z",
		"2026-02-30T01:00:00.000000000Z", "2026-10-03T01:00:00Z",
		"2026-10-03T01:00:00.00000000Z", "2026-10-03T01:00:00.0000000000Z",
		"2026-10-03T01:00:00,000000000Z", "2026-10-03T01:00:00.000000000+00:00",
		"2026-10-03T02:00:00.000000000+01:00", "2026-10-03T1:00:00.000000000Z",
		"2026-10-03T01:00:00.000000000z", "2026-10-03T01:00:60.000000000Z",
	} {
		t.Run(fmt.Sprintf("expires_at/%d", i), func(t *testing.T) {
			row := privacySessionExportFixture("browser-a")
			row.expiresAt = value
			assertPrivacySessionExportInvalid(t, []privacySessionExportRow{row})
		})
	}
}

func TestPrivacySessionExportRowsRejectInconsistentNativeLifetime(t *testing.T) {
	for name, mutate := range map[string]func(*privacySessionExportRow){
		"activity before issuance": func(row *privacySessionExportRow) {
			row.lastActivityAt = "2026-10-02T23:59:59Z"
		},
		"activity at expiry": func(row *privacySessionExportRow) {
			row.lastActivityAt = "2026-10-03T01:00:00Z"
		},
		"activity after expiry": func(row *privacySessionExportRow) {
			row.lastActivityAt = "2026-10-03T01:00:00.000000001Z"
		},
		"issuance at expiry": func(row *privacySessionExportRow) {
			row.issuedAt = "2026-10-03T01:00:00Z"
			row.lastActivityAt = row.issuedAt
		},
		"issuance after expiry": func(row *privacySessionExportRow) {
			row.issuedAt = "2026-10-03T01:00:00.000000001Z"
			row.lastActivityAt = row.issuedAt
		},
	} {
		t.Run(name, func(t *testing.T) {
			row := privacySessionExportFixture("browser-a")
			mutate(&row)
			assertPrivacySessionExportInvalid(t, []privacySessionExportRow{row})
		})
	}
}

func TestPrivacySessionExportRowsPreserveNativeYearAndNanosecondBoundaries(t *testing.T) {
	for name, row := range map[string]privacySessionExportRow{
		"first nonzero instant": {
			id:             "browser-first",
			issuedAt:       "0001-01-01T00:00:00.000000001Z",
			expiresAt:      "0001-01-01T00:00:00.000000003Z",
			lastActivityAt: "0001-01-01T00:00:00.000000002Z",
		},
		"last representable instant": {
			id:             "browser-last",
			issuedAt:       "9999-12-31T23:59:59.999999997Z",
			expiresAt:      "9999-12-31T23:59:59.999999999Z",
			lastActivityAt: "9999-12-31T23:59:59.999999998Z",
		},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := encodePrivacySessionExportRows([]privacySessionExportRow{row})
			if err != nil {
				t.Fatal(err)
			}
			want := fmt.Sprintf(`[{"id":%q,"created_at":%q,"expires_at":%q,"last_seen_at":%q}]`, row.id, row.issuedAt, row.expiresAt, row.lastActivityAt)
			if string(got) != want {
				t.Fatalf("native timeline boundary changed: %s", got)
			}
		})
	}
}

func TestPrivacySessionExportRowsDoNotFilterRetainedExpiredSessions(t *testing.T) {
	row := privacySessionExportRow{id: "browser-retained", issuedAt: "2000-01-01T00:00:00Z", expiresAt: "2000-01-01T01:00:00.000000000Z", lastActivityAt: "2000-01-01T00:00:00Z"}
	got, err := encodePrivacySessionExportRows([]privacySessionExportRow{row})
	if err != nil || string(got) != `[{"id":"browser-retained","created_at":"2000-01-01T00:00:00Z","expires_at":"2000-01-01T01:00:00Z","last_seen_at":"2000-01-01T00:00:00Z"}]` {
		t.Fatalf("retained historical session was omitted or changed: %q, %v", got, err)
	}
}

func TestPrivacySessionExportRowsBoundPartitionWithoutTruncation(t *testing.T) {
	rows := make([]privacySessionExportRow, 255)
	for i := range rows {
		rows[i] = privacySessionExportFixture(fmt.Sprintf("browser-%03d", i))
	}
	got, err := encodePrivacySessionExportRows(rows)
	if err != nil {
		t.Fatal(err)
	}
	var decoded []struct {
		ID string `json:"id"`
	}
	if err = json.Unmarshal(got, &decoded); err != nil || len(decoded) != 255 || decoded[254].ID != "browser-254" {
		t.Fatalf("maximum partition was truncated or changed: %v", err)
	}
	rows = append(rows, privacySessionExportFixture("browser-255"))
	assertPrivacySessionExportInvalid(t, rows)
	rows = rows[:255]
	rows[254].lastActivityAt = "malformed-private-value"
	assertPrivacySessionExportInvalid(t, rows)
}

func assertPrivacySessionExportInvalid(t *testing.T, rows []privacySessionExportRow) {
	t.Helper()
	got, err := encodePrivacySessionExportRows(rows)
	if !errors.Is(err, ErrInvalidRecord) || got != nil {
		t.Fatalf("invalid selected rows produced partial data or unsafe failure: %q, %v", got, err)
	}
	if err.Error() != ErrInvalidRecord.Error() {
		t.Fatal("failure disclosed selected session data")
	}
}
