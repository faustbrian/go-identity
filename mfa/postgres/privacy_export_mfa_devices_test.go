package mfapostgres

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"sort"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5/pgtype"
)

func TestPrivacyMFADevicesExportPreservesNativeRowsWithoutDuplicateTOTP(t *testing.T) {
	at := time.Date(2026, 12, 16, 8, 9, 10, 123456000, time.FixedZone("source", 3600))
	totp := []privacyTOTPExportRow{privacyTOTPExportTestRow("AAAAAAAAAAAAAAAAAAAAAg", at)}
	devices := []privacyMFADeviceExportRow{
		privacyMFADevicesTestRow("AAAAAAAAAAAAAAAAAAAAAQ", at),
		privacyMFADevicesTestRow("AAAAAAAAAAAAAAAAAAAAAw", at.Add(time.Second)),
	}
	want := `[{"id":"AAAAAAAAAAAAAAAAAAAAAQ","kind":"trusted-device","created_at":"2026-12-16T07:09:10.123456Z"},{"id":"AAAAAAAAAAAAAAAAAAAAAg","kind":"totp","created_at":"2026-12-16T07:09:10.123456Z"},{"id":"AAAAAAAAAAAAAAAAAAAAAw","kind":"trusted-device","created_at":"2026-12-16T07:09:11.123456Z"}]`
	for range 2 {
		got, err := encodePrivacyMFADevicesExport(totp, devices)
		if err != nil || string(got) != want {
			t.Fatal("combined projection changed persisted IDs, instants, kinds or C order", err)
		}
		var rows []map[string]any
		if json.Unmarshal(got, &rows) != nil || len(rows) != 3 {
			t.Fatal("combined native rows did not form portable data")
		}
		for _, row := range rows {
			if len(row) != 3 {
				t.Fatal("device projection exceeded its three-field allowlist")
			}
		}
		got[0] = '!'
	}
	if devices[0].issuedAt.Time != at || totp[0].factorID != "AAAAAAAAAAAAAAAAAAAAAg" {
		t.Fatal("encoding mutated original native rows")
	}
}

func TestPrivacyMFADevicesExportRejectsUnmatchedOrAmbiguousHistory(t *testing.T) {
	at := time.Date(2026, 12, 16, 8, 0, 0, 0, time.UTC)
	valid := privacyMFADevicesTestRow("AAAAAAAAAAAAAAAAAAAAAQ", at)
	for name, alter := range map[string]func(*privacyMFADeviceExportRow){
		"unmatched original custody":  func(r *privacyMFADeviceExportRow) { r.matched = false },
		"invalid opaque identity":     func(r *privacyMFADeviceExportRow) { r.id = "not-a-device-id" },
		"zero opaque identity":        func(r *privacyMFADeviceExportRow) { r.id = "AAAAAAAAAAAAAAAAAAAAAA" },
		"missing original instant":    func(r *privacyMFADeviceExportRow) { r.issuedAt.Valid = false },
		"zero original instant":       func(r *privacyMFADeviceExportRow) { r.issuedAt.Time = time.Time{} },
		"infinite original instant":   func(r *privacyMFADeviceExportRow) { r.issuedAt.InfinityModifier = pgtype.Infinity },
		"unportable original instant": func(r *privacyMFADeviceExportRow) { r.issuedAt.Time = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC) },
	} {
		t.Run(name, func(t *testing.T) {
			row := valid
			alter(&row)
			content, err := encodePrivacyMFADevicesExport(nil, []privacyMFADeviceExportRow{row})
			var unavailable identity.UnavailableError
			if content != nil || !errors.As(err, &unavailable) {
				t.Fatal("unproved retained row became data or absence", err)
			}
		})
	}
	second := privacyMFADevicesTestRow("AAAAAAAAAAAAAAAAAAAAAg", at)
	for _, rows := range [][]privacyMFADeviceExportRow{{valid, valid}, {second, valid}} {
		if content, err := encodePrivacyMFADevicesExport(nil, rows); err == nil || content != nil {
			t.Fatal("duplicate or decreasing device IDs became data")
		}
	}
	if content, err := encodePrivacyMFADevicesExport([]privacyTOTPExportRow{privacyTOTPExportTestRow(valid.id, at)}, []privacyMFADeviceExportRow{valid}); err == nil || content != nil {
		t.Fatal("cross-table ID collision produced duplicate portable IDs")
	}
	badFactor := privacyTOTPExportTestRow(second.id, at)
	badFactor.method = "otp"
	if content, err := encodePrivacyMFADevicesExport([]privacyTOTPExportRow{badFactor}, []privacyMFADeviceExportRow{valid}); err == nil || content != nil {
		t.Fatal("trusted devices hid an unsupported factor partition")
	}
}

func TestPrivacyMFADevicesExportHasOneCompleteCombinedBound(t *testing.T) {
	at := time.Date(2026, 12, 16, 8, 0, 0, 0, time.UTC)
	devices := make([]privacyMFADeviceExportRow, 101)
	for i := range devices {
		var raw [16]byte
		binary.BigEndian.PutUint64(raw[8:], uint64(i+1))
		devices[i] = privacyMFADevicesTestRow(base64.RawURLEncoding.EncodeToString(raw[:]), at)
	}
	sort.Slice(devices, func(i, j int) bool { return devices[i].id < devices[j].id })
	if content, err := encodePrivacyMFADevicesExport(nil, devices[:100]); err != nil || len(content) == 0 {
		t.Fatal("maximum complete native partition was rejected", err)
	}
	for _, count := range []int{100, 101} {
		totp := []privacyTOTPExportRow{privacyTOTPExportTestRow("_wAAAAAAAAAAAAAAAAAAAA", at)}
		if content, err := encodePrivacyMFADevicesExport(totp, devices[:count]); err == nil || content != nil {
			t.Fatal("combined partition overflow was silently truncated")
		}
	}
	if content, err := encodePrivacyMFADevicesExport(nil, nil); err != nil || len(content) != 0 {
		t.Fatal("known complete absence invented bytes", err)
	}
}

func TestPrivacyMFADevicesExportUsesOneOwnerAndOriginalWork(t *testing.T) {
	p := NewMFADevicesPrivacyExportContributor()
	var _ kernel.PrivacyExportStagedContributor = p
	if p.Descriptor() != NewTOTPPrivacyExportContributor().Descriptor() {
		t.Fatal("combined profile invented a second MFA owner or contract")
	}
	if registry, err := kernel.NewContributorRegistry([]kernel.Contributor{p, NewTOTPPrivacyExportContributor()}); err == nil || registry != nil {
		t.Fatal("both MFA profiles could register and duplicate the TOTP projection")
	}
	for _, ctx := range []context.Context{nil, context.Background()} {
		if position, err := p.CapturePrivacyExportCut(ctx, kernel.PrivacyExportCutWork{}); err == nil || position != 0 {
			t.Fatal("missing original Work manufactured a cut")
		}
		if capture, err := p.CapturePrivacyExportFragment(ctx, kernel.PrivacyExportFragmentWork{}); err == nil || capture != (kernel.PrivacyExportFragmentCapture{}) {
			t.Fatal("missing original Work manufactured data or absence")
		}
	}
}

func privacyMFADevicesTestRow(id string, at time.Time) privacyMFADeviceExportRow {
	return privacyMFADeviceExportRow{id: id, issuedAt: pgtype.Timestamptz{Time: at, Valid: true}, matched: true}
}
