package mfapostgres

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5/pgtype"
)

func TestPrivacyTOTPExportPreservesOnlyPersistedIDKindAndActualUTC(t *testing.T) {
	created := time.Date(2026, 12, 3, 10, 20, 30, 123456000, time.FixedZone("source", 2*60*60))
	rows := []privacyTOTPExportRow{
		privacyTOTPExportTestRow("AAAAAAAAAAAAAAAAAAAAAQ", created),
		privacyTOTPExportTestRow("AAAAAAAAAAAAAAAAAAAAAg", created.Add(time.Second)),
	}
	want := `[{"id":"AAAAAAAAAAAAAAAAAAAAAQ","kind":"totp","created_at":"2026-12-03T08:20:30.123456Z"},{"id":"AAAAAAAAAAAAAAAAAAAAAg","kind":"totp","created_at":"2026-12-03T08:20:31.123456Z"}]`
	for range 2 {
		content, err := encodePrivacyTOTPExport(rows)
		if err != nil || string(content) != want {
			t.Fatal("portable TOTP metadata changed persisted IDs, instants, order or allowlist", err)
		}
		var records []map[string]any
		if json.Unmarshal(content, &records) != nil || len(records) != 2 || len(records[0]) != 3 || len(records[1]) != 3 {
			t.Fatal("portable TOTP data did not retain the exact three-field allowlist")
		}
		content[0] = '!'
	}
	if rows[0].createdAt.Time != created || rows[0].factorID != "AAAAAAAAAAAAAAAAAAAAAQ" {
		t.Fatal("encoding mutated native metadata")
	}
}

func TestPrivacyTOTPExportRequiresCompleteSupportedReferenceMatch(t *testing.T) {
	valid := privacyTOTPExportTestRow("AAAAAAAAAAAAAAAAAAAAAQ", time.Date(2026, 12, 3, 8, 0, 0, 0, time.UTC))
	for name, alter := range map[string]func(*privacyTOTPExportRow){
		"OTP is not TOTP":          func(r *privacyTOTPExportRow) { r.method = "otp" },
		"security key is not TOTP": func(r *privacyTOTPExportRow) { r.method = "security-key" },
		"unknown method":           func(r *privacyTOTPExportRow) { r.method = "unknown" },
		"missing method":           func(r *privacyTOTPExportRow) { r.method = "" },
		"reference without native row": func(r *privacyTOTPExportRow) {
			r.factorID = ""
			r.createdAt = pgtype.Timestamptz{}
		},
		"native row without reference": func(r *privacyTOTPExportRow) {
			r.referenceID = ""
			r.method = ""
		},
		"mismatched native identity": func(r *privacyTOTPExportRow) { r.factorID = "AAAAAAAAAAAAAAAAAAAAAg" },
		"malformed identity": func(r *privacyTOTPExportRow) {
			r.referenceID = "not-an-opaque-factor-id"
			r.factorID = r.referenceID
		},
		"zero identity": func(r *privacyTOTPExportRow) {
			r.referenceID = strings.Repeat("A", 22)
			r.factorID = r.referenceID
		},
		"noncanonical identity": func(r *privacyTOTPExportRow) {
			r.referenceID = "AAAAAAAAAAAAAAAAAAAAAR"
			r.factorID = r.referenceID
		},
		"missing creation timestamp":  func(r *privacyTOTPExportRow) { r.createdAt = pgtype.Timestamptz{} },
		"zero creation timestamp":     func(r *privacyTOTPExportRow) { r.createdAt.Time = time.Time{} },
		"infinite creation timestamp": func(r *privacyTOTPExportRow) { r.createdAt.InfinityModifier = pgtype.Infinity },
		"unportable creation year":    func(r *privacyTOTPExportRow) { r.createdAt.Time = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC) },
	} {
		t.Run(name, func(t *testing.T) {
			row := valid
			alter(&row)
			content, err := encodePrivacyTOTPExport([]privacyTOTPExportRow{row})
			var unavailable identity.UnavailableError
			if content != nil || !errors.As(err, &unavailable) {
				t.Fatal("unsupported, incomplete or malformed selection became portable TOTP data", err)
			}
		})
	}
}

func TestPrivacyTOTPExportRequiresCOrderAndRejectsDuplicateIDs(t *testing.T) {
	created := time.Date(2026, 12, 3, 8, 0, 0, 0, time.UTC)
	// Encoded ASCII/C order differs from decoded identifier byte order.
	first := privacyTOTPExportTestRow("-wAAAAAAAAAAAAAAAAAAAA", created)
	second := privacyTOTPExportTestRow("AAAAAAAAAAAAAAAAAAAAAQ", created)
	if content, err := encodePrivacyTOTPExport([]privacyTOTPExportRow{first, second}); err != nil || len(content) == 0 {
		t.Fatal("native C-order selection was reinterpreted as decoded ID order", err)
	}
	for _, rows := range [][]privacyTOTPExportRow{{first, first}, {second, first}} {
		content, err := encodePrivacyTOTPExport(rows)
		var unavailable identity.UnavailableError
		if content != nil || !errors.As(err, &unavailable) {
			t.Fatal("duplicate or decreasing native IDs became a portable selection", err)
		}
	}
}

func TestPrivacyTOTPExportEmptyAndBoundedLookahead(t *testing.T) {
	for _, rows := range [][]privacyTOTPExportRow{nil, {}} {
		if content, err := encodePrivacyTOTPExport(rows); err != nil || len(content) != 0 {
			t.Fatal("proven empty selection invented portable bytes", err)
		}
	}
	created := time.Date(2026, 12, 3, 8, 0, 0, 0, time.UTC)
	rows := make([]privacyTOTPExportRow, 101)
	for i := range rows {
		var raw [16]byte
		binary.BigEndian.PutUint64(raw[8:], uint64(i+1))
		rows[i] = privacyTOTPExportTestRow(base64.RawURLEncoding.EncodeToString(raw[:]), created)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].factorID < rows[j].factorID })
	content, err := encodePrivacyTOTPExport(rows[:100])
	var records []map[string]any
	if err != nil || json.Unmarshal(content, &records) != nil || len(records) != 100 {
		t.Fatal("maximum complete selected partition was rejected", err)
	}
	content, err = encodePrivacyTOTPExport(rows)
	var unavailable identity.UnavailableError
	if content != nil || !errors.As(err, &unavailable) {
		t.Fatal("lookahead overflow was silently truncated", err)
	}
}

func TestPrivacyTOTPExportRequiresKnownNativeAuthority(t *testing.T) {
	for _, active := range []int32{0, 1, 64} {
		if err := validatePrivacyTOTPExportAuthority("1", active); err != nil {
			t.Fatal("known native factor authority was rejected", err)
		}
	}
	for _, authority := range []struct {
		version string
		active  int32
	}{{"", 0}, {"0", 0}, {"01", 0}, {"18446744073709551616", 0}, {"1", -1}, {"1", 65}} {
		var unavailable identity.UnavailableError
		if err := validatePrivacyTOTPExportAuthority(authority.version, authority.active); !errors.As(err, &unavailable) {
			t.Fatal("unknown or corrupt authority became authoritative absence", err)
		}
	}
}

func TestPrivacyTOTPExportRequiresLiveOriginalWork(t *testing.T) {
	p := NewTOTPPrivacyExportContributor()
	var _ kernel.PrivacyExportStagedContributor = p
	for _, ctx := range []context.Context{nil, context.Background()} {
		if position, err := p.CapturePrivacyExportCut(ctx, kernel.PrivacyExportCutWork{}); err == nil || position != 0 {
			t.Fatal("missing original Work manufactured a TOTP cut")
		}
		if capture, err := p.CapturePrivacyExportFragment(ctx, kernel.PrivacyExportFragmentWork{}); err == nil || capture != (kernel.PrivacyExportFragmentCapture{}) {
			t.Fatal("missing original Work manufactured TOTP data or not-applicable")
		}
	}
}

func privacyTOTPExportTestRow(id string, at time.Time) privacyTOTPExportRow {
	return privacyTOTPExportRow{referenceID: id, method: "totp", factorID: id, createdAt: pgtype.Timestamptz{Time: at, Valid: true}}
}

// TestPrivacyTOTPExportSkipsOtherMethodsReferences proves a user with OTP or
// security-key factors beside or instead of TOTP still exports: their
// references, which have no TOTP row, are skipped, while the TOTP rows keep
// their order and identity checks.
func TestPrivacyTOTPExportSkipsOtherMethodsReferences(t *testing.T) {
	created := time.Date(2026, 12, 3, 8, 0, 0, 0, time.UTC)
	other := func(id, method string) privacyTOTPExportRow {
		return privacyTOTPExportRow{referenceID: id, method: method}
	}
	totp := privacyTOTPExportTestRow("AAAAAAAAAAAAAAAAAAAAAg", created)
	content, err := encodePrivacyTOTPExport([]privacyTOTPExportRow{other("AAAAAAAAAAAAAAAAAAAAAQ", "otp"), totp, other("AAAAAAAAAAAAAAAAAAAAAw", "security-key")})
	var projected []map[string]string
	if err != nil || json.Unmarshal(content, &projected) != nil || len(projected) != 1 || projected[0]["id"] != totp.factorID || projected[0]["kind"] != "totp" {
		t.Fatal("other methods' references blocked or entered the TOTP export", err, string(content))
	}
	if content, err := encodePrivacyTOTPExport([]privacyTOTPExportRow{other("AAAAAAAAAAAAAAAAAAAAAQ", "otp"), other("AAAAAAAAAAAAAAAAAAAAAw", "security-key")}); err != nil || len(content) != 0 {
		t.Fatal("a user with only other methods did not export nothing", err, string(content))
	}
	for name, rows := range map[string][]privacyTOTPExportRow{
		"duplicate other reference":    {other("AAAAAAAAAAAAAAAAAAAAAQ", "otp"), other("AAAAAAAAAAAAAAAAAAAAAQ", "otp")},
		"other reference out of order": {other("AAAAAAAAAAAAAAAAAAAAAw", "otp"), totp},
		"malformed other reference":    {other("not-an-opaque-factor-id", "otp")},
		"unknown method without a row": {other("AAAAAAAAAAAAAAAAAAAAAQ", "unknown")},
	} {
		if content, err := encodePrivacyTOTPExport(rows); content != nil || !errors.As(err, new(identity.UnavailableError)) {
			t.Fatal("an inconsistent other-method selection was exported for", name, err)
		}
	}
}
