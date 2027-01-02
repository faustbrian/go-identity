package mfapostgres

import (
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
)

func privacyMFAFactorsTestRow(id, method, label string, at time.Time) privacyMFAFactorsExportRow {
	return privacyMFAFactorsExportRow{referenceID: id, referenceMethod: method, factorID: id, method: method, label: label, createdAt: pgtype.Timestamptz{Time: at, Valid: true}}
}

// The factors profile exports every method's ID, kind, UTC creation time and
// label in ID order, skips a removed security key's bare reference, and adds
// label-less devices when selected.
func TestPrivacyMFAFactorsExportProjectsEveryMethodWithLabels(t *testing.T) {
	at := time.Date(2026, 12, 3, 10, 20, 30, 123456000, time.FixedZone("source", 2*60*60))
	factors := []privacyMFAFactorsExportRow{
		privacyMFAFactorsTestRow("AAAAAAAAAAAAAAAAAAAAAQ", "totp", "Phone", at),
		privacyMFAFactorsTestRow("AAAAAAAAAAAAAAAAAAAAAg", "otp", "", at.Add(time.Second)),
		{referenceID: "AAAAAAAAAAAAAAAAAAAAAw", referenceMethod: "security-key"},
		privacyMFAFactorsTestRow("AAAAAAAAAAAAAAAAAAAABA", "security-key", "Work key", at.Add(2*time.Second)),
	}
	content, n, err := encodePrivacyMFAFactorsExport(factors, nil)
	want := `[{"id":"AAAAAAAAAAAAAAAAAAAAAQ","kind":"totp","created_at":"2026-12-03T08:20:30.123456Z","label":"Phone"},{"id":"AAAAAAAAAAAAAAAAAAAAAg","kind":"otp","created_at":"2026-12-03T08:20:31.123456Z","label":""},{"id":"AAAAAAAAAAAAAAAAAAAABA","kind":"security-key","created_at":"2026-12-03T08:20:32.123456Z","label":"Work key"}]`
	if err != nil || n != 3 || string(content) != want {
		t.Fatal("the factors profile changed IDs, kinds, instants, labels or order", err, string(content))
	}
	devices := []privacyMFADeviceExportRow{{id: "AAAAAAAAAAAAAAAAAAAACA", issuedAt: pgtype.Timestamptz{Time: at, Valid: true}, matched: true}}
	content, n, err = encodePrivacyMFAFactorsExport(factors, devices)
	if err != nil || n != 4 || string(content) != want[:len(want)-1]+`,{"id":"AAAAAAAAAAAAAAAAAAAACA","kind":"trusted-device","created_at":"2026-12-03T08:20:30.123456Z"}]` {
		t.Fatal("the devices variant did not add a label-less device in ID order", err, string(content))
	}
	if content, n, err := encodePrivacyMFAFactorsExport([]privacyMFAFactorsExportRow{{referenceID: "AAAAAAAAAAAAAAAAAAAAAw", referenceMethod: "security-key"}}, nil); err != nil || n != 0 || content != nil {
		t.Fatal("only a removed key's reference is not known absence", err)
	}
	valid := privacyMFAFactorsTestRow("AAAAAAAAAAAAAAAAAAAAAQ", "totp", "", at)
	for name, alter := range map[string]func(*privacyMFAFactorsExportRow){
		"unknown method":       func(r *privacyMFAFactorsExportRow) { r.method, r.referenceMethod = "sms", "sms" },
		"method mismatch":      func(r *privacyMFAFactorsExportRow) { r.method = "otp" },
		"reference only, totp": func(r *privacyMFAFactorsExportRow) { r.factorID, r.method, r.createdAt = "", "", pgtype.Timestamptz{} },
		"reference only, otp": func(r *privacyMFAFactorsExportRow) {
			r.referenceMethod, r.factorID, r.method, r.createdAt = "otp", "", "", pgtype.Timestamptz{}
		},
		"native without reference": func(r *privacyMFAFactorsExportRow) { r.referenceID, r.referenceMethod = "", "" },
		"mismatched identity":      func(r *privacyMFAFactorsExportRow) { r.factorID = "AAAAAAAAAAAAAAAAAAAAAg" },
		"missing time":             func(r *privacyMFAFactorsExportRow) { r.createdAt = pgtype.Timestamptz{} },
		"infinite time":            func(r *privacyMFAFactorsExportRow) { r.createdAt.InfinityModifier = pgtype.Infinity },
		"oversized label": func(r *privacyMFAFactorsExportRow) {
			r.label = string(make([]byte, 129))
		},
	} {
		row := valid
		alter(&row)
		if content, _, err := encodePrivacyMFAFactorsExport([]privacyMFAFactorsExportRow{row}, nil); err == nil || content != nil {
			t.Fatal("an unsupported factor row was exported:", name)
		}
	}
	if _, _, err := encodePrivacyMFAFactorsExport([]privacyMFAFactorsExportRow{valid, valid}, nil); err == nil {
		t.Fatal("duplicate factor IDs were exported")
	}
	if _, _, err := encodePrivacyMFAFactorsExport([]privacyMFAFactorsExportRow{valid}, []privacyMFADeviceExportRow{{id: valid.factorID, issuedAt: valid.createdAt, matched: true}}); err == nil {
		t.Fatal("a device colliding with a factor ID was exported")
	}
	if _, _, err := encodePrivacyMFAFactorsExport([]privacyMFAFactorsExportRow{{referenceID: "not-an-opaque-id", referenceMethod: "security-key"}}, nil); err == nil {
		t.Fatal("a removed key with an invalid reference ID was skipped")
	}
	// 101 distinct ascending IDs: removing the bound would admit every
	// over-bound row below.
	id := func(i int) string {
		return "AAAAAAAAAAAAAAAAAAA" + string(rune('B'+i/26)) + string(rune('A'+i%26)) + "A"
	}
	var factors101 []privacyMFAFactorsExportRow
	var devices101 []privacyMFADeviceExportRow
	for i := range 101 {
		factors101 = append(factors101, privacyMFAFactorsTestRow(id(i), "totp", "", at))
		devices101 = append(devices101, privacyMFADeviceExportRow{id: id(i), issuedAt: pgtype.Timestamptz{Time: at, Valid: true}, matched: true})
	}
	if _, n, err := encodePrivacyMFAFactorsExport(factors101[:100], nil); err != nil || n != 100 {
		t.Fatal("100 factors, the bound, were refused", err)
	}
	if _, _, err := encodePrivacyMFAFactorsExport(factors101, nil); err == nil {
		t.Fatal("101 distinct ascending factors were exported")
	}
	if _, n, err := encodePrivacyMFAFactorsExport(factors101[:60], devices101[60:100]); err != nil || n != 100 {
		t.Fatal("100 combined rows, the bound, were refused", err)
	}
	if _, _, err := encodePrivacyMFAFactorsExport(factors101[:60], devices101[60:101]); err == nil {
		t.Fatal("101 distinct ascending factors and devices were exported")
	}
	if NewMFAFactorsPrivacyExportContributor().Descriptor() != NewTOTPPrivacyExportContributor().Descriptor() || NewMFAFactorsDevicesPrivacyExportContributor().Descriptor() != NewMFADevicesPrivacyExportContributor().Descriptor() {
		t.Fatal("the factors profiles do not share the MFA export contract")
	}
}

// The projection reads only installed factor storage: an absent OTP or
// security-key table leaves that method's partition empty.
func TestPrivacyMFAFactorsExportReadsInstalledStorage(t *testing.T) {
	for _, c := range []struct{ otp, keys bool }{{true, true}, {true, false}, {false, true}, {false, false}} {
		q := privacyMFAFactorsExportProjection(c.otp, c.keys)
		if strings.Contains(q, "identity_mfa.otp_factors") != c.otp || strings.Contains(q, "identity_mfa.security_key_enrollments") != c.keys || strings.Contains(q, "identity_mfa.security_key_factors") != c.keys {
			t.Fatal("the projection reads storage the database lacks or skips storage it holds", c)
		}
		if !strings.Contains(q, "identity_mfa.totp_factors") || !strings.Contains(q, "FULL JOIN native") {
			t.Fatal("the projection lost its TOTP partition or reference join", c)
		}
	}
}

// Security-key storage is readable only whole: enrollments without the
// confirmed-factor table, or the reverse, refuse.
func TestPrivacyMFAFactorsExportRefusesPartialSecurityKeyStorage(t *testing.T) {
	for _, c := range []struct{ enrollments, confirmed, ok bool }{{true, true, true}, {false, false, true}, {true, false, false}, {false, true, false}} {
		_, keys, err := privacyMFAFactorsExportStorage(true, c.enrollments, c.confirmed)
		if (err == nil) != c.ok || err == nil && keys != c.enrollments {
			t.Fatal("partial security-key storage was not refused", c, keys, err)
		}
	}
}
