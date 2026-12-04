package reference

import (
	"encoding/csv"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestAuditExportFormatAdmitsOnlyClosedFormats(t *testing.T) {
	for _, format := range []AuditExportFormat{AuditExportJSONLines, AuditExportCSV} {
		if !format.Valid() {
			t.Fatalf("listed format %q rejected", format)
		}
	}
	for _, format := range []AuditExportFormat{"", "json", "JSONL", " csv", "csv\x00"} {
		if format.Valid() {
			t.Fatalf("unlisted format %q admitted", format)
		}
	}
}

func TestAuditExportFormatJSONLinesPreservesOrderRedactionAndOriginalText(t *testing.T) {
	projection := auditExportFormatProjection()
	projection.Fields[0].Value.String = "\ufeff \t=SUM(1,2)\n\"quoted\""
	before := projection
	before.Fields = append([]AuditProjectedField(nil), projection.Fields...)
	fields := []AuditFieldName{AuditResourceID, AuditActorID}

	header, err := auditExportHeader(AuditExportJSONLines, fields)
	if err != nil || len(header) != 0 {
		t.Fatalf("JSONL added a header: %q, %v", header, err)
	}
	got, err := encodeAuditExportRecord(AuditExportJSONLines, fields, projection)
	if err != nil {
		t.Fatal(err)
	}
	want := "{\"recordId\":\"record-1\",\"tenantId\":\"tenant-1\",\"eventType\":\"identity.user.get\",\"occurredAt\":\"2026-12-04T08:30:01.123456789Z\",\"fields\":[{\"name\":\"resource.id\",\"value\":\"\\ufeff \\t=SUM(1,2)\\n\\\"quoted\\\"\",\"redacted\":false},{\"name\":\"actor.id\",\"redacted\":true}]}\n"
	// encoding/json retains a literal UTF-8 BOM within a string.
	want = strings.ReplaceAll(want, "\\ufeff", "\ufeff")
	if string(got) != want || strings.Count(string(got), "\n") != 1 || !json.Valid(got) {
		t.Fatalf("unexpected JSONL row:\n%s\nwant:\n%s", got, want)
	}
	again, err := encodeAuditExportRecord(AuditExportJSONLines, fields, projection)
	if err != nil || string(again) != string(got) {
		t.Fatal("same projection did not produce identical JSONL bytes", err)
	}
	if !reflect.DeepEqual(projection, before) || !reflect.DeepEqual(fields, []AuditFieldName{AuditResourceID, AuditActorID}) {
		t.Fatal("encoding mutated caller-owned input")
	}
}

func TestAuditExportFormatCSVHasStableHeaderAndQuotedWholeRow(t *testing.T) {
	fields := []AuditFieldName{AuditResourceID, AuditActorID}
	got, err := auditExportHeader(AuditExportCSV, fields)
	if err != nil {
		t.Fatal(err)
	}
	want := "recordId,tenantId,eventType,occurredAt,resource.id,resource.id.redacted,actor.id,actor.id.redacted\n"
	if string(got) != want {
		t.Fatalf("header = %q, want %q", got, want)
	}
	projection := auditExportFormatProjection()
	projection.Fields[0].Value.String = "resource,\"quoted\"\nsecond line"
	row, err := encodeAuditExportRecord(AuditExportCSV, fields, projection)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(string(row), "\n") {
		t.Fatal("CSV record does not end in LF")
	}
	records, err := csv.NewReader(strings.NewReader(string(row))).ReadAll()
	expected := [][]string{{"record-1", "tenant-1", "identity.user.get", "2026-12-04T08:30:01.123456789Z", projection.Fields[0].Value.String, "false", "", "true"}}
	if err != nil || !reflect.DeepEqual(records, expected) {
		t.Fatalf("CSV record = %#v, %v; want %#v", records, err, expected)
	}
}

func TestAuditExportFormatCSVNeutralizesSpreadsheetTextPrefixesOnly(t *testing.T) {
	for _, value := range []string{"=1+1", "+123", "-123", "@SUM(A1)", " \t=1", "\r\n+1", "\x00-1", "\ufeff@x", "\ufeff \t\ufeff=1", "\u2003=1"} {
		t.Run(value, func(t *testing.T) {
			projection := auditExportFormatProjection()
			projection.RecordID = "=record"
			projection.TenantID = "+tenant"
			projection.Fields = []AuditProjectedField{{Name: AuditResourceID, Value: identity.AttributeScalar{Kind: identity.AttributeString, String: value}}}
			got, err := encodeAuditExportRecord(AuditExportCSV, []AuditFieldName{AuditResourceID}, projection)
			if err != nil {
				t.Fatal(err)
			}
			rows, err := csv.NewReader(strings.NewReader(string(got))).ReadAll()
			// encoding/csv readers normalize CRLF, including within quoted cells.
			want := "'" + strings.ReplaceAll(value, "\r\n", "\n")
			if err != nil || len(rows) != 1 || rows[0][0] != "'=record" || rows[0][1] != "'+tenant" || rows[0][4] != want {
				t.Fatalf("unsafe or altered CSV record: %#v, %v", rows, err)
			}
		})
	}
	for _, value := range []string{"ordinary", "", "123", "'already-text", "prefix=1", " \ttext"} {
		projection := auditExportFormatProjection()
		projection.Fields[0].Value.String = value
		got, err := encodeAuditExportRecord(AuditExportCSV, []AuditFieldName{AuditResourceID, AuditActorID}, projection)
		if err != nil {
			t.Fatal(err)
		}
		rows, err := csv.NewReader(strings.NewReader(string(got))).ReadAll()
		if err != nil || rows[0][4] != value {
			t.Fatalf("non-formula text changed: %#v, %v", rows, err)
		}
	}
}

func TestAuditExportFormatRejectsMalformedProjectionWithoutPartialBytes(t *testing.T) {
	cases := map[string]func(*AuditProjection){
		"missing record":      func(p *AuditProjection) { p.RecordID = "" },
		"invalid record UTF8": func(p *AuditProjection) { p.RecordID = identity.AuditID("record\xff") },
		"missing tenant":      func(p *AuditProjection) { p.TenantID = "" },
		"invalid tenant UTF8": func(p *AuditProjection) { p.TenantID = identity.TenantID("tenant\xff") },
		"invalid event":       func(p *AuditProjection) { p.EventType = "not registered" },
		"missing timestamp":   func(p *AuditProjection) { p.OccurredAt = time.Time{} },
		"unencodable timestamp": func(p *AuditProjection) {
			p.OccurredAt = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
		},
		"missing field": func(p *AuditProjection) { p.Fields = p.Fields[:1] },
		"extra field": func(p *AuditProjection) {
			p.Fields = append(p.Fields, AuditProjectedField{Name: AuditSubjectID, Redacted: true})
		},
		"wrong field order": func(p *AuditProjection) { p.Fields[0], p.Fields[1] = p.Fields[1], p.Fields[0] },
		"invalid text UTF8": func(p *AuditProjection) { p.Fields[0].Value.String = "private\xff" },
		"oversized scalar":  func(p *AuditProjection) { p.Fields[0].Value.String = strings.Repeat("x", 4097) },
		"unset scalar":      func(p *AuditProjection) { p.Fields[0].Value = identity.AttributeScalar{} },
		"non-identifier scalar": func(p *AuditProjection) {
			p.Fields[0].Value = identity.AttributeScalar{Kind: identity.AttributeBool, Bool: true}
		},
		"mixed scalar": func(p *AuditProjection) { p.Fields[0].Value.Int64 = 1 },
		"redacted latent value": func(p *AuditProjection) {
			p.Fields[1].Value = identity.AttributeScalar{Kind: identity.AttributeString, String: "must-not-leak"}
		},
		"redacted nonzero kind": func(p *AuditProjection) { p.Fields[1].Value.Kind = identity.AttributeString },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			for _, format := range []AuditExportFormat{AuditExportJSONLines, AuditExportCSV} {
				projection := auditExportFormatProjection()
				mutate(&projection)
				got, err := encodeAuditExportRecord(format, []AuditFieldName{AuditResourceID, AuditActorID}, projection)
				if err == nil || len(got) != 0 {
					t.Fatalf("malformed projection returned bytes for %s: %q, %v", format, got, err)
				}
			}
		})
	}
}

func TestAuditExportFormatRejectsUnsupportedDuplicateAndUnorderedFieldSelections(t *testing.T) {
	for _, format := range []AuditExportFormat{AuditExportJSONLines, AuditExportCSV, "", "xml"} {
		for _, fields := range [][]AuditFieldName{nil, {}, {AuditResourceID, AuditResourceID}, {"payload"}, {"actor.id\xff"}} {
			if got, err := auditExportHeader(format, fields); err == nil || len(got) != 0 {
				t.Fatalf("invalid header admitted %q/%q: %q, %v", format, fields, got, err)
			}
			if got, err := encodeAuditExportRecord(format, fields, auditExportFormatProjection()); err == nil || len(got) != 0 {
				t.Fatalf("invalid row selection admitted %q/%q: %q, %v", format, fields, got, err)
			}
		}
	}
	for _, format := range []AuditExportFormat{"", "xml"} {
		if got, err := auditExportHeader(format, []AuditFieldName{AuditResourceID}); err == nil || len(got) != 0 {
			t.Fatalf("unknown format admitted: %q, %v", got, err)
		}
	}
}

func auditExportFormatProjection() AuditProjection {
	return AuditProjection{
		RecordID: "record-1", TenantID: "tenant-1", EventType: "identity.user.get",
		OccurredAt: time.Date(2026, 12, 4, 10, 30, 1, 123456789, time.FixedZone("source", 2*60*60)),
		Fields: []AuditProjectedField{
			{Name: AuditResourceID, Value: identity.AttributeScalar{Kind: identity.AttributeString, String: "resource-1"}},
			{Name: AuditActorID, Redacted: true},
		},
	}
}
