package reference

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	identity "github.com/faustbrian/go-identity"
)

// AuditExportFormat selects a deterministic redacted export encoding. Only the
// listed formats are supported; its zero value is invalid.
type AuditExportFormat string

const (
	// AuditExportJSONLines emits one JSON object followed by LF per record.
	AuditExportJSONLines AuditExportFormat = "jsonl"
	// AuditExportCSV emits a metadata header and ordered value/redaction pairs.
	// Spreadsheet formula prefixes in text cells are intentionally apostrophe-
	// prefixed; JSON Lines preserves the admitted original text instead.
	AuditExportCSV AuditExportFormat = "csv"
)

// Valid reports whether the value is one of the closed supported formats.
func (f AuditExportFormat) Valid() bool {
	return f == AuditExportJSONLines || f == AuditExportCSV
}

func auditExportHeader(format AuditExportFormat, fields []AuditFieldName) ([]byte, error) {
	if err := validateAuditExportSelection(format, fields); err != nil {
		return nil, err
	}
	if format == AuditExportJSONLines {
		return nil, nil
	}
	header := []string{"recordId", "tenantId", "eventType", "occurredAt"}
	for _, field := range fields {
		header = append(header, string(field), string(field)+".redacted")
	}
	return auditExportCSVRecord(header)
}

func encodeAuditExportRecord(format AuditExportFormat, fields []AuditFieldName, projection AuditProjection) ([]byte, error) {
	if err := validateAuditExportSelection(format, fields); err != nil {
		return nil, err
	}
	if !validAuditExportProjection(fields, projection) {
		return nil, identity.InvalidInputError{Field: "audit_export_projection"}
	}
	if format == AuditExportCSV {
		row := []string{
			auditExportCSVText(string(projection.RecordID)),
			auditExportCSVText(string(projection.TenantID)),
			auditExportCSVText(projection.EventType),
			projection.OccurredAt.UTC().Format(time.RFC3339Nano),
		}
		for _, field := range projection.Fields {
			row = append(row, auditExportCSVText(field.Value.String), strconv.FormatBool(field.Redacted))
		}
		return auditExportCSVRecord(row)
	}

	type projectedField struct {
		Name     AuditFieldName `json:"name"`
		Value    *string        `json:"value,omitempty"`
		Redacted bool           `json:"redacted"`
	}
	row := struct {
		RecordID   identity.AuditID  `json:"recordId"`
		TenantID   identity.TenantID `json:"tenantId"`
		EventType  string            `json:"eventType"`
		OccurredAt time.Time         `json:"occurredAt"`
		Fields     []projectedField  `json:"fields"`
	}{
		RecordID: projection.RecordID, TenantID: projection.TenantID,
		EventType: projection.EventType, OccurredAt: projection.OccurredAt.UTC(),
		Fields: make([]projectedField, 0, len(fields)),
	}
	for _, field := range projection.Fields {
		encoded := projectedField{Name: field.Name, Redacted: field.Redacted}
		if !field.Redacted {
			encoded.Value = new(field.Value.String)
		}
		row.Fields = append(row.Fields, encoded)
	}
	encoded, err := json.Marshal(row)
	if err != nil {
		return nil, identity.InvalidInputError{Field: "audit_export_projection"}
	}
	return append(encoded, '\n'), nil
}

func validateAuditExportSelection(format AuditExportFormat, fields []AuditFieldName) error {
	if !format.Valid() {
		return identity.InvalidInputError{Field: "audit_export_format"}
	}
	invalid := identity.InvalidInputError{Field: "audit_export_projection"}
	if len(fields) == 0 || len(fields) > auditSearchMaxProjectionFields {
		return invalid
	}
	seen := make(map[AuditFieldName]bool, len(fields))
	for _, field := range fields {
		switch field {
		case AuditActorID, AuditSubjectID, AuditResourceID:
		default:
			return invalid
		}
		if seen[field] {
			return invalid
		}
		seen[field] = true
	}
	return nil
}

func validAuditExportProjection(fields []AuditFieldName, projection AuditProjection) bool {
	// Investigation queries use AuditID's visible-ASCII grammar for both
	// record and tenant identifiers; keep that same admitted metadata shape.
	if !projection.RecordID.Valid() || !identity.AuditID(projection.TenantID).Valid() || !validAuditReadLabel(projection.EventType) {
		return false
	}
	at := projection.OccurredAt.UTC()
	if projection.OccurredAt.IsZero() || at.Year() < 1 || at.Year() > 9999 || len(projection.Fields) != len(fields) {
		return false
	}
	for i, field := range projection.Fields {
		if field.Name != fields[i] {
			return false
		}
		if field.Redacted {
			if field.Value != (identity.AttributeScalar{}) {
				return false
			}
			continue
		}
		// Registered Search projection fields are identifiers, not arbitrary
		// attributes. Search emits only the string arm of AttributeScalar.
		value := field.Value
		if value.Kind != identity.AttributeString || !utf8.ValidString(value.String) || len(value.String) > 4096 ||
			value.Bool || value.Int64 != 0 || value.Time != (time.Time{}) {
			return false
		}
	}
	return true
}

func auditExportCSVRecord(row []string) ([]byte, error) {
	var buffer bytes.Buffer
	writer := csv.NewWriter(&buffer)
	if err := writer.Write(row); err != nil {
		return nil, err
	}
	writer.Flush()
	if err := writer.Error(); err != nil {
		return nil, err
	}
	return buffer.Bytes(), nil
}

func auditExportCSVText(value string) string {
	// CSV quoting does not stop spreadsheet formulas. Inspect beyond leading
	// whitespace, controls and BOMs, but preserve all admitted text after the
	// protective apostrophe. This export-profile safeguard is CSV-only.
	prefix := strings.TrimLeftFunc(value, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r) || r == '\ufeff'
	})
	if prefix != "" && strings.ContainsRune("=+-@", rune(prefix[0])) {
		return "'" + value
	}
	return value
}
