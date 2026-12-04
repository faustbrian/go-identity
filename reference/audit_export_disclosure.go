package reference

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
)

type auditExportDisclosureRow struct {
	EventType string
	Visible   []bool
}

// Re-read only the per-row disclosure shape of the authenticated bytes. The
// output is never regenerated from mutable audit history, and no field value
// is taken from a request, manifest or reconstructed column.
func auditExportDisclosures(ctx context.Context, content []byte, manifest auditExportManifest, fields []AuditFieldName) (map[string]auditSearchGrant, error) {
	if !validAuditExportResourceBits(manifest.UserResources, manifest.Records) {
		return nil, identity.UnavailableError{}
	}
	read, err := auditExportDisclosureReader(content, manifest.Format, fields)
	if err != nil {
		return nil, err
	}
	disclosed := make(map[string]auditSearchGrant)
	for i := range manifest.Records {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		row, err := read()
		if err != nil || !validAuditReadLabel(row.EventType) || len(row.Visible) != len(fields) {
			return nil, identity.UnavailableError{}
		}
		grant := disclosed[row.EventType]
		grant.event = true
		fromUser := manifest.UserResources[i/8]&(1<<(i%8)) != 0
		for j, visible := range row.Visible {
			if !visible {
				continue
			}
			switch fields[j] {
			case AuditActorID:
				grant.actor = true
			case AuditSubjectID:
				grant.subject = true
			case AuditResourceID:
				grant.resource = true
				grant.subject = grant.subject || fromUser
			}
		}
		disclosed[row.EventType] = grant
	}
	if _, err := read(); err != io.EOF {
		return nil, identity.UnavailableError{}
	}
	return disclosed, nil
}

func auditExportDisclosureReader(content []byte, format AuditExportFormat, fields []AuditFieldName) (func() (auditExportDisclosureRow, error), error) {
	if err := validateAuditExportSelection(format, fields); err != nil {
		return nil, err
	}
	if format == AuditExportCSV {
		decoder := csv.NewReader(bytes.NewReader(content))
		decoder.FieldsPerRecord = 4 + 2*len(fields)
		header, err := decoder.Read()
		want := []string{"recordId", "tenantId", "eventType", "occurredAt"}
		for _, field := range fields {
			want = append(want, string(field), string(field)+".redacted")
		}
		if err != nil || !slices.Equal(header, want) {
			return nil, identity.UnavailableError{}
		}
		return func() (auditExportDisclosureRow, error) {
			cells, err := decoder.Read()
			if err != nil {
				return auditExportDisclosureRow{}, err
			}
			// Only validate the displayed ID; its value is not a grant key.
			// Neutralizing a maximum-length ID can add one display byte.
			id := cells[0]
			if !identity.AuditID(id).Valid() {
				raw, prefixed := strings.CutPrefix(id, "'")
				if !prefixed || !identity.AuditID(raw).Valid() || auditExportCSVText(raw) != id {
					return auditExportDisclosureRow{}, identity.UnavailableError{}
				}
			}
			event := cells[2]
			// Only '-' can require formula escaping for a valid event label.
			// Unlike opaque IDs, event labels never contain apostrophes.
			if strings.HasPrefix(event, "'-") {
				event = event[1:]
			}
			row := auditExportDisclosureRow{EventType: event, Visible: make([]bool, len(fields))}
			for i := range fields {
				redacted, err := strconv.ParseBool(cells[5+i*2])
				if err != nil || redacted && cells[4+i*2] != "" {
					return auditExportDisclosureRow{}, identity.UnavailableError{}
				}
				row.Visible[i] = !redacted
			}
			return row, nil
		}, nil
	}
	decoder := json.NewDecoder(bytes.NewReader(content))
	decoder.DisallowUnknownFields()
	return func() (auditExportDisclosureRow, error) {
		var wire struct {
			RecordID   identity.AuditID  `json:"recordId"`
			TenantID   identity.TenantID `json:"tenantId"`
			EventType  string            `json:"eventType"`
			OccurredAt time.Time         `json:"occurredAt"`
			Fields     []struct {
				Name     AuditFieldName `json:"name"`
				Value    *string        `json:"value"`
				Redacted bool           `json:"redacted"`
			} `json:"fields"`
		}
		if err := decoder.Decode(&wire); err != nil {
			return auditExportDisclosureRow{}, err
		}
		if !wire.RecordID.Valid() || len(wire.Fields) != len(fields) {
			return auditExportDisclosureRow{}, identity.UnavailableError{}
		}
		row := auditExportDisclosureRow{EventType: wire.EventType, Visible: make([]bool, len(fields))}
		for i, f := range wire.Fields {
			if f.Name != fields[i] || f.Redacted != (f.Value == nil) {
				return auditExportDisclosureRow{}, identity.UnavailableError{}
			}
			row.Visible[i] = !f.Redacted
		}
		return row, nil
	}, nil
}
