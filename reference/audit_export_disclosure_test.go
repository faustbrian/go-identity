package reference

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	identity "github.com/faustbrian/go-identity"
)

func TestAuditExportDisclosuresPreserveAdditionalUserFieldAuthority(t *testing.T) {
	t.Parallel()
	for _, format := range []AuditExportFormat{AuditExportJSONLines, AuditExportCSV} {
		t.Run(string(format), func(t *testing.T) {
			fields := []AuditFieldName{AuditResourceID, AuditActorID}
			head, err := auditExportHeader(format, fields)
			if err != nil {
				t.Fatal(err)
			}
			row := func(id identity.AuditID, event string, actorVisible bool) []byte {
				t.Helper()
				resource := AuditProjectedField{Name: AuditResourceID, Value: identity.AttributeScalar{Kind: identity.AttributeString, String: "private-id"}}
				actor := AuditProjectedField{Name: AuditActorID, Redacted: !actorVisible}
				if actorVisible {
					actor.Value = identity.AttributeScalar{Kind: identity.AttributeString, String: "actor-id"}
				}
				value, err := encodeAuditExportRecord(format, fields, AuditProjection{RecordID: id, TenantID: "tenant", EventType: event,
					OccurredAt: time.Unix(1, 0), Fields: []AuditProjectedField{resource, actor}})
				if err != nil {
					t.Fatal(err)
				}
				return value
			}
			content := bytes.Join([][]byte{head, row("=user-record", "audit.user", true), row("routine-record", "audit.service", false)}, nil)
			manifest := auditExportManifest{Version: 1, Format: format, Records: 2, Bytes: uint64(len(content)), Digest: sha256.Sum256(content),
				Anchor: time.Unix(1, 0), UserResources: []byte{1}}
			grants, err := auditExportDisclosures(t.Context(), content, manifest, fields)
			if err != nil || grants["audit.user"] != (auditSearchGrant{event: true, actor: true, subject: true, resource: true}) ||
				grants["audit.service"] != (auditSearchGrant{event: true, resource: true}) {
				t.Fatal("disclosure lost the user's separate subject grant", err)
			}
			manifest.Records--
			if _, err := auditExportDisclosures(t.Context(), content, manifest, fields); err == nil {
				t.Fatal("extra rows escaped grant accounting")
			}
		})
	}
}

func TestAuditExportDisclosuresPreserveCSVAuthority(t *testing.T) {
	fields := []AuditFieldName{AuditResourceID}
	rows := []audit.Record{
		auditExportCollectRecordForTarget(t, "hidden", "tenant-a", 1, "audit.hidden", "user"),
		auditExportCollectRecordForTarget(t, "'=record", "tenant-a", 2, "-audit.user", "user"),
		auditExportCollectRecordForTarget(t, "=record", "tenant-a", 3, "audit.service", "service"),
	}
	for _, format := range []AuditExportFormat{AuditExportJSONLines, AuditExportCSV} {
		t.Run(string(format), func(t *testing.T) {
			draft, err := collectAuditExport(t.Context(), auditExportCollectRequest(format), fields, auditListPosition{},
				auditExportCollectOnce(t, auditExportCollectPage(t, rows, false)), func(_ context.Context, row audit.Record) (AuditProjection, bool, error) {
					if row.Action() == "audit.hidden" {
						return AuditProjection{}, false, nil
					}
					return projectAuditSearchRecord(row, fields, auditSearchGrant{event: true, subject: true, resource: true}), true, nil
				})
			if err != nil || draft.records != 2 || !bytes.Equal(draft.userResources, []byte{1}) {
				t.Fatal("resource authority did not follow only emitted rows", err)
			}
			manifest := auditExportManifest{Format: format, Records: draft.records, UserResources: draft.userResources}
			grants, err := auditExportDisclosures(t.Context(), draft.content, manifest, fields)
			if err != nil || len(grants) != 2 || grants["-audit.user"] != (auditSearchGrant{event: true, subject: true, resource: true}) ||
				grants["audit.service"] != (auditSearchGrant{event: true, resource: true}) {
				t.Fatal("spreadsheet presentation changed the canonical event or its subject obligation", err)
			}
		})
	}
}

func TestAuditExportStreamRedactsDiagnosticsAndClearsOnClose(t *testing.T) {
	t.Parallel()
	content := []byte("permission-filtered-private-audit-output")
	stream := &auditExportStream{reader: bytes.NewReader(content), content: content}
	if text := fmt.Sprintf("%v %+v %#v", stream, stream, AuditExportResult{Stream: stream}); strings.Contains(text, "permission-filtered") {
		t.Fatal("owned stream serialized private content in diagnostics")
	}
	if err := stream.Close(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(content, make([]byte, len(content))) {
		t.Fatal("closed stream retained its owned plaintext")
	}
	if n, err := stream.Read(make([]byte, 8)); n != 0 || err == nil {
		t.Fatal("closed stream still released bytes")
	}
}
