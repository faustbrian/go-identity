package reference

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

func auditExportContractFixture(t *testing.T) AuditExportRequest {
	t.Helper()
	key, err := identity.NewIdempotencyKey([]byte("export-original-client-key"))
	if err != nil {
		t.Fatal(err)
	}
	csrf, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	return AuditExportRequest{TenantID: "tenant-a", InvestigationID: "Case-A", QueryDigest: [32]byte{0x42},
		Format: AuditExportJSONLines, MaximumRecords: 10000, MaximumBytes: 64 << 20,
		Reason: "compliance-review", IdempotencyKey: key, CSRF: csrf}
}

func TestAuditExportRequestRejectsInvalidBoundsAndFacts(t *testing.T) {
	valid := auditExportContractFixture(t)
	for _, variant := range []struct {
		name string
		edit func(*AuditExportRequest)
	}{
		{"tenant", func(r *AuditExportRequest) { r.TenantID = "other tenant" }},
		{"missing ID", func(r *AuditExportRequest) { r.InvestigationID = "" }},
		{"invalid ID", func(r *AuditExportRequest) { r.InvestigationID = "a\x7f" }},
		{"zero digest", func(r *AuditExportRequest) { r.QueryDigest = [32]byte{} }},
		{"unsupported format", func(r *AuditExportRequest) { r.Format = "json" }},
		{"zero records", func(r *AuditExportRequest) { r.MaximumRecords = 0 }},
		{"too many records", func(r *AuditExportRequest) { r.MaximumRecords = 10001 }},
		{"zero bytes", func(r *AuditExportRequest) { r.MaximumBytes = 0 }},
		{"too many bytes", func(r *AuditExportRequest) { r.MaximumBytes = 64<<20 + 1 }},
		{"no key", func(r *AuditExportRequest) { r.IdempotencyKey = identity.IdempotencyKey{} }},
		{"no reason", func(r *AuditExportRequest) { r.Reason = "" }},
		{"reason too long", func(r *AuditExportRequest) { r.Reason = strings.Repeat("a", 513) }},
		{"reason is free text", func(r *AuditExportRequest) { r.Reason = "internal investigation" }},
		{"cursor too long", func(r *AuditExportRequest) { r.Cursor = strings.Repeat("x", 1025) }},
		{"malformed cursor", func(r *AuditExportRequest) { r.Cursor = "a\x00b" }},
	} {
		t.Run(variant.name, func(t *testing.T) {
			req := valid
			variant.edit(&req)
			intent, err := auditExportRequestIntent(req)
			if _, ok := errors.AsType[identity.InvalidInputError](err); !ok {
				t.Fatal("malformed export request acquired a canonical command intent", err)
			}
			if _, ok := intent.Fields(); ok {
				t.Fatal("invalid request returned usable intent")
			}
		})
	}
	valid.Reason = strings.Repeat("a", 512)
	if _, err := auditExportRequestIntent(valid); err != nil {
		t.Fatal("inclusive contract limits must be valid structural input", err)
	}
}

func TestAuditExportRequestBindsImmutableOptionsWithoutRetainingCredentials(t *testing.T) {
	req := auditExportContractFixture(t)
	wire := func(r AuditExportRequest) []identity.FeatureField {
		t.Helper()
		intent, err := auditExportRequestIntent(r)
		fields, ok := intent.Fields()
		if err != nil || !ok {
			t.Fatal("expected well-formed export request intent", err)
		}
		return fields
	}
	original := wire(req)
	for _, change := range []func(*AuditExportRequest){
		func(r *AuditExportRequest) { r.TenantID = "tenant-b" },
		func(r *AuditExportRequest) { r.InvestigationID = "case-a" },
		func(r *AuditExportRequest) { r.QueryDigest[0] ^= 0x80 },
		func(r *AuditExportRequest) { r.Format = AuditExportCSV },
		func(r *AuditExportRequest) { r.MaximumRecords-- },
		func(r *AuditExportRequest) { r.MaximumBytes-- },
		func(r *AuditExportRequest) { r.Reason = "fraud" },
		func(r *AuditExportRequest) { r.Cursor = "aec1.next-page" },
	} {
		changed := req
		change(&changed)
		if reflect.DeepEqual(wire(changed), original) {
			t.Fatal("behavior-bearing request change did not alter retained intent")
		}
	}
	updated := req
	updated.CSRF, _ = session.NewCSRFToken()
	updated.IdempotencyKey, _ = identity.NewIdempotencyKey([]byte("another-transport-key"))
	if !reflect.DeepEqual(wire(updated), original) {
		t.Fatal("transport credentials contaminated canonical export intent")
	}
	csrf, err := req.CSRF.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	withCursor := req
	withCursor.Cursor = "aec1.next-page"
	for _, value := range []string{fmt.Sprint(wire(withCursor)), fmt.Sprintf("%#v", withCursor)} {
		for _, forbidden := range []string{csrf, "export-original-client-key", withCursor.Cursor} {
			if strings.Contains(value, forbidden) {
				t.Fatal("export request or canonical intent disclosed transport material")
			}
		}
	}
	if _, err := json.Marshal(req); err == nil {
		t.Fatal("direct request allowed implicit credential serialization")
	}
}

func TestAuditExportRequestDigestsBindProtectedArtifactEvidence(t *testing.T) {
	req := auditExportContractFixture(t)
	key := [32]byte{0x74}
	first, err := auditExportRequestDigest(key, req)
	if err != nil || first == ([32]byte{}) {
		t.Fatal("valid request did not produce keyed command custody", err)
	}
	again, err := auditExportRequestDigest(key, req)
	if err != nil || again != first {
		t.Fatal("identical retries changed artifact custody", err)
	}
	changed := req
	changed.MaximumBytes--
	different, err := auditExportRequestDigest(key, changed)
	if err != nil || different == first {
		t.Fatal("changed output bounds kept the same artifact binding", err)
	}
	foreignKey, err := auditExportRequestDigest([32]byte{0x75}, req)
	if err != nil || foreignKey == first {
		t.Fatal("artifact binding ignored its selected purpose key", err)
	}
	if invalid, err := auditExportRequestDigest([32]byte{}, req); err == nil || invalid != ([32]byte{}) {
		t.Fatal("zero deployment key established sensitive artifact custody")
	}
	// This independently mirrors the protected audit SQL's byte vocabulary.
	wire := append([]byte("identity.audit.export/evidence/v1\x00"), req.QueryDigest[:]...)
	wire = append(wire, first[:]...)
	want := sha256.Sum256(wire)
	if got := auditExportEvidenceDigest(req.QueryDigest, first); got != hex.EncodeToString(want[:]) {
		t.Fatal("export evidence does not bind the exact query and keyed request")
	}
}
