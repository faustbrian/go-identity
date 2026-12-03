//go:build integration

package postgres

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

// Compose with the original authenticated admission, worker and publication
// fixture. These reads observe primary metadata, not storage effects or bearer
// authority. The caller supplies expectations from the retained admission and
// exact authenticated seal, never from an earlier status response.
func checkNativePrivacyExportStatus(t *testing.T, ctx context.Context, store *PrivacyExportWorkerStore, key PrivacyExportWorkerJobKey, want identity.PrivacyExportStatusResult) {
	t.Helper()
	if want.ExportID != key.ExportID || want.Version == 0 || want.Contributors == nil {
		t.Fatal("status fixture requires exact export, durable version and explicit contributor expectations")
	}
	assertExpected := func(t *testing.T, got identity.PrivacyExportStatusResult, err error) {
		t.Helper()
		if err != nil {
			t.Fatal("read original primary export status", err)
		}
		if got.ExportID != want.ExportID || got.Version != want.Version || got.Status != want.Status ||
			got.ObjectState != want.ObjectState || !got.ExpiresAt.Equal(want.ExpiresAt) ||
			got.ErasureStatus != want.ErasureStatus || !reflect.DeepEqual(got.ErasureOperation, want.ErasureOperation) ||
			!reflect.DeepEqual(got.Contributors, want.Contributors) {
			t.Fatal("status changed original job version, object custody, contributor facts, expiry or erasure operation")
		}
	}
	read := func(t *testing.T) identity.PrivacyExportStatusResult {
		t.Helper()
		got, err := store.ReadPrivacyExportStatus(ctx, key)
		assertExpected(t, got, err)
		return got
	}

	for range 3 {
		got := read(t)
		checkPrivacyExportStatusPublicFields(t, got)
	}

	t.Run("status results do not share mutable contributor or operation custody", func(t *testing.T) {
		got := read(t)
		if len(got.Contributors) != 0 {
			got.Contributors[0].Owner = "changed-returned-owner"
			got.Contributors[0].Digest[0] ^= 1
		}
		if got.ErasureOperation != nil {
			got.ErasureOperation.OperationID = ""
			got.ErasureOperation.Generation++
			got.ErasureOperation.ReconciliationRequired = !got.ErasureOperation.ReconciliationRequired
		}
		read(t)
	})

	other, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal("foreign status scope fixture entropy", err)
	}
	for _, variant := range []struct {
		name string
		key  PrivacyExportWorkerJobKey
	}{
		{"empty selector", PrivacyExportWorkerJobKey{}},
		{"invalid tenant", PrivacyExportWorkerJobKey{TenantID: "invalid", UserID: key.UserID, ExportID: key.ExportID}},
		{"invalid subject", PrivacyExportWorkerJobKey{TenantID: key.TenantID, UserID: "invalid", ExportID: key.ExportID}},
		{"invalid export", PrivacyExportWorkerJobKey{TenantID: key.TenantID, UserID: key.UserID, ExportID: "invalid"}},
		{"different tenant", PrivacyExportWorkerJobKey{TenantID: identity.TenantID(other), UserID: key.UserID, ExportID: key.ExportID}},
		{"different subject", PrivacyExportWorkerJobKey{TenantID: key.TenantID, UserID: identity.UserID(other), ExportID: key.ExportID}},
		{"nonexistent export", PrivacyExportWorkerJobKey{TenantID: key.TenantID, UserID: key.UserID, ExportID: identity.PrivacyExportJobID(other)}},
	} {
		t.Run("status denies "+variant.name+" without disclosing metadata", func(t *testing.T) {
			got, err := store.ReadPrivacyExportStatus(ctx, variant.key)
			if err == nil || !reflect.DeepEqual(got, identity.PrivacyExportStatusResult{}) {
				t.Fatal("invalid or foreign status selector disclosed job, object, contributor or erasure facts", err)
			}
		})
	}
	t.Run("status denies an absent context without disclosing metadata", func(t *testing.T) {
		got, err := store.ReadPrivacyExportStatus(nil, key)
		if err == nil || !reflect.DeepEqual(got, identity.PrivacyExportStatusResult{}) {
			t.Fatal("absent status context disclosed primary metadata", err)
		}
	})
	t.Run("status denies an absent owner without disclosing metadata", func(t *testing.T) {
		var absent *PrivacyExportWorkerStore
		got, err := absent.ReadPrivacyExportStatus(ctx, key)
		if err == nil || !reflect.DeepEqual(got, identity.PrivacyExportStatusResult{}) {
			t.Fatal("absent status owner returned primary metadata", err)
		}
	})
	read(t)
}

func checkPrivacyExportStatusPublicFields(t *testing.T, status identity.PrivacyExportStatusResult) {
	t.Helper()
	wire, err := json.Marshal(status)
	if err != nil {
		t.Fatal("serialize the public status projection", err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(wire, &fields); err != nil || len(fields) == 0 {
		t.Fatal("status did not serialize as a public metadata projection", err)
	}
	for name := range fields {
		switch strings.ToLower(name) {
		case "exportid", "version", "status", "objectstate", "contributors", "expiresat", "erasurestatus", "erasureoperation":
		default:
			t.Fatal("status exposed data outside its public job, contributor, expiry and erasure projection")
		}
	}
}
