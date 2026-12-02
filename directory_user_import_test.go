package identity_test

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestDirectoryUserImportKeepsCanonicalIdentityAndSourceOrder(t *testing.T) {
	initial := identity.DirectoryUserImportSnapshot{
		TenantID: "tenant-a", SourceID: "directory-a", ExternalID: "employee-0042",
		UserID: "01ARZ3NDEKTSV4RRFFQ69G5FAV", SourceVersion: 41, State: identity.DirectoryUserSourcePresent,
	}
	advanced := initial
	advanced.SourceVersion++
	tombstone := advanced
	tombstone.SourceVersion++
	tombstone.State = identity.DirectoryUserSourceTombstone
	reactivated := tombstone
	reactivated.SourceVersion++
	reactivated.State = identity.DirectoryUserSourcePresent
	repeatedTombstone := tombstone
	repeatedTombstone.SourceVersion++
	conflictingState := initial
	conflictingState.State = identity.DirectoryUserSourceTombstone
	remapped := advanced
	remapped.UserID = "01ARZ3NDEKTSV4RRFFQ69G5FAX"
	foreign := advanced
	foreign.TenantID = "tenant-b"
	otherSource := advanced
	otherSource.SourceID = "directory-b"
	differentExternalKey := advanced
	differentExternalKey.ExternalID = "employee-0173"

	for _, tc := range []struct {
		name    string
		prior   *identity.DirectoryUserImportSnapshot
		next    identity.DirectoryUserImportSnapshot
		want    identity.DirectoryUserImportDisposition
		wantErr error
	}{
		{name: "first import preserves supplied identifier", next: initial, want: identity.DirectoryUserImportInsert},
		{name: "first tombstone still reserves the source mapping", next: tombstone, want: identity.DirectoryUserImportInsert},
		{name: "identical version is a no-op", prior: &initial, next: initial, want: identity.DirectoryUserImportUnchanged},
		{name: "later source version may advance", prior: &initial, next: advanced, want: identity.DirectoryUserImportAdvance},
		{name: "later terminal source may advance", prior: &advanced, next: tombstone, want: identity.DirectoryUserImportAdvance},
		{name: "identical tombstone is a no-op", prior: &tombstone, next: tombstone, want: identity.DirectoryUserImportUnchanged},
		{name: "later tombstone stays terminal", prior: &tombstone, next: repeatedTombstone, want: identity.DirectoryUserImportAdvance},
		{name: "changed state at existing version conflicts", prior: &initial, next: conflictingState, wantErr: identity.ErrDirectoryUserImportConflict},
		{name: "canonical identity cannot be remapped", prior: &initial, next: remapped, wantErr: identity.ErrDirectoryUserImportConflict},
		{name: "cross-tenant snapshot cannot advance", prior: &initial, next: foreign, wantErr: identity.ErrDirectoryUserImportConflict},
		{name: "other source cannot advance", prior: &initial, next: otherSource, wantErr: identity.ErrDirectoryUserImportConflict},
		{name: "other external key cannot advance", prior: &initial, next: differentExternalKey, wantErr: identity.ErrDirectoryUserImportConflict},
		{name: "older version cannot rewind mapping", prior: &advanced, next: initial, wantErr: identity.ErrDirectoryUserImportStale},
		{name: "newer version cannot undo tombstone", prior: &tombstone, next: reactivated, wantErr: identity.ErrDirectoryUserImportTerminal},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := identity.DirectoryUserImportSnapshot{}
			if tc.prior != nil {
				before = *tc.prior
			}
			got, err := identity.PlanDirectoryUserImport(tc.prior, tc.next)
			if got != tc.want || !errors.Is(err, tc.wantErr) {
				t.Fatalf("disposition = %v, error = %v; want %v, %v", got, err, tc.want, tc.wantErr)
			}
			if tc.prior != nil && *tc.prior != before {
				t.Fatal("decision mutated the authoritative snapshot")
			}
		})
	}
}

func TestDirectoryUserImportRejectsInvalidSourceSnapshots(t *testing.T) {
	valid := identity.DirectoryUserImportSnapshot{
		TenantID: "tenant-a", SourceID: "directory-a", ExternalID: "employee-0042",
		UserID: "01ARZ3NDEKTSV4RRFFQ69G5FAV", SourceVersion: ^uint64(0), State: identity.DirectoryUserSourcePresent,
	}
	if got, err := identity.PlanDirectoryUserImport(nil, valid); got != identity.DirectoryUserImportInsert || err != nil {
		t.Fatal("a full-width source version was rejected", err)
	}
	for _, tc := range []struct {
		name string
		edit func(*identity.DirectoryUserImportSnapshot)
	}{
		{"zero source version", func(s *identity.DirectoryUserImportSnapshot) { s.SourceVersion = 0 }},
		{"unknown source state", func(s *identity.DirectoryUserImportSnapshot) { s.State = 255 }},
		{"missing user ID", func(s *identity.DirectoryUserImportSnapshot) { s.UserID = "" }},
		{"invalid external identity", func(s *identity.DirectoryUserImportSnapshot) { s.ExternalID = "external\nkey" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := valid
			tc.edit(&bad)
			for _, inputs := range []struct {
				prior *identity.DirectoryUserImportSnapshot
				next  identity.DirectoryUserImportSnapshot
			}{{nil, bad}, {&bad, valid}} {
				got, err := identity.PlanDirectoryUserImport(inputs.prior, inputs.next)
				var invalid identity.InvalidInputError
				if got != 0 || !errors.As(err, &invalid) {
					t.Fatal("invalid supplied or stored snapshot was admitted", err)
				}
			}
		})
	}
}
