package identity

import (
	"bytes"
	"crypto/sha256"
	"io"
	"testing"
)

func TestPrivacyPortableFragmentsMatchCanonicalRows(t *testing.T) {
	spec, core := portableExportFixture(t)
	locale := PrivacyExportPortableRowV1{Category: PrivacyExportIdentity, ContributorID: "identity/i18n", JSON: []byte(`{"checkpoint":2,"consentNoticeVersion":8,"locale":"fi-FI","version":1}`)}
	organization := PrivacyExportPortableRowV1{Category: PrivacyExportOrganizations, ContributorID: "organization", JSON: []byte(`{"id":"org-id","name":"My organization"}`)}
	membership := PrivacyExportPortableRowV1{Category: PrivacyExportMemberships, ContributorID: "organization", JSON: []byte(`{"id":"membership-id","organization_id":"org-id","roles":["member"]}`)}
	rows := []PrivacyExportPortableRowV1{core[0], locale, core[1], organization, membership}
	sources := portableFragmentReaders(t, &spec, rows)
	var expected, actual bytes.Buffer
	want, err := WritePrivacyExportPortableV1(t.Context(), &expected, spec, portableRows(rows))
	if err != nil {
		t.Fatal("direct row oracle rejected fixture", err)
	}
	got, err := WritePrivacyExportPortableFragmentsV1(t.Context(), &actual, spec, sources)
	if err != nil || got != want || !bytes.Equal(actual.Bytes(), expected.Bytes()) {
		t.Fatal("fragment renderer changed the canonical archive", err)
	}
}

func TestPrivacyPortableFragmentsDoNotAcceptMissingOrDifferentSources(t *testing.T) {
	for _, variant := range []string{"missing data", "added absence input", "swapped source", "valid changed bytes", "trailing bytes"} {
		t.Run(variant, func(t *testing.T) {
			spec, rows := portableExportFixture(t)
			sources := portableFragmentReaders(t, &spec, rows)
			var core, email, absent int
			for i, f := range spec.Fragments {
				switch f.ContributorID {
				case "identity":
					core = i
				case "identity/email":
					email = i
				case "authorization":
					absent = i
				}
			}
			switch variant {
			case "missing data":
				sources[email] = nil
			case "added absence input":
				sources[absent] = bytes.NewReader(nil)
			case "swapped source":
				sources[core], sources[email] = sources[email], sources[core]
			case "valid changed bytes":
				changed := bytes.Replace(rows[0].JSON, []byte("Original Name"), []byte("Modified Name"), 1)
				sources[core] = bytes.NewReader(append(append([]byte{'['}, changed...), ']'))
			case "trailing bytes":
				sources[core] = io.MultiReader(sources[core], bytes.NewReader([]byte(" ")))
			}
			if result, err := WritePrivacyExportPortableFragmentsV1(t.Context(), io.Discard, spec, sources); err == nil || result != (PrivacyExportPortableArchiveV1{}) {
				t.Fatal("invalid fragment input produced archive evidence")
			}
		})
	}
}

func TestPrivacyPortableFragmentsDoNotSortAReversedOriginal(t *testing.T) {
	spec, core := portableExportFixture(t)
	rows := append(core,
		PrivacyExportPortableRowV1{Category: PrivacyExportMemberships, ContributorID: "organization", JSON: []byte(`{"id":"membership-id","organization_id":"org-id","roles":["member"]}`)},
		PrivacyExportPortableRowV1{Category: PrivacyExportOrganizations, ContributorID: "organization", JSON: []byte(`{"id":"org-id","name":"My organization"}`)},
	)
	sources := portableFragmentReaders(t, &spec, rows)
	if result, err := WritePrivacyExportPortableFragmentsV1(t.Context(), io.Discard, spec, sources); err == nil || result != (PrivacyExportPortableArchiveV1{}) {
		t.Fatal("renderer accepted out-of-order bytes within one source")
	}
}

func portableFragmentReaders(t *testing.T, spec *PrivacyExportPortableSpecV1, rows []PrivacyExportPortableRowV1) []io.Reader {
	t.Helper()
	sources := make([]io.Reader, len(spec.Fragments))
	for i, f := range spec.Fragments {
		var originals [][]byte
		for _, row := range rows {
			if row.ContributorID == f.ContributorID {
				originals = append(originals, row.JSON)
			}
		}
		if len(originals) == 0 {
			continue
		}
		content := originals[0]
		if f.ContributorID != "identity/i18n" {
			content = append(append([]byte{'['}, bytes.Join(originals, []byte(","))...), ']')
		}
		f.Classification = PrivacyExportFragmentData
		f.ContentLength, f.ContentDigest = uint64(len(content)), sha256.Sum256(content)
		if err := spec.Snapshot.ValidateFragment(f, content, spec.MaximumBytes); err != nil {
			t.Fatal("fixture did not bind exact contents", err)
		}
		spec.Fragments[i], sources[i] = f, bytes.NewReader(content)
	}
	return sources
}
