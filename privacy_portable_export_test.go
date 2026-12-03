package identity

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"strings"
	"testing"
)

func portableExportFixture(t *testing.T) (PrivacyExportPortableSpecV1, []PrivacyExportPortableRowV1) {
	t.Helper()
	key, snapshotSpec := privacySnapshotFixture(t)
	for i, cut := range snapshotSpec.Cuts {
		if cut.ContributorID == "identity/i18n" {
			snapshotSpec.Cuts[i].CheckpointPosition = 2
		}
	}
	snapshot, err := key.SealSnapshotV1(snapshotSpec)
	if err != nil {
		t.Fatal(err)
	}
	const maximumBytes = 1 << 20
	record := snapshot.Record()
	rows := []PrivacyExportPortableRowV1{
		{Category: PrivacyExportIdentity, ContributorID: "identity", JSON: []byte(`{"id":"` + string(record.SubjectID) + `","status":"active","name":"Original Name"}`)},
		{Category: PrivacyExportIdentifiers, ContributorID: "identity/email", JSON: []byte(`{"identifier_id":"email-fixture","kind":"email","value":"owner@example.test","verified":true,"primary":true,"verified_at":"2026-03-01T08:00:00Z"}`)},
	}
	var fragments []PrivacyExportFragmentV1
	for _, binding := range record.Contributors {
		f := PrivacyExportFragmentV1{
			ExportID: record.ExportID, TenantID: record.TenantID, SubjectID: record.SubjectID, CommandID: record.CommandID,
			PrivacyEpoch: record.PrivacyEpoch, EvidenceKeyVersion: record.EvidenceKeyVersion, SnapshotDigest: record.Digest,
			ContributorID: binding.ContributorID, ContractMajor: binding.ContractMajor, ContractMinor: binding.ContractMinor,
			ProjectionID: binding.ProjectionID, ScopeKeyDigest: binding.ScopeKeyDigest,
			RequestedCheckpoint: binding.Checkpoint, ObservedCheckpoint: binding.Checkpoint, SchemaMajor: 1,
			Classification: PrivacyExportFragmentNotApplicable, ContentDigest: sha256.Sum256(nil),
		}
		for _, row := range rows {
			if row.ContributorID == f.ContributorID {
				content := append(append([]byte{'['}, row.JSON...), ']')
				f.Classification = PrivacyExportFragmentData
				f.ContentLength, f.ContentDigest = uint64(len(content)), sha256.Sum256(content)
				if err := snapshot.ValidateFragment(f, content, maximumBytes); err != nil {
					t.Fatal(err)
				}
			}
		}
		fragments = append(fragments, f)
	}
	return PrivacyExportPortableSpecV1{Snapshot: snapshot, Fragments: fragments, MaximumBytes: maximumBytes}, rows
}

func portableRows(rows []PrivacyExportPortableRowV1) iter.Seq2[PrivacyExportPortableRowV1, error] {
	return func(yield func(PrivacyExportPortableRowV1, error) bool) {
		for _, row := range rows {
			if !yield(row, nil) {
				return
			}
		}
	}
}

func TestPrivacyPortableExportWritesCompleteStableArchive(t *testing.T) {
	spec, rows := portableExportFixture(t)
	spec.Limitations = []PrivacyExportPortableLimitationV1{{ContributorID: "sso", Reason: PrivacyExportProviderHeld}}
	var first, second bytes.Buffer
	result, err := WritePrivacyExportPortableV1(context.Background(), &first, spec, portableRows(rows))
	if err != nil || result.ByteLength != uint64(first.Len()) || result.Digest != sha256.Sum256(first.Bytes()) {
		t.Fatal("archive does not report its actual canonical plaintext", err)
	}
	if again, err := WritePrivacyExportPortableV1(context.Background(), &second, spec, portableRows(rows)); err != nil || again != result || !bytes.Equal(first.Bytes(), second.Bytes()) {
		t.Fatal("same captured rows rendered different bytes", err)
	}
	var archive struct {
		Format        string `json:"format"`
		SchemaVersion uint16 `json:"schema_version"`
		Identity      []struct{ Name string }
		Identifiers   []struct{ Value string }
		Manifest      struct {
			Included  []string
			Omitted   []struct{ Category, Reason string }
			Fragments []struct {
				ContributorID string `json:"contributor_id"`
				Digest        string `json:"sha256"`
			}
			Limitations []struct{ Reason string }
		}
	}
	if err := json.Unmarshal(first.Bytes(), &archive); err != nil || archive.Format != "identity-portable-json-v1" || archive.SchemaVersion != 1 || len(archive.Identity) != 1 || archive.Identity[0].Name != "Original Name" || len(archive.Identifiers) != 1 || archive.Identifiers[0].Value != "owner@example.test" {
		t.Fatal("archive omitted genuine portable rows", err)
	}
	if strings.Join(archive.Manifest.Included, ",") != "identity,identifiers" || len(archive.Manifest.Omitted) != 6 || archive.Manifest.Omitted[0].Category != "accounts" || archive.Manifest.Omitted[0].Reason != "not-applicable" || len(archive.Manifest.Fragments) != 23 || len(archive.Manifest.Fragments[0].Digest) != 64 || len(archive.Manifest.Limitations) != 1 || archive.Manifest.Limitations[0].Reason != "provider-held" {
		t.Fatal("archive did not describe exact coverage and provider limitations")
	}
	previous := 0
	for _, category := range []string{"identity", "accounts", "identifiers", "sessions", "devices", "organizations", "memberships", "consents"} {
		position := strings.Index(first.String(), `"`+category+`":[`)
		if position <= previous {
			t.Fatal("archive sections are not in versioned order", category)
		}
		previous = position
	}
}

func TestPrivacyPortableExportRejectsUnauthorizedAndUnprovedRows(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*PrivacyExportPortableSpecV1, *[]PrivacyExportPortableRowV1)
	}{
		{"missing fragment", func(s *PrivacyExportPortableSpecV1, _ *[]PrivacyExportPortableRowV1) { s.Fragments = s.Fragments[:22] }},
		{"changed checkpoint", func(s *PrivacyExportPortableSpecV1, _ *[]PrivacyExportPortableRowV1) {
			s.Fragments[0].ObservedCheckpoint.Position++
		}},
		{"omitted data owner", func(_ *PrivacyExportPortableSpecV1, rows *[]PrivacyExportPortableRowV1) { *rows = (*rows)[:1] }},
		{"absence represented as data", func(_ *PrivacyExportPortableSpecV1, rows *[]PrivacyExportPortableRowV1) {
			(*rows)[1].ContributorID = "identity/phone"
		}},
		{"raw credential", func(_ *PrivacyExportPortableSpecV1, rows *[]PrivacyExportPortableRowV1) {
			(*rows)[0].JSON = append((*rows)[0].JSON[:len((*rows)[0].JSON)-1], []byte(`,"password":"do-not-emit"}`)...)
		}},
		{"duplicate field", func(_ *PrivacyExportPortableSpecV1, rows *[]PrivacyExportPortableRowV1) {
			(*rows)[0].JSON = append((*rows)[0].JSON[:len((*rows)[0].JSON)-1], []byte(`,"status":"active"}`)...)
		}},
		{"wrong subject", func(_ *PrivacyExportPortableSpecV1, rows *[]PrivacyExportPortableRowV1) {
			(*rows)[0].JSON = []byte(`{"id":"another-subject","status":"active"}`)
		}},
		{"changed name against retained digest", func(_ *PrivacyExportPortableSpecV1, rows *[]PrivacyExportPortableRowV1) {
			(*rows)[0].JSON = bytes.ReplaceAll((*rows)[0].JSON, []byte("Original Name"), []byte("Modified Name"))
		}},
		{"duplicate row", func(_ *PrivacyExportPortableSpecV1, rows *[]PrivacyExportPortableRowV1) {
			*rows = append(*rows, (*rows)[1])
		}},
		{"out of order", func(_ *PrivacyExportPortableSpecV1, rows *[]PrivacyExportPortableRowV1) {
			(*rows)[0], (*rows)[1] = (*rows)[1], (*rows)[0]
		}},
		{"unexpected category", func(_ *PrivacyExportPortableSpecV1, rows *[]PrivacyExportPortableRowV1) {
			(*rows)[0].Category = "audit"
		}},
		{"unexpected limitation", func(s *PrivacyExportPortableSpecV1, _ *[]PrivacyExportPortableRowV1) {
			s.Limitations = []PrivacyExportPortableLimitationV1{{ContributorID: "identity", Reason: PrivacyExportProviderHeld}}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec, rows := portableExportFixture(t)
			tc.mutate(&spec, &rows)
			var private bytes.Buffer
			result, err := WritePrivacyExportPortableV1(context.Background(), &private, spec, portableRows(rows))
			if !errors.Is(err, ErrInvalidPrivacyExportPortableArchive) || result != (PrivacyExportPortableArchiveV1{}) || bytes.Contains(private.Bytes(), []byte("do-not-emit")) {
				t.Fatal("invalid projection obtained archive authority or emitted a secret", err)
			}
		})
	}
}

func TestPrivacyPortableExportProjectsNativeLocaleWithoutInternalFields(t *testing.T) {
	spec, rows := portableExportFixture(t)
	var row PrivacyExportPortableRowV1
	for i, f := range spec.Fragments {
		if f.ContributorID != "identity/i18n" {
			continue
		}
		row = PrivacyExportPortableRowV1{Category: PrivacyExportIdentity, ContributorID: f.ContributorID,
			JSON: []byte(fmt.Sprintf(`{"checkpoint":%d,"consentNoticeVersion":8,"locale":"fi-FI-x-abcdefgh-abcdefgh-abcdefgh","version":1}`, f.RequestedCheckpoint.Position))}
		f.Classification = PrivacyExportFragmentData
		f.ContentLength, f.ContentDigest = uint64(len(row.JSON)), sha256.Sum256(row.JSON)
		spec.Fragments[i] = f
	}
	rows = []PrivacyExportPortableRowV1{rows[0], row, rows[1]}
	var archive bytes.Buffer
	if _, err := WritePrivacyExportPortableV1(context.Background(), &archive, spec, portableRows(rows)); err != nil {
		t.Fatal("existing singleton locale fragment could not be archived", err)
	}
	if !bytes.Contains(archive.Bytes(), []byte(`"locale":"fi-FI-x-abcdefgh-abcdefgh-abcdefgh"`)) || bytes.Contains(archive.Bytes(), []byte(`"consentNoticeVersion"`)) || bytes.Contains(archive.Bytes(), []byte(`"checkpoint"`)) {
		t.Fatal("locale output omitted approved value or leaked internal fields")
	}
	rows[1].JSON = bytes.Replace(rows[1].JSON, []byte("fi-FI"), []byte("en-US"), 1)
	if got, err := WritePrivacyExportPortableV1(context.Background(), io.Discard, spec, portableRows(rows)); !errors.Is(err, ErrInvalidPrivacyExportPortableArchive) || got != (PrivacyExportPortableArchiveV1{}) {
		t.Fatal("changed journal fragment acquired archive evidence", err)
	}
}

func TestPrivacyPortableExportIncludesAllSectionsAndChecksMixedOwnerPayload(t *testing.T) {
	spec, core := portableExportFixture(t)
	rows := []PrivacyExportPortableRowV1{
		core[0],
		{Category: PrivacyExportAccounts, ContributorID: "identity/oauth", JSON: []byte(`{"id":"linked-id","provider":"oidc-fixture"}`)},
		core[1],
		{Category: PrivacyExportSessions, ContributorID: "identity/session", JSON: []byte(`{"id":"session-id","created_at":"2026-03-01T08:00:00Z","expires_at":"2026-03-01T09:00:00Z"}`)},
		{Category: PrivacyExportDevices, ContributorID: "passkey", JSON: []byte(`{"id":"device-id","kind":"passkey","created_at":"2026-03-01T08:00:00Z","name":"My device"}`)},
		{Category: PrivacyExportOrganizations, ContributorID: "organization", JSON: []byte(`{"id":"org-id","name":"My organization"}`)},
		{Category: PrivacyExportMemberships, ContributorID: "organization", JSON: []byte(`{"id":"membership-id","organization_id":"org-id","roles":["member","owner"]}`)},
		{Category: PrivacyExportConsents, ContributorID: "oauth-server", JSON: []byte(`{"id":"consent-id","client_id":"client-id","scopes":["openid","profile"],"created_at":"2026-03-01T08:00:00Z"}`)},
	}
	for i, f := range spec.Fragments {
		var originals [][]byte
		for _, row := range rows {
			if row.ContributorID == f.ContributorID {
				originals = append(originals, row.JSON)
			}
		}
		if len(originals) > 0 {
			array := append(append([]byte{'['}, bytes.Join(originals, []byte(","))...), ']')
			f.Classification = PrivacyExportFragmentData
			f.ContentLength, f.ContentDigest = uint64(len(array)), sha256.Sum256(array)
			spec.Fragments[i] = f
		}
	}
	var archive bytes.Buffer
	if got, err := WritePrivacyExportPortableV1(context.Background(), &archive, spec, portableRows(rows)); err != nil || got.Digest != sha256.Sum256(archive.Bytes()) {
		t.Fatal("complete portable sections failed", err)
	}
	var decoded map[string]json.RawMessage
	if err := json.Unmarshal(archive.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	for _, category := range privacyPortableCategories {
		var values []json.RawMessage
		if err := json.Unmarshal(decoded[string(category)], &values); err != nil || len(values) != 1 {
			t.Fatal("canonical section lost its only data row", category, err)
		}
	}
	// An owner cannot be counted as covered just because one of its rows
	// reached a different section before another row was dropped.
	withoutMembership := append(append([]PrivacyExportPortableRowV1{}, rows[:6]...), rows[7:]...)
	if got, err := WritePrivacyExportPortableV1(context.Background(), io.Discard, spec, portableRows(withoutMembership)); !errors.Is(err, ErrInvalidPrivacyExportPortableArchive) || got != (PrivacyExportPortableArchiveV1{}) {
		t.Fatal("part of one contributor's source payload was silently omitted", err)
	}
}

func TestPrivacyPortableExportBoundsWritesAndConservesCancellation(t *testing.T) {
	spec, rows := portableExportFixture(t)
	var complete bytes.Buffer
	want, err := WritePrivacyExportPortableV1(context.Background(), &complete, spec, portableRows(rows))
	if err != nil {
		t.Fatal(err)
	}
	spec.MaximumBytes = want.ByteLength
	if _, err := WritePrivacyExportPortableV1(context.Background(), io.Discard, spec, portableRows(rows)); err != nil {
		t.Fatal("exact size must fit the inclusive bound", err)
	}
	spec.MaximumBytes--
	var partial bytes.Buffer
	if result, err := WritePrivacyExportPortableV1(context.Background(), &partial, spec, portableRows(rows)); !errors.Is(err, ErrInvalidPrivacyExportPortableArchive) || result != (PrivacyExportPortableArchiveV1{}) || uint64(partial.Len()) > spec.MaximumBytes {
		t.Fatal("output limit failed", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if result, err := WritePrivacyExportPortableV1(ctx, io.Discard, spec, portableRows(rows)); !errors.Is(err, context.Canceled) || result != (PrivacyExportPortableArchiveV1{}) {
		t.Fatal("cancelled call reported an archive", err)
	}
}

type shortPrivacyPortableWriter struct{}

func (shortPrivacyPortableWriter) Write(data []byte) (int, error) { return len(data) - 1, nil }

func TestPrivacyPortableExportDoesNotReturnEvidenceAfterPartialOutput(t *testing.T) {
	spec, rows := portableExportFixture(t)
	if got, err := WritePrivacyExportPortableV1(context.Background(), shortPrivacyPortableWriter{}, spec, portableRows(rows)); err == nil || got != (PrivacyExportPortableArchiveV1{}) {
		t.Fatal("short private-staging write acquired archive evidence", err)
	}
	var archive bytes.Buffer
	badSource := func(yield func(PrivacyExportPortableRowV1, error) bool) {
		if yield(rows[0], nil) {
			yield(PrivacyExportPortableRowV1{}, errors.New("test internal source details"))
		}
	}
	if got, err := WritePrivacyExportPortableV1(context.Background(), &archive, spec, badSource); err == nil || got != (PrivacyExportPortableArchiveV1{}) || !bytes.Contains(archive.Bytes(), rows[0].JSON) || strings.Contains(err.Error(), "internal source details") {
		t.Fatal("partial source read fabricated evidence or disclosed internal details", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cut := func(yield func(PrivacyExportPortableRowV1, error) bool) {
		if yield(rows[0], nil) {
			cancel()
			yield(rows[1], nil)
		}
	}
	archive.Reset()
	if got, err := WritePrivacyExportPortableV1(ctx, &archive, spec, cut); !errors.Is(err, context.Canceled) || got != (PrivacyExportPortableArchiveV1{}) || !bytes.Contains(archive.Bytes(), rows[0].JSON) || bytes.Contains(archive.Bytes(), rows[1].JSON) {
		t.Fatal("cancellation did not stop after the staged private prefix", err)
	}
}
