package reference

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestPreparePrivacyExportArchiveFetchesTheOriginalVectorAndRendersCanonicalBytes(t *testing.T) {
	fixture := privacyExportAssemblyFixture(t)
	root, directory := privacyArchiveFileStoreTestRoot(t)
	var observed []identity.PrivacyExportContributorBindingV1
	var inputs []io.Writer
	remaining := fixture.spec.MaximumBytes
	prepared, err := preparePrivacyExportArchive(t.Context(), root, fixture.spec.Snapshot, fixture.spec.MaximumBytes,
		func(ctx context.Context, binding identity.PrivacyExportContributorBindingV1, maximum uint64, sink io.Writer) (identity.PrivacyExportFragmentV1, error) {
			index := len(observed)
			if index >= len(fixture.spec.Fragments) {
				t.Fatal("assembly requested an owner outside the captured vector")
			}
			if ctx != t.Context() || maximum != max(uint64(1), remaining) {
				t.Fatal("assembly changed the caller context or did not conserve the aggregate byte budget")
			}
			observed = append(observed, binding)
			inputs = append(inputs, sink)
			privacyDownloadAssertNoFiles(t, directory)
			content := fixture.contents[index]
			if n, err := sink.Write(content); err != nil || n != len(content) {
				t.Fatal("write captured synthetic fragment:", n, err)
			}
			remaining -= uint64(len(content))
			privacyDownloadAssertNoFiles(t, directory)
			return fixture.spec.Fragments[index], nil
		})
	if err != nil || prepared == nil {
		t.Fatal("prepare the complete original vector:", err)
	}
	defer prepared.Close()
	if len(observed) != 23 || !reflect.DeepEqual(observed, fixture.spec.Snapshot.Record().Contributors) || !reflect.DeepEqual(prepared.fragments, fixture.spec.Fragments) {
		t.Fatal("assembly omitted, replaced, or reordered the original contributor vector")
	}
	for _, sink := range inputs {
		if n, err := sink.Write([]byte("late input")); n != 0 || err == nil {
			t.Fatal("completed assembly retained a writable fragment input")
		}
	}
	privacyDownloadAssertNoFiles(t, directory)
	if err := root.Close(); err != nil {
		t.Fatal(err)
	}
	reader, err := prepared.Open()
	if err != nil || reader == nil {
		t.Fatal("detached archive depended on the borrowed filesystem root:", err)
	}
	if _, ok := reader.(io.Closer); ok {
		t.Fatal("archive source acquired its owner's close authority")
	}
	if _, ok := reader.(io.Seeker); ok {
		t.Fatal("archive source exposed rewind authority")
	}
	if again, err := prepared.Open(); again != nil || err == nil {
		t.Fatal("archive issued a second source:", err)
	}
	actual, err := io.ReadAll(reader)
	if err != nil || !bytes.Equal(actual, fixture.canonical) || prepared.archive != fixture.archive || prepared.archive.ByteLength != uint64(len(actual)) || prepared.archive.Digest != sha256.Sum256(actual) {
		t.Fatal("prepared archive differs from the original canonical portable document:", err)
	}
	if err := prepared.Close(); err != nil {
		t.Fatal(err)
	}
	if err := prepared.Close(); err != nil {
		t.Fatal("archive close is not idempotent:", err)
	}
	if n, err := reader.Read(make([]byte, 1)); n != 0 || err == nil {
		t.Fatal("closed archive retained a readable source:", n, err)
	}
	if again, err := prepared.Open(); again != nil || err == nil {
		t.Fatal("closed archive became readable again:", err)
	}
	privacyDownloadAssertNoFiles(t, directory)
}

func TestPreparePrivacyExportArchiveRejectsUnprovedOriginalFragments(t *testing.T) {
	for _, mode := range []string{"missing bytes", "reordered descriptor", "same-size wrong bytes", "misclassified bytes", "partial native error", "canceled during read"} {
		t.Run(mode, func(t *testing.T) {
			fixture := privacyExportAssemblyFixture(t)
			root, directory := privacyArchiveFileStoreTestRoot(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			const privateFailure = "native-source-private-detail"
			var inputs []io.Writer
			calls := 0
			prepared, err := preparePrivacyExportArchive(ctx, root, fixture.spec.Snapshot, fixture.spec.MaximumBytes,
				func(_ context.Context, binding identity.PrivacyExportContributorBindingV1, _ uint64, sink io.Writer) (identity.PrivacyExportFragmentV1, error) {
					index := calls
					calls++
					inputs = append(inputs, sink)
					fragment := fixture.spec.Fragments[index]
					content := fixture.contents[index]
					if binding.ContributorID == "identity" {
						switch mode {
						case "missing bytes":
							content = nil
						case "reordered descriptor":
							fragment = fixture.spec.Fragments[index+1]
						case "same-size wrong bytes":
							content = bytes.ReplaceAll(content, []byte("Original"), []byte("Modified"))
						case "misclassified bytes":
							fragment.Classification = identity.PrivacyExportFragmentNotApplicable
							fragment.ContentLength, fragment.ContentDigest = 0, sha256.Sum256(nil)
						case "partial native error":
							if _, err := sink.Write(content[:len(content)/2]); err != nil {
								t.Fatal(err)
							}
							return fragment, errors.New(privateFailure)
						case "canceled during read":
							cancel()
							return fragment, ctx.Err()
						}
					}
					if _, err := sink.Write(content); err != nil {
						t.Fatal("write captured synthetic fragment:", err)
					}
					privacyDownloadAssertNoFiles(t, directory)
					return fragment, nil
				})
			if prepared != nil {
				_ = prepared.Close()
				t.Fatal("unproved original fragments received an archive artifact")
			}
			if err == nil || strings.Contains(err.Error(), privateFailure) {
				t.Fatal("failed assembly lost its failure or disclosed the native error")
			}
			if mode == "canceled during read" && !errors.Is(err, context.Canceled) {
				t.Fatal("assembly did not conserve cancellation:", err)
			}
			for _, sink := range inputs {
				if n, err := sink.Write([]byte("late input")); n != 0 || err == nil {
					t.Fatal("failed assembly retained a writable fragment")
				}
			}
			privacyDownloadAssertNoFiles(t, directory)
			if _, err := root.Stat("."); err != nil {
				t.Fatal("failed assembly closed the caller-owned root:", err)
			}
		})
	}
}

func TestPreparePrivacyExportArchiveProbesZeroRemainingWithoutAcceptingAnotherByte(t *testing.T) {
	fixture := privacyExportAssemblyFixture(t)
	root, directory := privacyArchiveFileStoreTestRoot(t)
	identityIndex := -1
	for i, fragment := range fixture.spec.Fragments {
		if fragment.ContributorID == "identity" {
			identityIndex = i
		}
	}
	if identityIndex < 0 {
		t.Fatal("synthetic identity fixture is missing")
	}
	maximum := uint64(len(fixture.contents[identityIndex]))
	remaining, calls, probed := maximum, 0, false
	prepared, err := preparePrivacyExportArchive(t.Context(), root, fixture.spec.Snapshot, maximum,
		func(_ context.Context, _ identity.PrivacyExportContributorBindingV1, limit uint64, sink io.Writer) (identity.PrivacyExportFragmentV1, error) {
			index := calls
			calls++
			if limit != max(uint64(1), remaining) {
				t.Fatal("native read did not receive the conserved aggregate limit or one-byte zero-budget probe")
			}
			if remaining == 0 {
				probed = true
				if n, err := sink.Write([]byte("x")); n != 0 || err == nil {
					t.Fatal("zero-budget probe accepted plaintext:", n, err)
				}
				// A native reader cannot turn a refused write into an absence
				// descriptor by ignoring the write error.
				return fixture.spec.Fragments[index], nil
			}
			content := fixture.contents[index]
			if n, err := sink.Write(content); n != len(content) || err != nil {
				t.Fatal("exact remaining budget rejected the original fragment:", n, err)
			}
			remaining -= uint64(len(content))
			privacyDownloadAssertNoFiles(t, directory)
			return fixture.spec.Fragments[index], nil
		})
	if prepared != nil {
		_ = prepared.Close()
		t.Fatal("overflowed aggregate acquired an archive")
	}
	if err == nil || !probed {
		t.Fatal("assembly skipped the zero-budget probe or trusted an ignored write error:", err)
	}
	privacyDownloadAssertNoFiles(t, directory)
}

func TestPreparePrivacyExportArchiveConservesCancellationAcrossOutputLifetime(t *testing.T) {
	fixture := privacyExportAssemblyFixture(t)
	root, directory := privacyArchiveFileStoreTestRoot(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	calls := 0
	prepared, err := preparePrivacyExportArchive(ctx, root, fixture.spec.Snapshot, fixture.spec.MaximumBytes,
		func(_ context.Context, _ identity.PrivacyExportContributorBindingV1, _ uint64, sink io.Writer) (identity.PrivacyExportFragmentV1, error) {
			index := calls
			calls++
			if _, err := sink.Write(fixture.contents[index]); err != nil {
				return identity.PrivacyExportFragmentV1{}, err
			}
			return fixture.spec.Fragments[index], nil
		})
	if err != nil || prepared == nil {
		t.Fatal(err)
	}
	defer prepared.Close()
	reader, err := prepared.Open()
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	if n, err := reader.Read(make([]byte, 1)); n != 0 || !errors.Is(err, context.Canceled) {
		t.Fatal("canceled archive retained readable plaintext:", n, err)
	}
	privacyDownloadAssertNoFiles(t, directory)
}

type privacyExportAssemblyTestFixture struct {
	spec      identity.PrivacyExportPortableSpecV1
	contents  [][]byte
	canonical []byte
	archive   identity.PrivacyExportPortableArchiveV1
}

func privacyExportAssemblyFixture(t *testing.T) privacyExportAssemblyTestFixture {
	t.Helper()
	snapshot := privacyArchiveTestSnapshot(t, nil)
	record := snapshot.Record()
	// These are synthetic identity/email owners and explicit absences for
	// every other owner, not evidence that production contributors exist.
	rows := []identity.PrivacyExportPortableRowV1{
		{Category: identity.PrivacyExportIdentity, ContributorID: "identity", JSON: []byte(`{"id":"` + string(record.SubjectID) + `","status":"active","name":"Original profile"}`)},
		{Category: identity.PrivacyExportIdentifiers, ContributorID: "identity/email", JSON: []byte(`{"identifier_id":"synthetic-email","kind":"email","value":"owner@example.test","verified":true,"primary":true,"verified_at":"2026-03-01T08:00:00Z"}`)},
	}
	fixture := privacyExportAssemblyTestFixture{spec: identity.PrivacyExportPortableSpecV1{Snapshot: snapshot, MaximumBytes: 1 << 20}}
	for _, binding := range record.Contributors {
		fragment := identity.PrivacyExportFragmentV1{
			ExportID: record.ExportID, TenantID: record.TenantID, SubjectID: record.SubjectID, CommandID: record.CommandID,
			PrivacyEpoch: record.PrivacyEpoch, EvidenceKeyVersion: record.EvidenceKeyVersion, SnapshotDigest: record.Digest,
			ContributorID: binding.ContributorID, ContractMajor: binding.ContractMajor, ContractMinor: binding.ContractMinor,
			ProjectionID: binding.ProjectionID, ScopeKeyDigest: binding.ScopeKeyDigest,
			RequestedCheckpoint: binding.Checkpoint, ObservedCheckpoint: binding.Checkpoint, SchemaMajor: 1,
			Classification: identity.PrivacyExportFragmentNotApplicable, ContentDigest: sha256.Sum256(nil),
		}
		var content []byte
		for _, row := range rows {
			if row.ContributorID == binding.ContributorID {
				content = append(append([]byte{'['}, row.JSON...), ']')
				fragment.Classification = identity.PrivacyExportFragmentData
				fragment.ContentLength, fragment.ContentDigest = uint64(len(content)), sha256.Sum256(content)
			}
		}
		if err := snapshot.ValidateFragment(fragment, content, fixture.spec.MaximumBytes); err != nil {
			t.Fatal("synthetic fragment does not match the captured snapshot:", err)
		}
		fixture.spec.Fragments = append(fixture.spec.Fragments, fragment)
		fixture.contents = append(fixture.contents, content)
	}
	var canonical bytes.Buffer
	archive, err := identity.WritePrivacyExportPortableV1(t.Context(), &canonical, fixture.spec, func(yield func(identity.PrivacyExportPortableRowV1, error) bool) {
		for _, row := range rows {
			if !yield(row, nil) {
				return
			}
		}
	})
	if err != nil {
		t.Fatal("render independent canonical fixture:", err)
	}
	fixture.archive, fixture.canonical = archive, canonical.Bytes()
	return fixture
}
