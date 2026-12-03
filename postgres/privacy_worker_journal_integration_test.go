//go:build integration

package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"reflect"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

// This participant proves worker callback custody, not authorization's actual
// append-only projection, source completeness or redaction implementation.
type privacyWorkerJournalProbe struct {
	retained PrivacyExportJournalWork
	reads    int
	inspect  func(context.Context, PrivacyExportJournalWork) (PrivacyExportFragmentCapture, error)
}

func (*privacyWorkerJournalProbe) Descriptor() ContributorDescriptor {
	return ContributorDescriptor{Owner: "authorization", ContractID: "authorization/privacy-cut-v1", Version: 1}
}

func (p *privacyWorkerJournalProbe) CapturePrivacyExportCut(_ context.Context, w PrivacyExportCutWork) (uint64, error) {
	_, _, _, err := w.Scope(p)
	return 1, err
}

func (p *privacyWorkerJournalProbe) ReadPrivacyExportJournal(ctx context.Context, w PrivacyExportJournalWork) (PrivacyExportFragmentCapture, error) {
	p.retained = w
	p.reads++
	if p.inspect == nil {
		return PrivacyExportFragmentCapture{}, identity.UnavailableError{}
	}
	return p.inspect(ctx, w)
}

func provePrivacyWorkerJournal(t *testing.T, ctx context.Context, store *PrivacyExportWorkerStore, lease PrivacyExportWorkerLease, registry *ContributorRegistry, probe *privacyWorkerJournalProbe) {
	t.Helper()
	const owner = "authorization"
	const canonical = `[{"id":"authorization-fixture"}]`
	content := []byte(canonical)
	maximumBytes := uint64(len(content))
	record, valid := lease.Record()
	if !valid || registry == nil || probe == nil {
		t.Fatal("journal proof requires the original admitted participant and committed lease")
	}
	snapshot := record.Snapshot.Record()
	binding, selected := record.Snapshot.Contributor(owner)
	if !selected || binding.ProjectionID != identity.PrivacyExportSubjectJournalV1 || binding.Checkpoint.Position != 1 {
		t.Fatal("journal proof requires the original authorization journal cut")
	}
	original := probe.inspect
	defer func() { probe.inspect = original }()

	wantFragment := func(classification identity.PrivacyExportFragmentClassification, canonical []byte) identity.PrivacyExportFragmentV1 {
		return identity.PrivacyExportFragmentV1{
			ExportID: snapshot.ExportID, TenantID: snapshot.TenantID, SubjectID: snapshot.SubjectID,
			CommandID: snapshot.CommandID, PrivacyEpoch: snapshot.PrivacyEpoch,
			EvidenceKeyVersion: snapshot.EvidenceKeyVersion, SnapshotDigest: snapshot.Digest,
			ContributorID: owner, ContractMajor: binding.ContractMajor, ContractMinor: binding.ContractMinor,
			ProjectionID: binding.ProjectionID, ScopeKeyDigest: binding.ScopeKeyDigest,
			RequestedCheckpoint: binding.Checkpoint, ObservedCheckpoint: binding.Checkpoint,
			SchemaMajor: 1, Classification: classification,
			ContentLength: uint64(len(canonical)), ContentDigest: sha256.Sum256(canonical),
		}
	}
	stageContent := func(ctx context.Context, w PrivacyExportJournalWork) (PrivacyExportFragmentCapture, error) {
		cut := len(content) / 2
		for _, chunk := range [][]byte{content[:cut], content[cut:]} {
			if err := w.Stage(ctx, probe, chunk); err != nil {
				return PrivacyExportFragmentCapture{}, err
			}
		}
		return PrivacyExportFragmentCapture{Position: 1, Classification: identity.PrivacyExportFragmentData}, nil
	}
	assertRetainedDenied := func(t *testing.T) {
		t.Helper()
		if snapshot, remaining, err := probe.retained.Scope(probe); err == nil || snapshot.Valid() || remaining != 0 {
			t.Fatal("retained journal handle exposed invocation scope")
		}
		if rows, err := probe.retained.Query(ctx, probe, "SELECT 1"); err == nil || rows != nil {
			t.Fatal("retained journal handle opened rows")
		}
		if err := probe.retained.Stage(ctx, probe, []byte("retained")); err == nil {
			t.Fatal("retained journal handle staged bytes")
		}
	}

	t.Run("journal worker binds exact original scope and independently hashes staged bytes", func(t *testing.T) {
		probe.inspect = func(ctx context.Context, w PrivacyExportJournalWork) (PrivacyExportFragmentCapture, error) {
			captured, remaining, err := w.Scope(probe)
			if err != nil || !reflect.DeepEqual(captured.Record(), snapshot) || remaining != maximumBytes {
				t.Fatal("worker journal scope differs from the original admitted snapshot or byte limit", err)
			}
			// An exact primary row proves the handle owns usable bounded SQL.
			// It is not a substitute for the real owner's journal reproduction.
			rows, err := w.Query(ctx, probe, `SELECT export_id FROM identity.privacy_export_jobs
 WHERE tenant_id=$1 AND user_id=$2 AND export_id=$3 LIMIT 1`, string(snapshot.TenantID), string(snapshot.SubjectID), string(snapshot.ExportID))
			if err != nil {
				return PrivacyExportFragmentCapture{}, err
			}
			defer rows.Close()
			var exportID string
			if !rows.Next() || rows.Scan(&exportID) != nil || exportID != string(snapshot.ExportID) {
				t.Fatal("journal work did not read the exact primary job")
			}
			if rows.Next() || rows.Err() != nil {
				t.Fatal("journal work returned extra rows or a cursor failure")
			}
			rows.Close()
			return stageContent(ctx, w)
		}
		var sink bytes.Buffer
		fragment, err := store.ReadJournal(ctx, lease, registry, owner, maximumBytes, &sink)
		if err != nil || sink.String() != canonical || fragment != wantFragment(identity.PrivacyExportFragmentData, content) {
			t.Fatal("journal worker returned different original scope, cut, bytes or digest", err)
		}
		if err := record.Snapshot.ValidateFragment(fragment, sink.Bytes(), maximumBytes); err != nil {
			t.Fatal("journal output does not satisfy the sealed snapshot contract", err)
		}
		assertRetainedDenied(t)
	})

	t.Run("journal worker denies unselected projections registries and stale lease before callback", func(t *testing.T) {
		missingOwner, err := NewContributorRegistry([]Contributor{&privacyCutProbe{owner: "audit", position: 1}})
		if err != nil {
			t.Fatal(err)
		}
		missingJournal, err := NewContributorRegistry([]Contributor{&privacyCutProbe{owner: owner, position: 1}})
		if err != nil {
			t.Fatal(err)
		}
		stale := lease
		stale.value.Generation++
		for _, test := range []struct {
			name     string
			lease    PrivacyExportWorkerLease
			registry *ContributorRegistry
			owner    string
		}{
			{"wrong owner", lease, registry, "unknown"},
			{"staged projection", lease, registry, "identity/email"},
			{"missing registry", lease, nil, owner},
			{"zero registry", lease, &ContributorRegistry{}, owner},
			{"missing selected owner", lease, missingOwner, owner},
			{"missing journal capability", lease, missingJournal, owner},
			{"stale lease generation", stale, registry, owner},
		} {
			t.Run(test.name, func(t *testing.T) {
				before := probe.reads
				var sink bytes.Buffer
				fragment, err := store.ReadJournal(ctx, test.lease, test.registry, test.owner, maximumBytes, &sink)
				if err == nil || fragment != (identity.PrivacyExportFragmentV1{}) || sink.Len() != 0 || probe.reads != before {
					t.Fatal("ineligible journal read received callback authority, evidence or content", err)
				}
			})
		}
	})

	for _, mode := range []string{"wrong position", "fabricated absence", "empty data", "unknown classification", "ignored stage overflow", "ignored empty stage", "foreign participant"} {
		t.Run("journal worker rejects "+mode, func(t *testing.T) {
			probe.inspect = func(ctx context.Context, w PrivacyExportJournalWork) (PrivacyExportFragmentCapture, error) {
				result := PrivacyExportFragmentCapture{Position: 1, Classification: identity.PrivacyExportFragmentData}
				switch mode {
				case "empty data":
					return result, nil
				case "ignored stage overflow":
					if err := w.Stage(ctx, probe, bytes.Repeat([]byte{'x'}, int(maximumBytes)+1)); err == nil {
						t.Fatal("journal staging exceeded the invocation byte budget")
					}
					return result, nil
				case "ignored empty stage":
					if err := w.Stage(ctx, probe, nil); err == nil {
						t.Fatal("empty journal stage was accepted")
					}
					result.Classification = identity.PrivacyExportFragmentNotApplicable
					return result, nil
				case "foreign participant":
					foreign := &privacyWorkerJournalProbe{}
					if captured, remaining, err := w.Scope(foreign); err == nil || captured.Valid() || remaining != 0 {
						t.Fatal("another instance inherited the admitted participant's scope")
					}
					result.Classification = identity.PrivacyExportFragmentNotApplicable
					return result, nil
				}
				result, err := stageContent(ctx, w)
				if err != nil {
					return PrivacyExportFragmentCapture{}, err
				}
				switch mode {
				case "wrong position":
					result.Position++
				case "fabricated absence":
					result.Classification = identity.PrivacyExportFragmentNotApplicable
				case "unknown classification":
					result.Classification = "unknown"
				}
				return result, nil
			}
			var sink bytes.Buffer
			fragment, err := store.ReadJournal(ctx, lease, registry, owner, maximumBytes, &sink)
			if err == nil || fragment != (identity.PrivacyExportFragmentV1{}) {
				t.Fatal("failed journal reproduction returned fragment authority", err)
			}
			assertRetainedDenied(t)
		})
	}

	t.Run("journal worker discards evidence after a short private write", func(t *testing.T) {
		probe.inspect = func(ctx context.Context, w PrivacyExportJournalWork) (PrivacyExportFragmentCapture, error) {
			_ = w.Stage(ctx, probe, content) // Even an owner that ignores the error cannot report absence.
			return PrivacyExportFragmentCapture{Position: 1, Classification: identity.PrivacyExportFragmentNotApplicable}, nil
		}
		if fragment, err := store.ReadJournal(ctx, lease, registry, owner, maximumBytes, shortPrivacyJournalSink{}); err == nil || fragment != (identity.PrivacyExportFragmentV1{}) {
			t.Fatal("short private write returned archive evidence", err)
		}
		assertRetainedDenied(t)
	})

	t.Run("journal worker redacts contributor failures after staging", func(t *testing.T) {
		const private = "internal locale history fixture"
		for _, failure := range []string{"returned", "panic"} {
			t.Run(failure, func(t *testing.T) {
				probe.inspect = func(ctx context.Context, w PrivacyExportJournalWork) (PrivacyExportFragmentCapture, error) {
					if _, err := stageContent(ctx, w); err != nil {
						return PrivacyExportFragmentCapture{}, err
					}
					if failure == "panic" {
						panic(private)
					}
					return PrivacyExportFragmentCapture{}, errors.New(private)
				}
				var privateSink bytes.Buffer
				fragment, err := store.ReadJournal(ctx, lease, registry, owner, maximumBytes, &privateSink)
				if err == nil || strings.Contains(err.Error(), private) || fragment != (identity.PrivacyExportFragmentV1{}) {
					t.Fatal("contributor failure leaked detail or returned archive evidence")
				}
				assertRetainedDenied(t)
			})
		}
	})

	t.Run("journal worker accepts explicit absence only at the exact original cut", func(t *testing.T) {
		probe.inspect = func(_ context.Context, w PrivacyExportJournalWork) (PrivacyExportFragmentCapture, error) {
			captured, remaining, err := w.Scope(probe)
			if err != nil || !reflect.DeepEqual(captured.Record(), snapshot) || remaining != maximumBytes {
				t.Fatal("absence did not receive the exact original cut", err)
			}
			return PrivacyExportFragmentCapture{Position: 1, Classification: identity.PrivacyExportFragmentNotApplicable}, nil
		}
		var sink bytes.Buffer
		fragment, err := store.ReadJournal(ctx, lease, registry, owner, maximumBytes, &sink)
		if err != nil || sink.Len() != 0 || fragment != wantFragment(identity.PrivacyExportFragmentNotApplicable, nil) {
			t.Fatal("explicit exact-cut absence did not bind the registered empty digest", err)
		}
		assertRetainedDenied(t)
	})
}

type shortPrivacyJournalSink struct{}

func (shortPrivacyJournalSink) Write(data []byte) (int, error) { return len(data) - 1, nil }
