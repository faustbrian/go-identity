package reference

import (
	"context"
	"io"
	"os"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// The prepared archive is still private. It owns one forward-only source
// through Close, and cannot authorize a storage write or a download.
type privacyExportPreparedArchive struct {
	spool     *privacyExportWorkerSpool
	snapshot  identity.PrivacyExportSnapshotV1
	maximum   uint64
	archive   identity.PrivacyExportPortableArchiveV1
	fragments []identity.PrivacyExportFragmentV1
}

func (a *privacyExportPreparedArchive) Open() (io.Reader, error) {
	if a == nil {
		return nil, errPrivacyArchiveCipher
	}
	return a.spool.Open()
}

func (a *privacyExportPreparedArchive) Close() error {
	if a == nil {
		return nil
	}
	return a.spool.Close()
}

// Select the native reader from the retained binding. Failure to reproduce a
// journal does not fall back to staged bytes or mutable current data.
func prepareLeasedPrivacyExportArchive(ctx context.Context, root *os.Root, lease kernel.PrivacyExportWorkerLease,
	store *kernel.PrivacyExportWorkerStore, staged *kernel.PrivacyExportWorkerFragmentReader, registry *kernel.ContributorRegistry) (*privacyExportPreparedArchive, error) {
	record, valid := lease.Record()
	if !valid || store == nil || staged == nil || registry == nil {
		return nil, errPrivacyArchiveCipher
	}
	return preparePrivacyExportArchive(ctx, root, record.Snapshot, record.MaximumBytes,
		func(ctx context.Context, binding identity.PrivacyExportContributorBindingV1, maximum uint64, sink io.Writer) (identity.PrivacyExportFragmentV1, error) {
			switch binding.ProjectionID {
			case identity.PrivacyExportStagedSubjectV1:
				return staged.ReadStaged(ctx, lease, binding.ContributorID, maximum, sink)
			case identity.PrivacyExportSubjectJournalV1:
				return store.ReadJournal(ctx, lease, registry, binding.ContributorID, maximum, sink)
			default:
				return identity.PrivacyExportFragmentV1{}, errPrivacyArchiveCipher
			}
		})
}

func preparePrivacyExportArchive(ctx context.Context, root *os.Root, snapshot identity.PrivacyExportSnapshotV1, maximum uint64,
	read func(context.Context, identity.PrivacyExportContributorBindingV1, uint64, io.Writer) (identity.PrivacyExportFragmentV1, error)) (*privacyExportPreparedArchive, error) {
	if ctx == nil || root == nil || !snapshot.Valid() || maximum == 0 || maximum > privacyArchiveMaximum || read == nil {
		return nil, errPrivacyArchiveCipher
	}
	bindings := snapshot.Record().Contributors
	fragments := make([]identity.PrivacyExportFragmentV1, 0, len(bindings))
	sources := make([]io.Reader, 0, len(bindings))
	spools := make([]*privacyExportWorkerSpool, 0, len(bindings))
	defer func() { _ = closePrivacyExportFragmentSpools(spools) }()

	remaining := maximum
	for _, binding := range bindings {
		// Allocate the detached file and encryption state before the native
		// reader acquires its primary locks. A 1-byte probe lets it prove
		// absence even when the fragment budget has been exhausted.
		readLimit := max(uint64(1), remaining)
		spool, err := newPrivacyExportWorkerSpool(ctx, root, readLimit)
		if err != nil {
			return nil, err
		}
		spools = append(spools, spool)
		target := &privacyExportFragmentTarget{spool: spool, capacity: remaining}
		fragment, err := read(ctx, binding, readLimit, target)
		// The reader borrows write custody only for this call.
		target.spool = nil
		if err != nil || target.failed || ctx.Err() != nil || fragment.ContributorID != binding.ContributorID || fragment.ContentLength != target.written {
			return nil, privacyArchiveCipherFailure(ctx)
		}

		var source io.Reader
		switch fragment.Classification {
		case identity.PrivacyExportFragmentData:
			if target.written == 0 {
				return nil, errPrivacyArchiveCipher
			}
			source, err = spool.Open()
		case identity.PrivacyExportFragmentNotApplicable:
			if target.written != 0 {
				return nil, errPrivacyArchiveCipher
			}
			err = spool.Close()
		default:
			return nil, errPrivacyArchiveCipher
		}
		if err != nil {
			return nil, err
		}
		remaining -= target.written
		fragments = append(fragments, fragment)
		sources = append(sources, source)
	}

	output, err := newPrivacyExportWorkerSpool(ctx, root, maximum)
	if err != nil {
		return nil, err
	}
	spec := identity.PrivacyExportPortableSpecV1{Snapshot: snapshot, Fragments: fragments, MaximumBytes: maximum}
	archive, err := identity.WritePrivacyExportPortableFragmentsV1(ctx, output, spec, sources)
	if closeErr := closePrivacyExportFragmentSpools(spools); err != nil || closeErr != nil || ctx.Err() != nil {
		_ = output.Close()
		return nil, privacyArchiveCipherFailure(ctx)
	}
	return &privacyExportPreparedArchive{spool: output, snapshot: snapshot, maximum: maximum, archive: archive, fragments: fragments}, nil
}

func closePrivacyExportFragmentSpools(spools []*privacyExportWorkerSpool) error {
	var failure error
	for _, spool := range spools {
		if err := spool.Close(); err != nil {
			failure = err
		}
	}
	return failure
}

type privacyExportFragmentTarget struct {
	spool    *privacyExportWorkerSpool
	capacity uint64
	written  uint64
	failed   bool
}

func (t *privacyExportFragmentTarget) Write(b []byte) (int, error) {
	if t.spool == nil || t.failed {
		return 0, errPrivacyArchiveCipher
	}
	if uint64(len(b)) > t.capacity-t.written {
		t.failed = true
		return 0, errPrivacyArchiveCipher
	}
	n, err := t.spool.Write(b)
	if err != nil || n != len(b) {
		t.failed = true
		return 0, errPrivacyArchiveCipher
	}
	t.written += uint64(n) // #nosec G115 -- Write never returns a negative count.
	return n, nil
}
