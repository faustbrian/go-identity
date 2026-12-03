package postgres

import (
	"context"
	"crypto/sha256"
	"fmt"
	"hash"
	"io"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// PrivacyExportJournalContributor reproduces its exact historical cut, never
// from live state or an unproved absence. The instance must implement the same
// registered V1 contract used at admission. Use separate serial Work handles
// for concurrent jobs; no retained handle, network I/O or transaction control.
type PrivacyExportJournalContributor interface {
	PrivacyExportCutContributor
	ReadPrivacyExportJournal(context.Context, PrivacyExportJournalWork) (PrivacyExportFragmentCapture, error)
}

// PrivacyExportJournalWork temporarily lends the selected contributor its
// authenticated original snapshot, bounded primary queries and private sink.
// It does not expose the transaction, allow publication, or renew the lease.
// The trusted adapter must issue only scoped queries; this is not a SQL sandbox.
type PrivacyExportJournalWork struct{ state *privacyJournalInvocation }

type privacyJournalInvocation struct {
	work        Work
	participant PrivacyExportJournalContributor
	snapshot    identity.PrivacyExportSnapshotV1
	sink        io.Writer
	digest      hash.Hash
	maximum     uint64
	length      uint64
	chunks      int32
}

func (PrivacyExportJournalWork) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.PrivacyExportJournalWork(redacted)")
}

func (PrivacyExportJournalWork) MarshalJSON() ([]byte, error) { return nil, invalidWork() }

func (PrivacyExportJournalWork) MarshalText() ([]byte, error) { return nil, invalidWork() }

// Scope returns the authenticated original snapshot and the maximum uncompressed
// fragment size. Neither may be replaced by inputs supplied by a caller.
func (h PrivacyExportJournalWork) Scope(p PrivacyExportJournalContributor) (identity.PrivacyExportSnapshotV1, uint64, error) {
	if err := h.usable(p); err != nil {
		return identity.PrivacyExportSnapshotV1{}, 0, err
	}
	return h.state.snapshot, h.state.maximum, nil
}

// Query is restricted to the existing Work's bounded query and row formats.
// Close all rows before staging or returning. Never issue writes or alter
// transaction ownership, isolation or locks, including through SQL functions.
func (h PrivacyExportJournalWork) Query(ctx context.Context, p PrivacyExportJournalContributor, sql string, args ...any) (*WorkRows, error) {
	if err := h.usable(p); err != nil {
		return nil, err
	}
	w := h.state.work
	rows, err := w.Query(ctx, sql, args...)
	if err != nil {
		return nil, w.fail(w.state.ctx, err)
	}
	return rows, nil
}

// Stage synchronously writes one nonempty canonical redacted chunk to bounded
// private staging. It records digest and length independently of the adapter.
// An ignored error poisons the invocation. No bytes are retained by Work.
func (h PrivacyExportJournalWork) Stage(ctx context.Context, p PrivacyExportJournalContributor, content []byte) error {
	if err := h.usable(p); err != nil {
		return err
	}
	s := h.state
	w := s.work
	length := uint64(len(content))
	if ctx == nil || w.state.rows != nil || length == 0 || length > privacyFragmentChunkBytes || length > s.maximum-s.length || s.chunks == maximumPrivacyFragmentChunks {
		return w.fail(w.state.ctx, invalidWork())
	}
	if err := ctx.Err(); err != nil {
		return w.fail(ctx, err)
	}
	_, _ = s.digest.Write(content)
	written, err := s.sink.Write(content)
	if err != nil || written != len(content) {
		return w.fail(w.state.ctx, identity.UnavailableError{})
	}
	if err := ctx.Err(); err != nil {
		return w.fail(ctx, err)
	}
	if err := w.usable(); err != nil {
		return err
	}
	s.length += length
	s.chunks++
	return nil
}

func (h PrivacyExportJournalWork) usable(p PrivacyExportJournalContributor) error {
	if h.state == nil {
		return invalidWork()
	}
	w := h.state.work
	if err := w.usable(); err != nil {
		return err
	}
	if !sameParticipant(p, h.state.participant) {
		return w.fail(w.state.ctx, invalidWork())
	}
	return nil
}

// ReadJournal reproduces a single original journal cut using the deployment's
// immutable contributor registry. Use the same registered V1 contract as at
// admission, including after worker restart. The sink must be local, bounded
// and private, never a public response or blocking external I/O. On any error
// discard all staged bytes. Success is not authority to publish or download.
func (s *PrivacyExportWorkerStore) ReadJournal(ctx context.Context, lease PrivacyExportWorkerLease, registry *ContributorRegistry, owner string, maximumBytes uint64, sink io.Writer) (identity.PrivacyExportFragmentV1, error) {
	const projection = identity.PrivacyExportSubjectJournalV1
	var zero identity.PrivacyExportFragmentV1
	if sink == nil || !printableContributorID(owner, 128, true) {
		return zero, invalidPrivacyWorkerInput()
	}
	entries, err := registry.selectContributors([]ContributorDescriptor{{Owner: owner, ContractID: owner + "/privacy-cut-v1", Version: 1}})
	if err != nil {
		return zero, err
	}
	participant, ok := entries[0].contributor.(PrivacyExportJournalContributor)
	if !ok || !sameParticipant(participant, participant) {
		return zero, invalidPrivacyWorkerInput()
	}
	return s.readLeasedFragment(ctx, lease, owner, projection, maximumBytes,
		func(ctx context.Context, tx pgx.Tx, snapshot identity.PrivacyExportSnapshotV1, limit uint64) (identity.PrivacyExportFragmentV1, error) {
			binding, _ := snapshot.Contributor(owner) // The primary lease already verified the exact binding.
			return invokePrivacyExportJournal(ctx, tx, participant, snapshot, binding, limit, sink)
		})
}

func invokePrivacyExportJournal(ctx context.Context, tx pgx.Tx, participant PrivacyExportJournalContributor, snapshot identity.PrivacyExportSnapshotV1, binding identity.PrivacyExportContributorBindingV1, maximum uint64, sink io.Writer) (fragment identity.PrivacyExportFragmentV1, err error) {
	var zero identity.PrivacyExportFragmentV1
	// Cancel the borrowed Work on return without cancelling the enclosing
	// transaction or its final primary time check.
	call, cancel := context.WithCancel(ctx)
	w := Work{state: &workState{tx: tx, ctx: call, cancel: cancel}}
	s := &privacyJournalInvocation{work: w, participant: participant, snapshot: snapshot, sink: sink, maximum: maximum, digest: sha256.New()}
	defer func() {
		invalidateWork(w)
		s.sink = nil
		s.snapshot = identity.PrivacyExportSnapshotV1{}
		if recover() != nil {
			fragment, err = zero, privacyFragmentReadFailure(ctx)
		}
	}()
	result, err := participant.ReadPrivacyExportJournal(call, PrivacyExportJournalWork{state: s})
	if err != nil {
		return zero, privacyFragmentReadFailure(ctx)
	}
	if err := w.usable(); err != nil {
		return zero, err
	}
	var digest [32]byte
	_ = s.digest.Sum(digest[:0])
	header := privacyFragmentHeader{Classification: result.Classification, Length: s.length, Chunks: s.chunks, Digest: digest}
	if result.Position != binding.Checkpoint.Position || w.state.rows != nil || !header.valid(maximum) {
		return zero, identity.ErrInvalidPrivacyExportFragment
	}
	return privacyWorkerFragmentMetadata(snapshot.Record(), binding, header), nil
}
