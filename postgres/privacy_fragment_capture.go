package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"hash"

	identity "github.com/faustbrian/go-identity"
)

// PrivacyExportStagedContributor implements its real subject projection and
// redaction schema. The same selected owner first proves the cut, then stages
// bytes at that exact cut while the original transaction and user lock remain
// active. A count, current-state fallback or missing data is not absence.
type PrivacyExportStagedContributor interface {
	PrivacyExportCutContributor
	CapturePrivacyExportFragment(context.Context, PrivacyExportFragmentWork) (PrivacyExportFragmentCapture, error)
}

// PrivacyExportFragmentCapture identifies the observed cut and explicitly
// classifies the canonical bytes already staged by this invocation.
type PrivacyExportFragmentCapture struct {
	Position       uint64
	Classification identity.PrivacyExportFragmentClassification
}

// PrivacyExportFragmentWork borrows the exact selected subject and cut. It
// permits only bounded trusted primary reads and encrypted fragment staging.
// It must be used serially and never retained. Implementations must not make
// network calls, open transactions, write SQL, or expose unredacted input.
type PrivacyExportFragmentWork struct{ state *privacyFragmentInvocation }

type privacyFragmentInvocation struct {
	access      PrivacyExportCutWork
	participant PrivacyExportStagedContributor
	binding     identity.PrivacyExportContributorBindingV1
	snapshot    identity.PrivacyExportSnapshotV1
	job         privacyFragmentJob
	cipher      *privacyExportFragmentCipher
	budget      *privacyFragmentBudget
	length      uint64
	chunks      int32
	digest      hash.Hash
}

type privacyFragmentJob struct {
	tenant  identity.TenantID
	subject identity.UserID
	export  identity.PrivacyExportJobID
	digest  [32]byte
}

type privacyFragmentBudget struct {
	bytes  uint64
	chunks int32
}

// The row cap limits work even if a contributor tries tiny writes. Combined
// with the chunk bound it can carry the full 1 GiB request ceiling.
const maximumPrivacyFragmentChunks = 2048

type privacyFragmentHeader struct {
	Classification identity.PrivacyExportFragmentClassification `json:"class"`
	Length         uint64                                       `json:"length"`
	Chunks         int32                                        `json:"chunks"`
	Digest         [32]byte                                     `json:"digest"`
}

func (PrivacyExportFragmentWork) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.PrivacyExportFragmentWork(redacted)"))
}

func (PrivacyExportFragmentWork) MarshalJSON() ([]byte, error) { return nil, invalidWork() }

func (PrivacyExportFragmentWork) MarshalText() ([]byte, error) { return nil, invalidWork() }

// Scope returns the exact selected subject and sealed contributor binding.
func (h PrivacyExportFragmentWork) Scope(p PrivacyExportStagedContributor) (identity.TenantID, identity.UserID, identity.PrivacyExportContributorBindingV1, error) {
	if h.state == nil {
		return "", "", identity.PrivacyExportContributorBindingV1{}, invalidWork()
	}
	tenant, subject, _, err := h.state.access.Scope(p)
	if err != nil {
		return "", "", identity.PrivacyExportContributorBindingV1{}, err
	}
	return tenant, subject, h.state.binding, nil
}

// Query is limited to this invocation's trusted bounded primary reads. Close
// the result before Stage. As with cut Work, this is not a SQL sandbox.
func (h PrivacyExportFragmentWork) Query(ctx context.Context, p PrivacyExportStagedContributor, sql string, args ...any) (*WorkRows, error) {
	if h.state == nil {
		return nil, invalidWork()
	}
	return h.state.access.Query(ctx, p, sql, args...)
}

// Stage synchronously encrypts and appends a nonempty chunk of canonical
// redacted bytes, at most 1 MiB minus 4096 bytes. No plaintext is retained.
// The complete request byte budget is shared across all staged owners. An
// ignored failure poisons the original Work; partial data cannot commit.
func (h PrivacyExportFragmentWork) Stage(ctx context.Context, p PrivacyExportStagedContributor, content []byte) error {
	if h.state == nil {
		return invalidWork()
	}
	s := h.state
	if err := s.access.usable(p); err != nil {
		return err
	}
	w := s.access.state.work
	length := uint64(len(content))
	if ctx == nil || length == 0 || length > privacyFragmentChunkBytes || length > s.budget.bytes || s.budget.chunks == 0 {
		return w.fail(w.state.ctx, invalidPlan())
	}
	if err := s.store(ctx, s.chunks+1, content); err != nil {
		return err
	}
	_, _ = s.digest.Write(content)
	s.length += length
	s.chunks++
	s.budget.bytes -= length
	s.budget.chunks--
	return nil
}

const insertPrivacyFragmentEnvelopeSQL = `INSERT INTO identity.privacy_export_fragments(tenant_id,user_id,export_id,contributor_id,ordinal,envelope) VALUES($1,$2,$3,$4,$5,$6)`

func (s *privacyFragmentInvocation) store(ctx context.Context, ordinal int32, content []byte) error {
	w := s.access.state.work
	deadline, _ := w.state.ctx.Deadline()
	bounded, cancel := context.WithDeadline(ctx, deadline)
	stop := context.AfterFunc(w.state.ctx, cancel)
	defer cancel()
	defer stop()
	if err := bounded.Err(); err != nil {
		return w.fail(bounded, err)
	}
	wire, err := s.cipher.seal(bounded, s.job.digest, s.binding.ContributorID, ordinal, content)
	if err != nil {
		if cancelErr := bounded.Err(); cancelErr != nil {
			return w.fail(bounded, cancelErr)
		}
		return w.fail(w.state.ctx, identity.UnavailableError{})
	}
	rows, err := w.Exec(bounded, insertPrivacyFragmentEnvelopeSQL, string(s.job.tenant), string(s.job.subject), string(s.job.export), s.binding.ContributorID, ordinal, wire)
	if err != nil {
		return w.fail(bounded, err)
	}
	if rows != 1 {
		return w.fail(w.state.ctx, identity.UnavailableError{})
	}
	return nil
}

func stagePrivacyExportFragments(ctx context.Context, w Work, snapshot identity.PrivacyExportSnapshotV1, cipher *privacyExportFragmentCipher) (err error) {
	if err = w.usable(); err != nil {
		return err
	}
	fail := func(err error) error { return w.fail(w.state.ctx, err) }
	a := w.state.privacyAllocation
	if a == nil {
		return fail(invalidWork())
	}
	capture := a.cutCapture
	if !boundPrivacyCutCapture(w, a, capture) || capture.active || capture.fragmentsSealed || ctx == nil {
		return fail(invalidWork())
	}
	record := snapshot.Record()
	if !snapshot.Valid() || len(record.Contributors) != len(capture.cuts) || record.ExportID != a.exportID ||
		record.TenantID != w.state.binding.TenantID || record.SubjectID != w.state.binding.UserID || record.CommandID != w.state.binding.CommandID || record.PrivacyEpoch != a.privacyEpoch {
		return fail(invalidWork())
	}

	projections := capture.admission.command.Projections
	var descriptors []ContributorDescriptor
	var indexes []int
	for i, cut := range capture.cuts {
		binding := record.Contributors[i]
		if binding.ContributorID != cut.ContributorID || binding.ProjectionID != cut.ProjectionID || binding.Checkpoint.Position != cut.CheckpointPosition {
			return fail(invalidWork())
		}
		if cut.ProjectionID == identity.PrivacyExportStagedSubjectV1 {
			descriptors = append(descriptors, ContributorDescriptor{Owner: cut.ContributorID, ContractID: cut.ContributorID + "/privacy-cut-v1", Version: 1})
			indexes = append(indexes, i)
		}
	}
	if len(indexes) == 0 {
		return nil
	}
	if cipher == nil {
		return fail(invalidPlan())
	}
	entries, e := (&ContributorRegistry{state: w.state.registry}).selectContributors(descriptors)
	if e != nil {
		return fail(invalidPlan())
	}
	participants := make([]PrivacyExportStagedContributor, len(entries))
	for i, entry := range entries {
		p, ok := entry.contributor.(PrivacyExportStagedContributor)
		if !ok || !sameParticipant(p, p) {
			return fail(invalidPlan())
		}
		participants[i] = p
	}

	deadline, _ := w.state.ctx.Deadline()
	bounded, cancel := context.WithDeadline(ctx, deadline)
	stop := context.AfterFunc(w.state.ctx, cancel)
	defer cancel()
	defer stop()
	capture.active = true
	defer func() {
		capture.active = false
		if recover() != nil {
			err = fail(identity.UnavailableError{})
		}
	}()
	budget := privacyFragmentBudget{bytes: capture.admission.command.MaximumBytes, chunks: maximumPrivacyFragmentChunks}
	job := privacyFragmentJob{tenant: record.TenantID, subject: record.SubjectID, export: record.ExportID, digest: record.Digest}
	for i, p := range participants {
		index := indexes[i]
		access := &privacyCutInvocation{work: w, allocation: a, capture: capture, participant: p, projection: projections[index], active: true}
		s := privacyFragmentInvocation{access: PrivacyExportCutWork{state: access}, participant: p, binding: record.Contributors[index], snapshot: snapshot, job: job, cipher: cipher, budget: &budget, digest: sha256.New()}
		if err := s.capture(bounded); err != nil {
			return err
		}
	}
	capture.fragmentSnapshot = record.Digest
	capture.fragmentsSealed = true
	return nil
}

func (s *privacyFragmentInvocation) capture(ctx context.Context) error {
	access := s.access.state
	defer func() { access.active = false }()
	w := access.work
	if err := ctx.Err(); err != nil {
		return w.fail(ctx, err)
	}
	result, err := s.participant.CapturePrivacyExportFragment(ctx, PrivacyExportFragmentWork{state: s})
	if err != nil {
		_, _, _, safe := abortClassification(err)
		return w.fail(w.state.ctx, safe)
	}
	if err := s.access.usable(s.participant); err != nil {
		return err
	}
	var digest [32]byte
	_ = s.digest.Sum(digest[:0])
	header := privacyFragmentHeader{Classification: result.Classification, Length: s.length, Chunks: s.chunks, Digest: digest}
	if result.Position != s.binding.Checkpoint.Position || w.state.rows != nil || !header.valid(s.budget.bytes+s.length) {
		return w.fail(w.state.ctx, invalidPlan())
	}
	wire, err := json.Marshal(header)
	if err != nil {
		return w.fail(w.state.ctx, identity.UnavailableError{})
	}
	return s.store(ctx, 0, wire)
}

func (h privacyFragmentHeader) valid(maximumBytes uint64) bool {
	if h.Length > maximumBytes || h.Chunks < 0 || h.Chunks > maximumPrivacyFragmentChunks {
		return false
	}
	switch h.Classification {
	case identity.PrivacyExportFragmentData:
		return h.Chunks > 0 && h.Length >= uint64(h.Chunks) && h.Length <= uint64(h.Chunks)*privacyFragmentChunkBytes
	case identity.PrivacyExportFragmentNotApplicable:
		return h.Chunks == 0 && h.Length == 0 && h.Digest == sha256.Sum256(nil)
	default:
		return false
	}
}
