package reference

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"strconv"
	"time"
	"unicode/utf8"

	"filippo.io/age"
	identity "github.com/faustbrian/go-identity"
	secretenvelope "github.com/faustbrian/go-secret-envelope/v2"
)

const (
	privacyArchiveStanza      = "golib-identity-archive-v1"
	privacyArchiveFileKeySize = 16 // age V1 file key, used once per artifact.
	privacyArchiveWrappedMax  = 72 << 10
	privacyArchiveMaximum     = 1 << 30
)

var errPrivacyArchiveCipher = errors.New("reference: invalid or unavailable privacy archive")

type privacyArchiveCipher struct {
	service    *secretenvelope.Service
	references map[uint32]string
}

type privacyArchiveCipherBinding struct {
	Snapshot     identity.PrivacyExportSnapshotV1
	KeyVersion   uint32
	MaximumBytes uint64
}

type privacyArchivePlaintext struct {
	Bytes  uint64
	Digest [32]byte
}

// newPrivacyArchiveCipher borrows the configured envelope service and copies
// its exact retained wrapping-key references. Use immutable resolved IDs, not
// aliases. The cipher does not create stores, keys in a provider, or custody.
func newPrivacyArchiveCipher(service *secretenvelope.Service, references map[uint32]string) (*privacyArchiveCipher, error) {
	if service == nil || len(references) == 0 || len(references) > 32 {
		return nil, errPrivacyArchiveCipher
	}
	copied := make(map[uint32]string, len(references))
	for version, ref := range references {
		if version == 0 || len(ref) == 0 || len(ref) > 2048 || !utf8.ValidString(ref) {
			return nil, errPrivacyArchiveCipher
		}
		copied[version] = ref
	}
	return &privacyArchiveCipher{service: service, references: copied}, nil
}

// encrypt uses a fresh age file key for each complete object and wraps that
// key once through the configured envelope service. The sink is private:
// discard partial bytes on any error. The caller owns both streams and must
// ensure their operations unblock on cancellation. No automatic publication.
func (c *privacyArchiveCipher) encrypt(ctx context.Context, sink io.Writer, source io.Reader, binding privacyArchiveCipherBinding, expected privacyArchivePlaintext) error {
	bounded, cancel, recipient, err := c.operation(ctx, sink, source, binding, expected)
	if err != nil {
		return err
	}
	defer cancel()
	writer := &privacyArchiveCipherWriter{ctx: bounded, sink: sink, remaining: binding.MaximumBytes}
	encrypted, err := age.Encrypt(writer, recipient)
	if err != nil {
		return privacyArchiveCipherFailure(bounded)
	}
	if err := copyPrivacyArchivePlaintext(bounded, encrypted, source, expected); err != nil {
		// Do not finalize an archive from an incomplete or changed source.
		return err
	}
	if err := encrypted.Close(); err != nil || bounded.Err() != nil {
		return privacyArchiveCipherFailure(bounded)
	}
	return nil
}

// decrypt authenticates the whole archive into caller-owned private staging.
// Earlier chunks may be valid even when finalization fails; the caller must
// discard the sink on error. Use only after obtaining actual read authority.
func (c *privacyArchiveCipher) decrypt(ctx context.Context, sink io.Writer, source io.Reader, binding privacyArchiveCipherBinding, expected privacyArchivePlaintext) error {
	bounded, cancel, recipient, err := c.operation(ctx, sink, source, binding, expected)
	if err != nil {
		return err
	}
	defer cancel()
	ciphertext := &privacyArchiveCipherReader{ctx: bounded, source: source, remaining: binding.MaximumBytes}
	plaintext, err := age.Decrypt(ciphertext, recipient)
	if err != nil {
		return privacyArchiveCipherFailure(bounded)
	}
	return copyPrivacyArchivePlaintext(bounded, sink, plaintext, expected)
}

func (c *privacyArchiveCipher) operation(ctx context.Context, sink io.Writer, source io.Reader, b privacyArchiveCipherBinding, expected privacyArchivePlaintext) (context.Context, context.CancelFunc, privacyArchiveRecipient, error) {
	var zero privacyArchiveRecipient
	if ctx == nil || c == nil || c.service == nil || sink == nil || source == nil || !b.Snapshot.Valid() || b.MaximumBytes == 0 || b.MaximumBytes > privacyArchiveMaximum ||
		expected.Bytes == 0 || expected.Bytes > b.MaximumBytes || expected.Digest == ([32]byte{}) {
		return nil, nil, zero, errPrivacyArchiveCipher
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, zero, err
	}
	ref := c.references[b.KeyVersion]
	if ref == "" {
		return nil, nil, zero, errPrivacyArchiveCipher
	}
	snapshot := b.Snapshot.Record()
	associated, err := secretenvelope.NewContext(map[string]string{
		"domain": privacyArchiveStanza, "tenant_id": string(snapshot.TenantID), "subject_id": string(snapshot.SubjectID),
		"export_id": string(snapshot.ExportID), "privacy_epoch": strconv.FormatUint(snapshot.PrivacyEpoch, 10),
		"snapshot_sha256": hex.EncodeToString(snapshot.Digest[:]), "key_version": strconv.FormatUint(uint64(b.KeyVersion), 10),
		"plaintext_sha256": hex.EncodeToString(expected.Digest[:]), "plaintext_bytes": strconv.FormatUint(expected.Bytes, 10),
	})
	if err != nil {
		return nil, nil, zero, errPrivacyArchiveCipher
	}
	bounded, cancel := context.WithTimeout(ctx, 30*time.Minute)
	return bounded, cancel, privacyArchiveRecipient{ctx: bounded, service: c.service, reference: ref, associated: associated}, nil
}

// privacyArchiveRecipient is the only supported in-process age identity. It
// never dispatches external plugins or trusts a wrapping reference read from
// an object. An age stream provides its authenticated header and frame format.
type privacyArchiveRecipient struct {
	ctx        context.Context
	service    *secretenvelope.Service
	reference  string
	associated secretenvelope.Context
}

func (r privacyArchiveRecipient) Wrap(fileKey []byte) ([]*age.Stanza, error) {
	if len(fileKey) != privacyArchiveFileKeySize {
		return nil, errPrivacyArchiveCipher
	}
	wrapped, err := r.service.Encrypt(r.ctx, secretenvelope.EncryptRequest{Plaintext: fileKey, KeyReference: r.reference, Context: r.associated})
	if err != nil || wrapped.KeyReference() != r.reference {
		return nil, privacyArchiveCipherFailure(r.ctx)
	}
	data, err := wrapped.MarshalBinary()
	if err != nil || len(data) > privacyArchiveWrappedMax {
		return nil, errPrivacyArchiveCipher
	}
	return []*age.Stanza{{Type: privacyArchiveStanza, Body: data}}, nil
}

func (r privacyArchiveRecipient) Unwrap(stanzas []*age.Stanza) ([]byte, error) {
	if len(stanzas) != 1 || stanzas[0] == nil || stanzas[0].Type != privacyArchiveStanza || len(stanzas[0].Args) != 0 || len(stanzas[0].Body) > privacyArchiveWrappedMax {
		return nil, errPrivacyArchiveCipher
	}
	wrapped, err := secretenvelope.ParseEnvelope(stanzas[0].Body)
	if err != nil || wrapped.KeyReference() != r.reference {
		return nil, errPrivacyArchiveCipher
	}
	fileKey, err := r.service.Decrypt(r.ctx, secretenvelope.DecryptRequest{Envelope: wrapped, Context: r.associated})
	if err != nil || len(fileKey) != privacyArchiveFileKeySize || r.ctx.Err() != nil {
		clear(fileKey)
		return nil, privacyArchiveCipherFailure(r.ctx)
	}
	// Ownership transfers to the age implementation on success.
	return fileKey, nil
}

func copyPrivacyArchivePlaintext(ctx context.Context, sink io.Writer, source io.Reader, expected privacyArchivePlaintext) error {
	verified := sha256.New()
	bounded := &privacyArchiveCipherReader{ctx: ctx, source: source, remaining: expected.Bytes}
	writer := &privacyArchiveCipherWriter{ctx: ctx, sink: io.MultiWriter(sink, verified), remaining: expected.Bytes}
	n, err := io.Copy(writer, bounded)
	var digest [32]byte
	_ = verified.Sum(digest[:0])
	if err != nil || uint64(n) != expected.Bytes || digest != expected.Digest || ctx.Err() != nil { // #nosec G115 -- io.Copy never returns a negative count.
		return privacyArchiveCipherFailure(ctx)
	}
	return nil
}

type privacyArchiveCipherReader struct {
	ctx        context.Context
	source     io.Reader
	remaining  uint64
	emptyReads uint8
}

func (r *privacyArchiveCipherReader) Read(data []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	if len(data) == 0 {
		return 0, nil
	}
	if r.remaining == 0 {
		// Distinguish an exactly bounded EOF from a concealed trailing byte.
		var probe [1]byte
		if n, err := r.read(probe[:]); n != 0 {
			return 0, errPrivacyArchiveCipher
		} else {
			return 0, err
		}
	}
	n, err := r.read(data[:min(uint64(len(data)), r.remaining)])
	r.remaining -= uint64(n) // #nosec G115 -- Read never returns a negative count.
	return n, err
}

func (r *privacyArchiveCipherReader) read(data []byte) (int, error) {
	n, err := r.source.Read(data)
	if contextErr := r.ctx.Err(); contextErr != nil {
		return 0, contextErr
	}
	if n < 0 || n > len(data) || err != nil && err != io.EOF {
		return 0, errPrivacyArchiveCipher
	}
	if n == 0 && err == nil {
		r.emptyReads++
		if r.emptyReads >= 100 {
			return 0, errPrivacyArchiveCipher
		}
	} else {
		r.emptyReads = 0
	}
	return n, err
}

type privacyArchiveCipherWriter struct {
	ctx       context.Context
	sink      io.Writer
	remaining uint64
}

func (w *privacyArchiveCipherWriter) Write(data []byte) (int, error) {
	if err := w.ctx.Err(); err != nil {
		return 0, err
	}
	if uint64(len(data)) > w.remaining {
		return 0, errPrivacyArchiveCipher
	}
	n, err := w.sink.Write(data)
	if err != nil || n != len(data) {
		return 0, privacyArchiveCipherFailure(w.ctx)
	}
	w.remaining -= uint64(n) // #nosec G115 -- Write never returns a negative count.
	return n, nil
}

func privacyArchiveCipherFailure(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return errPrivacyArchiveCipher
}
