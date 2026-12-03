package reference

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	secretenvelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

func TestPrivacyArchiveCipherRoundTripAndFreshPerObjectWrapping(t *testing.T) {
	for _, size := range []int{1, 65535, 65536, 65537, 4<<20 + 123} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			fixture := newPrivacyArchiveCipherFixture(t)
			plaintext := privacyArchiveTestBytes(size)
			expected := privacyArchiveExpected(plaintext)
			binding := privacyArchiveTestBinding(t)
			var first, second bytes.Buffer
			for _, sink := range []*bytes.Buffer{&first, &second} {
				before := fixture.provider.wraps
				if err := fixture.cipher.encrypt(t.Context(), sink, bytes.NewReader(plaintext), binding, expected); err != nil {
					t.Fatal("encrypt complete plaintext:", err)
				}
				if fixture.provider.wraps-before != 1 {
					t.Fatal("one object must wrap its fresh file key exactly once")
				}
				var recovered bytes.Buffer
				if err := fixture.cipher.decrypt(t.Context(), &recovered, bytes.NewReader(sink.Bytes()), binding, expected); err != nil {
					t.Fatal("decrypt complete ciphertext:", err)
				}
				if !bytes.Equal(recovered.Bytes(), plaintext) {
					t.Fatal("round trip changed the exact captured plaintext")
				}
			}
			if bytes.Equal(first.Bytes(), second.Bytes()) {
				t.Fatal("equal plaintext reused deterministic object ciphertext")
			}
			if bytes.Contains(first.Bytes(), plaintext) {
				// A single-byte plaintext can occur in an authenticated header.
				if size > 1 {
					t.Fatal("ciphertext contains the complete plaintext")
				}
			}
		})
	}
}

func TestPrivacyArchiveCipherAuthenticatesOriginalSnapshot(t *testing.T) {
	fixture := newPrivacyArchiveCipherFixture(t)
	plaintext := privacyArchiveTestBytes(70001)
	expected := privacyArchiveExpected(plaintext)
	binding := privacyArchiveTestBinding(t)
	ciphertext := fixture.encrypt(t, plaintext, binding, expected)
	for _, test := range []struct {
		name   string
		mutate func(*identity.PrivacyExportSnapshotSpecV1)
	}{
		{"tenant", func(s *identity.PrivacyExportSnapshotSpecV1) { s.TenantID = "AgICAgICAgICAgICAgICAg" }},
		{"subject", func(s *identity.PrivacyExportSnapshotSpecV1) { s.SubjectID = "AgICAgICAgICAgICAgICAg" }},
		{"job", func(s *identity.PrivacyExportSnapshotSpecV1) { s.ExportID = "AgICAgICAgICAgICAgICAg" }},
		{"epoch", func(s *identity.PrivacyExportSnapshotSpecV1) { s.PrivacyEpoch++ }},
		{"snapshot digest", func(s *identity.PrivacyExportSnapshotSpecV1) { s.Cuts[0].CheckpointPosition++ }},
	} {
		t.Run(test.name, func(t *testing.T) {
			changed := binding
			changed.Snapshot = privacyArchiveTestSnapshot(t, test.mutate)
			var discarded bytes.Buffer
			if err := fixture.cipher.decrypt(t.Context(), &discarded, bytes.NewReader(ciphertext), changed, expected); err == nil {
				t.Fatal("ciphertext authenticated against a different original snapshot")
			}
		})
	}
}

func TestPrivacyArchiveCipherAuthenticatesExpectedDigestLengthAndKeyVersion(t *testing.T) {
	fixture := newPrivacyArchiveCipherFixture(t)
	plaintext := privacyArchiveTestBytes(70001)
	expected := privacyArchiveExpected(plaintext)
	binding := privacyArchiveTestBinding(t)
	ciphertext := fixture.encrypt(t, plaintext, binding, expected)
	for _, test := range []struct {
		name     string
		binding  privacyArchiveCipherBinding
		expected privacyArchivePlaintext
	}{
		{"wrong digest", binding, privacyArchivePlaintext{Bytes: expected.Bytes, Digest: sha256.Sum256([]byte("different"))}},
		{"short length", binding, privacyArchivePlaintext{Bytes: expected.Bytes - 1, Digest: expected.Digest}},
		{"long length", binding, privacyArchivePlaintext{Bytes: expected.Bytes + 1, Digest: expected.Digest}},
		{"other retained key", privacyArchiveCipherBinding{Snapshot: binding.Snapshot, KeyVersion: 8, MaximumBytes: binding.MaximumBytes}, expected},
		{"unknown key", privacyArchiveCipherBinding{Snapshot: binding.Snapshot, KeyVersion: 9, MaximumBytes: binding.MaximumBytes}, expected},
		{"zero key", privacyArchiveCipherBinding{Snapshot: binding.Snapshot, MaximumBytes: binding.MaximumBytes}, expected},
		{"zero snapshot", privacyArchiveCipherBinding{KeyVersion: binding.KeyVersion, MaximumBytes: binding.MaximumBytes}, expected},
	} {
		t.Run(test.name, func(t *testing.T) {
			var discarded bytes.Buffer
			if err := fixture.cipher.decrypt(t.Context(), &discarded, bytes.NewReader(ciphertext), test.binding, test.expected); err == nil {
				t.Fatal("decrypt accepted substituted authenticated metadata")
			}
		})
	}
	for _, test := range []struct {
		name     string
		expected privacyArchivePlaintext
	}{
		{"digest", privacyArchivePlaintext{Bytes: expected.Bytes, Digest: sha256.Sum256([]byte("different"))}},
		{"short length", privacyArchivePlaintext{Bytes: expected.Bytes - 1, Digest: expected.Digest}},
		{"long length", privacyArchivePlaintext{Bytes: expected.Bytes + 1, Digest: expected.Digest}},
	} {
		t.Run("encrypt "+test.name, func(t *testing.T) {
			var discarded bytes.Buffer
			if err := fixture.cipher.encrypt(t.Context(), &discarded, bytes.NewReader(plaintext), binding, test.expected); err == nil {
				t.Fatal("encrypt accepted plaintext inconsistent with its captured metadata")
			}
		})
	}
}

func TestPrivacyArchiveCipherRequiresExactRetainedWrappingReference(t *testing.T) {
	fixture := newPrivacyArchiveCipherFixture(t)
	plaintext := privacyArchiveTestBytes(257)
	expected := privacyArchiveExpected(plaintext)
	binding := privacyArchiveTestBinding(t)
	ciphertext := fixture.encrypt(t, plaintext, binding, expected)

	remapped, err := newPrivacyArchiveCipher(fixture.service, map[uint32]string{7: "archive-key-v2", 8: "archive-key-v1"})
	if err != nil {
		t.Fatal(err)
	}
	var discarded bytes.Buffer
	if err := remapped.decrypt(t.Context(), &discarded, bytes.NewReader(ciphertext), binding, expected); err == nil {
		t.Fatal("decrypt trusted an envelope reference that disagrees with the immutable key version")
	}
	aliased, err := newPrivacyArchiveCipher(fixture.service, map[uint32]string{7: "archive-key-v1", 8: "archive-key-v1"})
	if err != nil {
		t.Fatal(err)
	}
	otherVersion := binding
	otherVersion.KeyVersion = 8
	discarded.Reset()
	if err := aliased.decrypt(t.Context(), &discarded, bytes.NewReader(ciphertext), otherVersion, expected); err == nil {
		t.Fatal("numeric key version was not authenticated independently of the wrapping reference")
	}

	fixture.provider.resolveTo = "archive-key-v2"
	discarded.Reset()
	if err := fixture.cipher.encrypt(t.Context(), &discarded, bytes.NewReader(plaintext), binding, expected); err == nil {
		t.Fatal("encrypt accepted a provider-resolved reference different from its explicit retained reference")
	}
}

func TestPrivacyArchiveCipherLeavesCallerOwnedStreamsOpen(t *testing.T) {
	fixture := newPrivacyArchiveCipherFixture(t)
	plaintext := privacyArchiveTestBytes(70001)
	expected := privacyArchiveExpected(plaintext)
	binding := privacyArchiveTestBinding(t)
	ciphertext := fixture.encrypt(t, plaintext, binding, expected)
	for _, decrypt := range []bool{false, true} {
		for _, fail := range []bool{false, true} {
			source := plaintext
			operation := fixture.cipher.encrypt
			if decrypt {
				source, operation = ciphertext, fixture.cipher.decrypt
			}
			reader := &privacyArchiveCallerReader{Reader: bytes.NewReader(source)}
			sink := &privacyArchiveCallerWriter{}
			metadata := expected
			if fail {
				metadata.Digest[0] ^= 1
			}
			err := operation(t.Context(), sink, reader, binding, metadata)
			if (err != nil) != fail {
				t.Fatalf("decrypt=%v fail=%v: unexpected operation result: %v", decrypt, fail, err)
			}
			if reader.closed || sink.closed {
				t.Fatal("codec closed a caller-owned source or sink")
			}
		}
	}
}

func TestPrivacyArchiveCipherEnforcesPlaintextAndCiphertextCeilingsSeparately(t *testing.T) {
	fixture := newPrivacyArchiveCipherFixture(t)
	plaintext := privacyArchiveTestBytes(1 << 20)
	expected := privacyArchiveExpected(plaintext)
	binding := privacyArchiveTestBinding(t)
	ciphertext := fixture.encrypt(t, plaintext, binding, expected)
	if len(ciphertext) <= len(plaintext) {
		t.Fatal("encrypted artifact did not include authentication overhead")
	}

	t.Run("exact ciphertext ceiling", func(t *testing.T) {
		exact := binding
		exact.MaximumBytes = uint64(len(ciphertext))
		var encrypted, recovered bytes.Buffer
		if err := fixture.cipher.encrypt(t.Context(), &encrypted, bytes.NewReader(plaintext), exact, expected); err != nil {
			t.Fatal("ciphertext at exact ceiling rejected:", err)
		}
		if uint64(encrypted.Len()) != exact.MaximumBytes {
			t.Fatal("ciphertext byte length changed for identical-length envelope input")
		}
		if err := fixture.cipher.decrypt(t.Context(), &recovered, bytes.NewReader(encrypted.Bytes()), exact, expected); err != nil || !bytes.Equal(recovered.Bytes(), plaintext) {
			t.Fatal("exact-ceiling artifact did not round trip:", err)
		}
	})
	for _, test := range []struct {
		name    string
		maximum uint64
	}{
		{"plaintext", uint64(len(plaintext) - 1)},
		{"ciphertext", uint64(len(ciphertext) - 1)},
	} {
		t.Run(test.name, func(t *testing.T) {
			limited := binding
			limited.MaximumBytes = test.maximum
			for _, decrypt := range []bool{false, true} {
				var discarded bytes.Buffer
				source := plaintext
				operation := fixture.cipher.encrypt
				if decrypt {
					source = ciphertext
					operation = fixture.cipher.decrypt
				}
				if err := operation(t.Context(), &discarded, bytes.NewReader(source), limited, expected); err == nil {
					t.Fatalf("decrypt=%v accepted %s above its independent aggregate ceiling", decrypt, test.name)
				}
				if uint64(discarded.Len()) > limited.MaximumBytes {
					t.Fatal("a failing stream wrote beyond its hard publication ceiling")
				}
			}
		})
	}
}

func TestPrivacyArchiveCipherRejectsCorruptionTruncationAndTrailingBytes(t *testing.T) {
	fixture := newPrivacyArchiveCipherFixture(t)
	plaintext := privacyArchiveTestBytes(150001)
	expected := privacyArchiveExpected(plaintext)
	binding := privacyArchiveTestBinding(t)
	ciphertext := fixture.encrypt(t, plaintext, binding, expected)
	tampered := bytes.Clone(ciphertext)
	tampered[len(tampered)/2] ^= 1
	for _, test := range []struct {
		name string
		data []byte
	}{
		{"empty", nil},
		{"truncated header", ciphertext[:1]},
		{"truncated payload", ciphertext[:len(ciphertext)/2]},
		{"missing final byte", ciphertext[:len(ciphertext)-1]},
		{"changed payload", tampered},
		{"one trailing byte", append(bytes.Clone(ciphertext), 0)},
		{"another complete object", append(bytes.Clone(ciphertext), ciphertext...)},
	} {
		t.Run(test.name, func(t *testing.T) {
			var discarded bytes.Buffer
			if err := fixture.cipher.decrypt(t.Context(), &discarded, bytes.NewReader(test.data), binding, expected); err == nil {
				t.Fatal("decrypt accepted an inexact or unauthenticated object")
			}
		})
	}
}

func TestPrivacyArchiveCipherPropagatesCancellationAndRedactsIOFailures(t *testing.T) {
	fixture := newPrivacyArchiveCipherFixture(t)
	plaintext := privacyArchiveTestBytes(150001)
	expected := privacyArchiveExpected(plaintext)
	binding := privacyArchiveTestBinding(t)
	ciphertext := fixture.encrypt(t, plaintext, binding, expected)
	const privateDetail = "private-export-source-and-object-reference"
	for _, decrypt := range []bool{false, true} {
		name := "encrypt"
		source := plaintext
		operation := fixture.cipher.encrypt
		if decrypt {
			name, source, operation = "decrypt", ciphertext, fixture.cipher.decrypt
		}
		t.Run(name, func(t *testing.T) {
			t.Run("source failure", func(t *testing.T) {
				reader := io.MultiReader(bytes.NewReader(source[:len(source)/2]), privacyArchiveErrorReader{errors.New(privateDetail)})
				var discarded bytes.Buffer
				privacyArchiveAssertRedactedFailure(t, operation(t.Context(), &discarded, reader, binding, expected), privateDetail)
			})
			t.Run("sink failure", func(t *testing.T) {
				sink := &privacyArchiveFailingWriter{remaining: 41, failure: errors.New(privateDetail)}
				privacyArchiveAssertRedactedFailure(t, operation(t.Context(), sink, bytes.NewReader(source), binding, expected), privateDetail)
			})
			t.Run("short write", func(t *testing.T) {
				var sink privacyArchiveShortWriter
				if err := operation(t.Context(), sink, bytes.NewReader(source), binding, expected); err == nil {
					t.Fatal("stream treated a short nil-error write as success")
				}
			})
			t.Run("already cancelled", func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				cancel()
				var discarded bytes.Buffer
				if err := operation(ctx, &discarded, bytes.NewReader(source), binding, expected); !errors.Is(err, context.Canceled) {
					t.Fatal("stream lost the cancellation category:", err)
				}
				if discarded.Len() != 0 {
					t.Fatal("already-cancelled stream wrote output")
				}
			})
			t.Run("cancel while reading", func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				reader := &privacyArchiveCancelReader{source: bytes.NewReader(source), cancel: cancel}
				var discarded bytes.Buffer
				if err := operation(ctx, &discarded, reader, binding, expected); !errors.Is(err, context.Canceled) {
					t.Fatal("active stream lost the cancellation category:", err)
				}
			})
		})
	}
}

type privacyArchiveCipherFixture struct {
	cipher   *privacyArchiveCipher
	service  *secretenvelope.Service
	provider *privacyArchiveCountingKeyProvider
}

func newPrivacyArchiveCipherFixture(t *testing.T) privacyArchiveCipherFixture {
	t.Helper()
	keys, err := keyring.New(map[string][]byte{
		"archive-key-v1": bytes.Repeat([]byte{51}, 32),
		"archive-key-v2": bytes.Repeat([]byte{52}, 32),
	})
	if err != nil {
		t.Fatal(err)
	}
	provider := &privacyArchiveCountingKeyProvider{provider: keys}
	service, err := secretenvelope.NewService(provider)
	if err != nil {
		t.Fatal(err)
	}
	cipher, err := newPrivacyArchiveCipher(service, map[uint32]string{7: "archive-key-v1", 8: "archive-key-v2"})
	if err != nil {
		t.Fatal(err)
	}
	return privacyArchiveCipherFixture{cipher: cipher, service: service, provider: provider}
}

func (f privacyArchiveCipherFixture) encrypt(t *testing.T, plaintext []byte, binding privacyArchiveCipherBinding, expected privacyArchivePlaintext) []byte {
	t.Helper()
	var encrypted bytes.Buffer
	if err := f.cipher.encrypt(t.Context(), &encrypted, bytes.NewReader(plaintext), binding, expected); err != nil {
		t.Fatal("encrypt fixture:", err)
	}
	return encrypted.Bytes()
}

func privacyArchiveTestBinding(t *testing.T) privacyArchiveCipherBinding {
	t.Helper()
	return privacyArchiveCipherBinding{Snapshot: privacyArchiveTestSnapshot(t, nil), KeyVersion: 7, MaximumBytes: 8 << 20}
}

func privacyArchiveTestSnapshot(t *testing.T, mutate func(*identity.PrivacyExportSnapshotSpecV1)) identity.PrivacyExportSnapshotV1 {
	t.Helper()
	key, err := identity.NewPrivacyExportEvidenceKey(1, [32]byte{49})
	if err != nil {
		t.Fatal(err)
	}
	const id = "AQEBAQEBAQEBAQEBAQEBAQ"
	spec := identity.PrivacyExportSnapshotSpecV1{
		ExportID: id, TenantID: id, SubjectID: id, CommandID: id,
		IdentityVersion: 2, PrivacyEpoch: 3, LifecycleSequence: 4, RequestedAtMicroseconds: 1,
	}
	for _, contributor := range identity.PrivacyExportContributorsV1() {
		spec.Cuts = append(spec.Cuts, identity.PrivacyExportContributorCutV1{
			ContributorID: contributor, ProjectionID: identity.PrivacyExportSubjectJournalV1, CheckpointPosition: 1,
		})
	}
	if mutate != nil {
		mutate(&spec)
	}
	snapshot, err := key.SealSnapshotV1(spec)
	if err != nil {
		t.Fatal(err)
	}
	return snapshot
}

func privacyArchiveExpected(plaintext []byte) privacyArchivePlaintext {
	return privacyArchivePlaintext{Bytes: uint64(len(plaintext)), Digest: sha256.Sum256(plaintext)}
}

func privacyArchiveTestBytes(size int) []byte {
	plaintext := make([]byte, size)
	for i := range plaintext {
		plaintext[i] = byte(i*31 + i/251)
	}
	return plaintext
}

type privacyArchiveCountingKeyProvider struct {
	provider  secretenvelope.KeyProvider
	wraps     int
	resolveTo string
}

func (p *privacyArchiveCountingKeyProvider) GenerateDataKey(ctx context.Context, reference string, binding secretenvelope.Context) (secretenvelope.DataKey, error) {
	p.wraps++
	if p.resolveTo != "" {
		reference = p.resolveTo
	}
	return p.provider.GenerateDataKey(ctx, reference, binding)
}

func (p *privacyArchiveCountingKeyProvider) DecryptDataKey(ctx context.Context, reference string, ciphertext []byte, binding secretenvelope.Context) ([]byte, error) {
	return p.provider.DecryptDataKey(ctx, reference, ciphertext, binding)
}

type privacyArchiveErrorReader struct{ failure error }

func (r privacyArchiveErrorReader) Read([]byte) (int, error) { return 0, r.failure }

type privacyArchiveCallerReader struct {
	io.Reader
	closed bool
}

func (r *privacyArchiveCallerReader) Close() error {
	r.closed = true
	return nil
}

type privacyArchiveCallerWriter struct {
	bytes.Buffer
	closed bool
}

func (w *privacyArchiveCallerWriter) Close() error {
	w.closed = true
	return nil
}

type privacyArchiveFailingWriter struct {
	remaining int
	failure   error
}

func (w *privacyArchiveFailingWriter) Write(p []byte) (int, error) {
	written := min(w.remaining, len(p))
	w.remaining -= written
	if written < len(p) {
		return written, w.failure
	}
	return written, nil
}

type privacyArchiveShortWriter struct{}

func (privacyArchiveShortWriter) Write(p []byte) (int, error) { return len(p) / 2, nil }

type privacyArchiveCancelReader struct {
	source io.Reader
	cancel context.CancelFunc
}

func (r *privacyArchiveCancelReader) Read(p []byte) (int, error) {
	n, err := r.source.Read(p)
	r.cancel()
	return n, err
}

func privacyArchiveAssertRedactedFailure(t *testing.T, err error, privateDetail string) {
	t.Helper()
	if err == nil {
		t.Fatal("I/O failure was reported as success")
	}
	if strings.Contains(err.Error(), privateDetail) {
		t.Fatal("stream error disclosed private source or object details")
	}
}
