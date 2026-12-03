package reference

import (
	"context"
	"fmt"
	"io"
	"os"

	kernel "github.com/faustbrian/go-identity/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

// PortablePrivacyDownloadResult describes a verified identity-portable-json-v1
// document. Body reads plaintext only and the caller owns its close. SHA256
// and ByteLength describe the complete document, not the encrypted object.
type PortablePrivacyDownloadResult struct {
	Body       io.ReadCloser
	ByteLength uint64
	SHA256     [32]byte
}

func (PortablePrivacyDownloadResult) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, "reference.PortablePrivacyDownloadResult(redacted)")
}

func (PortablePrivacyDownloadResult) MarshalJSON() ([]byte, error) {
	return nil, errPrivacyArchiveCipher
}

// PortablePrivacyDownloader composes an opted-in native downloader and local
// encrypted response staging. It owns no sessions, grants or audit state.
type PortablePrivacyDownloader struct {
	native *sessionpg.PrivacyDownloader
	root   *os.Root
	cipher *privacyArchiveCipher
}

// NewPortablePrivacyDownloader borrows a private staging root and configured
// envelope service. Key references must identify immutable retained wrapping
// keys. It does not activate a route or own the root's lifetime.
func NewPortablePrivacyDownloader(native *sessionpg.PrivacyDownloader, root *os.Root, service *envelope.Service, references map[uint32]string) (*PortablePrivacyDownloader, error) {
	if native == nil || root == nil {
		return nil, errPrivacyArchiveCipher
	}
	info, err := root.Stat(".")
	if err != nil || !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return nil, errPrivacyArchiveCipher
	}
	cipher, err := newPrivacyArchiveCipher(service, references)
	if err != nil {
		return nil, err
	}
	return &PortablePrivacyDownloader{native: native, root: root, cipher: cipher}, nil
}

// Download verifies and stages the portable document before spending its
// grant. Only an acknowledged native success returns a body; the caller must
// keep the context alive through transfer and close the returned body.
func (d *PortablePrivacyDownloader) Download(ctx context.Context, req sessionpg.PrivacyDownloadCurrentRequest) (PortablePrivacyDownloadResult, error) {
	if d == nil || d.native == nil || ctx == nil {
		return PortablePrivacyDownloadResult{}, errPrivacyArchiveCipher
	}
	stager := portablePrivacyDownloadStager{responseCtx: ctx, root: d.root, cipher: d.cipher}
	result, err := d.native.DownloadCurrentPrepared(ctx, req, stager)
	if err != nil {
		return PortablePrivacyDownloadResult{}, err
	}
	return PortablePrivacyDownloadResult{Body: result.Body, ByteLength: result.ByteLength, SHA256: result.SHA256}, nil
}

type portablePrivacyDownloadStager struct {
	responseCtx context.Context
	root        *os.Root
	cipher      *privacyArchiveCipher
}

func (s portablePrivacyDownloadStager) StagePrivacyDownload(prepareCtx context.Context, material kernel.PrivacyDownloadPlaintextBinding, ciphertext io.Reader) (io.ReadCloser, error) {
	result, err := servePortablePrivacyDownloadForResponse(prepareCtx, s.responseCtx, s.root, s.cipher, io.NopCloser(ciphertext), material)
	return result.Body, err
}

// servePortablePrivacyDownload authenticates exact retained inputs and
// stages the original portable artifact. A native download caller must still
// enforce current session, publication and single-use commit before exposing
// this body. This crypto/storage boundary grants none of those authorities.
func servePortablePrivacyDownload(ctx context.Context, root *os.Root, cipher *privacyArchiveCipher, ciphertext io.ReadCloser, material kernel.PrivacyDownloadPlaintextBinding) (PortablePrivacyDownloadResult, error) {
	return servePortablePrivacyDownloadForResponse(ctx, ctx, root, cipher, ciphertext, material)
}

func servePortablePrivacyDownloadForResponse(prepareCtx, responseCtx context.Context, root *os.Root, cipher *privacyArchiveCipher, ciphertext io.ReadCloser, material kernel.PrivacyDownloadPlaintextBinding) (PortablePrivacyDownloadResult, error) {
	var zero PortablePrivacyDownloadResult
	manifest := material.Manifest.Record()
	if !material.Manifest.Valid() || !material.Snapshot.Valid() || material.Snapshot.Record().Digest != manifest.SnapshotDigest ||
		manifest.EncryptionEnvelopeVersion != 1 || manifest.EncryptionKeyVersion == 0 {
		if ciphertext != nil {
			_ = ciphertext.Close()
		}
		if prepareCtx != nil && prepareCtx.Err() != nil {
			return zero, prepareCtx.Err()
		}
		if responseCtx != nil && responseCtx.Err() != nil {
			return zero, responseCtx.Err()
		}
		return zero, errPrivacyArchiveCipher
	}
	binding := privacyArchiveCipherBinding{Snapshot: material.Snapshot, KeyVersion: manifest.EncryptionKeyVersion, MaximumBytes: material.MaximumBytes}
	expected := privacyArchivePlaintext{Bytes: manifest.ArchiveByteLength, Digest: manifest.ArchiveDigest}
	body, err := stageVerifiedPrivacyDownloadForResponse(prepareCtx, responseCtx, root, cipher, ciphertext, binding, expected)
	if err != nil {
		return zero, err
	}
	return PortablePrivacyDownloadResult{Body: body, ByteLength: expected.Bytes, SHA256: expected.Digest}, nil
}
