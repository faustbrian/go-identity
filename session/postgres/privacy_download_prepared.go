package postgres

import (
	"context"
	"fmt"
	"io"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

// PrivacyDownloadStager is a trusted server decryptor. It borrows ciphertext
// synchronously and must authenticate the complete portable plaintext against
// the binding before returning a reader. Never retain or close the source.
// Transfer any returned reader to the downloader, including on error. The
// returned reader must not depend on the preparation context after staging.
type PrivacyDownloadStager interface {
	StagePrivacyDownload(context.Context, kernel.PrivacyDownloadPlaintextBinding, io.Reader) (io.ReadCloser, error)
}

// PrivacyDownloadPreparedResult releases the verified plaintext body only
// after acknowledged one-use spending and the protected audit. The caller
// owns Body.Close. ByteLength and SHA256 describe the complete plaintext.
type PrivacyDownloadPreparedResult struct {
	Receipt    identity.CommandResult
	Body       io.ReadCloser
	ByteLength uint64
	SHA256     [32]byte
}

func (PrivacyDownloadPreparedResult) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("postgres.PrivacyDownloadPreparedResult(redacted)"))
}

func (PrivacyDownloadPreparedResult) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// DownloadCurrentPrepared stages a trusted portable body before the existing
// protected use transaction. Failed staging leaves the proof unused; a
// denied or uncertain use never releases the body or plaintext metadata.
func (g *PrivacyDownloader) DownloadCurrentPrepared(ctx context.Context, req PrivacyDownloadCurrentRequest, stager PrivacyDownloadStager) (PrivacyDownloadPreparedResult, error) {
	if nilIssueDependency(stager) {
		return PrivacyDownloadPreparedResult{}, session.ErrInvalidInput
	}
	out, err := g.download(ctx, req.downloadRequest(), privacyDownloadResolveCurrent, stager)
	result := PrivacyDownloadPreparedResult{Receipt: out.receipt}
	if err != nil {
		return result, err
	}
	result.Body, result.ByteLength = out.body, out.byteLength
	result.SHA256 = out.plaintext.Manifest.Record().ArchiveDigest
	return result, nil
}

func (req PrivacyDownloadCurrentRequest) downloadRequest() PrivacyDownloadRequest {
	return PrivacyDownloadRequest{Source: req.Source, Origin: req.Origin, ExportID: req.ExportID, Proof: req.Proof}
}

type privacyDownloadOutcome struct {
	receipt    identity.CommandResult
	body       io.ReadCloser
	byteLength uint64
	plaintext  kernel.PrivacyDownloadPlaintextBinding
}

func (out privacyDownloadOutcome) ciphertextResult() PrivacyDownloadResult {
	return PrivacyDownloadResult{Receipt: out.receipt, Ciphertext: out.body, ByteLength: out.byteLength, plaintext: out.plaintext}
}

type privacyDownloadBorrowedCiphertext struct{ reader io.Reader }

func (c privacyDownloadBorrowedCiphertext) Read(dst []byte) (int, error) {
	n, err := c.reader.Read(dst)
	return n, redactPrivacyDownloadStreamError(err)
}

func closePrivacyDownloadStream(stream io.Closer) (err error) {
	if nilIssueDependency(stream) {
		return nil
	}
	defer func() {
		if recover() != nil {
			err = session.ErrUnavailable
		}
	}()
	return stream.Close()
}
