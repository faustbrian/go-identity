package postgres

import (
	"context"
	"fmt"
	"io"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

// PrivacyDownloadAdmission carries the original authenticated subject. Only
// download carries the exact verified original grant ID and signed lifetime.
// It contains no cookie or capability bytes and conveys no authority itself.
type PrivacyDownloadAdmission struct {
	TenantID      identity.TenantID
	UserID        identity.UserID
	GrantID       string
	GrantLifetime time.Duration
}

// PrivacyDownloadAdmit is a trusted synchronous policy callback. The native
// owner invokes it within its deadline and outside locked Work. Any callback
// error prevents the protected effect and is returned to the trusted caller.
type PrivacyDownloadAdmit func(context.Context, PrivacyDownloadAdmission) error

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
	return g.downloadCurrentPrepared(ctx, req, stager, nil)
}

// DownloadCurrentPreparedAdmitted requires admission after verifying the exact
// original grant, but before opening storage, staging or protected spending.
// A refusal transfers no reader or metadata and leaves the grant unused.
func (g *PrivacyDownloader) DownloadCurrentPreparedAdmitted(ctx context.Context, req PrivacyDownloadCurrentRequest, stager PrivacyDownloadStager, admit PrivacyDownloadAdmit) (PrivacyDownloadPreparedResult, error) {
	if admit == nil {
		return PrivacyDownloadPreparedResult{}, session.ErrInvalidInput
	}
	return g.downloadCurrentPrepared(ctx, req, stager, admit)
}

func (g *PrivacyDownloader) downloadCurrentPrepared(ctx context.Context, req PrivacyDownloadCurrentRequest, stager PrivacyDownloadStager, admit PrivacyDownloadAdmit) (PrivacyDownloadPreparedResult, error) {
	if nilIssueDependency(stager) {
		return PrivacyDownloadPreparedResult{}, session.ErrInvalidInput
	}
	out, err := g.download(ctx, req.downloadRequest(), privacyDownloadResolveCurrent, stager, admit)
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
