//go:build integration

package passwordintegration_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"reflect"
	"testing"
	"time"

	capability "github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	database "github.com/faustbrian/go-postgres"
)

type nativePrivacyDownloadStageFunc func(context.Context, kernel.PrivacyDownloadPlaintextBinding, io.Reader) (io.ReadCloser, error)

func (f nativePrivacyDownloadStageFunc) StagePrivacyDownload(ctx context.Context, binding kernel.PrivacyDownloadPlaintextBinding, ciphertext io.Reader) (io.ReadCloser, error) {
	return f(ctx, binding, ciphertext)
}

type nativePrivacyPreparedBody struct {
	reader *bytes.Reader
	closed bool
}

func (b *nativePrivacyPreparedBody) Read(dst []byte) (int, error) {
	if b.closed {
		return 0, errors.New("prepared fixture body is closed")
	}
	return b.reader.Read(dst)
}

func (b *nativePrivacyPreparedBody) Close() error {
	b.closed = true
	return nil
}

type nativePrivacyPreparedSource struct {
	io.ReadCloser
	closed   bool
	closeErr error
}

func (s *nativePrivacyPreparedSource) Close() error {
	s.closed = true
	return errors.Join(s.ReadCloser.Close(), s.closeErr)
}

type nativePrivacyPreparedStorage struct {
	storage  sessionpg.PrivacyDownloadStorage
	opened   *nativePrivacyPreparedSource
	closeErr error
}

func (s *nativePrivacyPreparedStorage) OpenPrivacyDownloadArchive(ctx context.Context, archive kernel.PrivacyDownloadArchive) (io.ReadCloser, error) {
	reader, err := s.storage.OpenPrivacyDownloadArchive(ctx, archive)
	if err != nil {
		return nil, err
	}
	s.opened = &nativePrivacyPreparedSource{ReadCloser: reader, closeErr: s.closeErr}
	return s.opened, nil
}

// This proves native staging and output ownership, not archive cryptography.
// Reference's renderer has separate real decryption and manifest-verification
// coverage; the synthetic body here deliberately need not hash to the manifest.
func provePreparedNativePrivacyDownload(t *testing.T, ctx context.Context, pool *database.Pool, config sessionpg.PrivacyDownloaderConfig, issueRequest sessionpg.PrivacyDownloadIssueRequest, issue func() sessionpg.PrivacyDownloadIssueResult, manifest identity.PrivacyExportSealedManifestV1, ciphertext nativePrivacyDownloadCiphertext) {
	t.Helper()
	record := manifest.Record()
	if !manifest.Valid() || record.ArchiveByteLength == 0 || record.ArchiveByteLength > 1<<20 || len(ciphertext.bytes) == 0 {
		t.Fatal("prepared ownership proof requires the original small authenticated archive fixture")
	}
	bodyBytes := bytes.Repeat([]byte{0x5a}, int(record.ArchiveByteLength))
	newBody := func() *nativePrivacyPreparedBody {
		return &nativePrivacyPreparedBody{reader: bytes.NewReader(bodyBytes)}
	}
	request := func(issued sessionpg.PrivacyDownloadIssueResult) sessionpg.PrivacyDownloadCurrentRequest {
		return sessionpg.PrivacyDownloadCurrentRequest{
			Source: issueRequest.Source, Origin: issueRequest.Origin, ExportID: issueRequest.ExportID, Proof: issued.Proof,
		}
	}
	assertUse := func(t *testing.T, issued sessionpg.PrivacyDownloadIssueResult, wantState string, wantUses int, wantCommand identity.CommandID) {
		t.Helper()
		var state string
		var uses int
		var command *string
		if err := pool.Raw().QueryRow(ctx, `SELECT state,uses,command_id FROM public.capability_identity_one_use
WHERE tenant_id=$1 AND purpose=$2 AND origin_command_id=$3`, string(issueRequest.Source.TenantID), nativePrivacyDownloadPurpose,
			string(issued.Receipt.Binding.CommandID)).Scan(&state, &uses, &command); err != nil {
			t.Fatal("read prepared download's original primary grant", err)
		}
		if state != wantState || uses != wantUses || (wantCommand == "" && command != nil) ||
			(wantCommand != "" && (command == nil || *command != string(wantCommand))) {
			t.Fatal("prepared download changed the original grant's expected spend", state, uses)
		}
	}
	assertDenied := func(t *testing.T, result sessionpg.PrivacyDownloadPreparedResult, err error) {
		t.Helper()
		if result.Body != nil {
			_ = result.Body.Close()
			t.Fatal("failed or uncertain prepared download released an owned body")
		}
		if err == nil || result.ByteLength != 0 || result.SHA256 != ([32]byte{}) || result.Receipt.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal("failed or uncertain prepared download released plaintext metadata or success", err, result.Receipt.Outcome)
		}
	}
	newDownloader := func(t *testing.T, source *database.Pool, storage *nativePrivacyPreparedStorage) *sessionpg.PrivacyDownloader {
		t.Helper()
		selected := config
		selected.Storage = storage
		downloader, err := sessionpg.NewPrivacyDownloader(source, selected)
		if err != nil {
			t.Fatal("compose real native prepared downloader", err)
		}
		return downloader
	}
	stage := func(t *testing.T, issued sessionpg.PrivacyDownloadIssueResult, candidate *nativePrivacyPreparedBody, stageErr error, called *bool) nativePrivacyDownloadStageFunc {
		t.Helper()
		return func(stageCtx context.Context, binding kernel.PrivacyDownloadPlaintextBinding, source io.Reader) (io.ReadCloser, error) {
			*called = true
			if stageCtx == nil || stageCtx.Err() != nil || !reflect.DeepEqual(binding.Manifest.Record(), record) ||
				!binding.Snapshot.Valid() || binding.Snapshot.Record().Digest != record.SnapshotDigest ||
				binding.MaximumBytes < uint64(len(ciphertext.bytes)) {
				t.Fatal("synchronous stager did not receive the exact authenticated manifest and original bounded snapshot")
			}
			content, err := io.ReadAll(io.LimitReader(source, int64(len(ciphertext.bytes))+1))
			if err != nil || !bytes.Equal(content, ciphertext.bytes) {
				t.Fatal("synchronous stager did not receive the original ciphertext", err)
			}
			assertUse(t, issued, "issued", 0, "")
			if candidate == nil {
				return nil, stageErr
			}
			return candidate, stageErr
		}
	}
	assertSuccess := func(t *testing.T, issued sessionpg.PrivacyDownloadIssueResult) {
		t.Helper()
		storage := &nativePrivacyPreparedStorage{storage: config.Storage}
		downloader := newDownloader(t, pool, storage)
		candidate := newBody()
		called := false
		downloadCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		result, err := downloader.DownloadCurrentPrepared(downloadCtx, request(issued), stage(t, issued, candidate, nil, &called))
		cancel()
		if err != nil || !called || result.Body == nil || candidate.closed || result.ByteLength != record.ArchiveByteLength ||
			result.SHA256 != record.ArchiveDigest || result.Receipt.Outcome != identity.CommitOutcomeCommitted || result.Receipt.Feature == nil ||
			result.Receipt.Feature.Operation != kernel.PrivacyExportDownloadOperation() ||
			result.Receipt.Feature.BeforeVersion != issueRequest.PublicationGeneration || result.Receipt.Feature.AfterVersion != issueRequest.PublicationGeneration {
			if result.Body != nil {
				_ = result.Body.Close()
			}
			t.Fatal("acknowledged preparation did not transfer body ownership and exact manifest metadata", err, result.Receipt.Outcome)
		}
		defer result.Body.Close()
		if storage.opened == nil || !storage.opened.closed {
			t.Fatal("native preparation retained its borrowed ciphertext source after returning")
		}
		content, readErr := io.ReadAll(io.LimitReader(result.Body, int64(len(bodyBytes))+1))
		closeErr := result.Body.Close()
		if readErr != nil || !bytes.Equal(content, bodyBytes) || closeErr != nil || !candidate.closed {
			t.Fatal("prepared output did not survive native request cancellation until caller close", readErr, closeErr)
		}
		assertUse(t, issued, "finalized", 1, result.Receipt.Binding.CommandID)
		replayedStage := false
		replayed, err := downloader.DownloadCurrentPrepared(ctx, request(issued), nativePrivacyDownloadStageFunc(func(context.Context, kernel.PrivacyDownloadPlaintextBinding, io.Reader) (io.ReadCloser, error) {
			replayedStage = true
			return nil, errors.New("spent grant reached staging")
		}))
		assertDenied(t, replayed, err)
		if replayedStage {
			t.Fatal("spent original grant reached plaintext staging")
		}
		assertUse(t, issued, "finalized", 1, result.Receipt.Binding.CommandID)
	}

	t.Run("prepared body outlives native cancellation after acknowledged primary spend", func(t *testing.T) {
		assertSuccess(t, issue())
	})
	for _, returnsBody := range []bool{false, true} {
		name := "staging failure does not spend the original grant"
		if returnsBody {
			name = "staging failure closes its returned body without spending the original grant"
		}
		t.Run(name, func(t *testing.T) {
			issued := issue()
			storage := &nativePrivacyPreparedStorage{storage: config.Storage}
			downloader := newDownloader(t, pool, storage)
			var candidate *nativePrivacyPreparedBody
			if returnsBody {
				candidate = newBody()
			}
			called := false
			denied, err := downloader.DownloadCurrentPrepared(ctx, request(issued), stage(t, issued, candidate, errors.New("fixture staging failure"), &called))
			assertDenied(t, denied, err)
			if !called || storage.opened == nil || !storage.opened.closed || (candidate != nil && !candidate.closed) {
				t.Fatal("failed staging did not close the borrowed source and any returned candidate")
			}
			assertUse(t, issued, "issued", 0, "")
			assertSuccess(t, issued)
		})
	}
	t.Run("invalid proof never reaches the stager", func(t *testing.T) {
		issued := issue()
		storage := &nativePrivacyPreparedStorage{storage: config.Storage}
		downloader := newDownloader(t, pool, storage)
		bad := request(issued)
		bad.Proof = capability.Proof{}
		called := false
		denied, err := downloader.DownloadCurrentPrepared(ctx, bad, nativePrivacyDownloadStageFunc(func(context.Context, kernel.PrivacyDownloadPlaintextBinding, io.Reader) (io.ReadCloser, error) {
			called = true
			return nil, errors.New("invalid proof reached staging")
		}))
		assertDenied(t, denied, err)
		if called || storage.opened != nil {
			t.Fatal("invalid proof opened ciphertext or invoked plaintext staging")
		}
		assertUse(t, issued, "issued", 0, "")
		assertSuccess(t, issued)
	})
	t.Run("ciphertext close failure closes prepared output without spending", func(t *testing.T) {
		issued := issue()
		storage := &nativePrivacyPreparedStorage{storage: config.Storage, closeErr: errors.New("fixture source close failure")}
		downloader := newDownloader(t, pool, storage)
		candidate := newBody()
		called := false
		denied, err := downloader.DownloadCurrentPrepared(ctx, request(issued), stage(t, issued, candidate, nil, &called))
		assertDenied(t, denied, err)
		if !called || storage.opened == nil || !storage.opened.closed || !candidate.closed {
			t.Fatal("source close failure did not close its prepared candidate")
		}
		assertUse(t, issued, "issued", 0, "")
		assertSuccess(t, issued)
	})
	t.Run("lost committed acknowledgement closes candidate and releases no metadata", func(t *testing.T) {
		issued := issue()
		fault := &reauthenticationCommitFault{marker: []byte("UPDATE public.capability_identity_one_use SET uses=uses+1")}
		faultPool, err := database.Connect(ctx, database.Config{DSN: pool.Raw().Config().ConnConfig.ConnString(), MaxConns: 2, Configure: func(config *database.PoolConfig) error {
			config.ConnConfig.DialFunc = fault.dial
			return nil
		}})
		if err != nil {
			t.Fatal("connect actual prepared consumption acknowledgement fault", err)
		}
		if err := kernel.ResolveIssuancePrivacy(ctx, faultPool); err != nil {
			t.Fatal("resolve issuance privacy", err)
		}
		t.Cleanup(func() {
			cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
			defer stop()
			if err := faultPool.Close(cleanup); err != nil {
				t.Error("close prepared consumption acknowledgement fault pool", err)
			}
		})
		storage := &nativePrivacyPreparedStorage{storage: config.Storage}
		downloader := newDownloader(t, faultPool, storage)
		candidate := newBody()
		called := false
		lost, err := downloader.DownloadCurrentPrepared(ctx, request(issued), stage(t, issued, candidate, nil, &called))
		assertDenied(t, lost, err)
		var uncertain identity.UnknownCommitError
		if !called || !candidate.closed || storage.opened == nil || !storage.opened.closed || !fault.hit.Load() ||
			!errors.As(err, &uncertain) || lost.Receipt.Outcome != identity.CommitOutcomeUnknown ||
			uncertain.CommandID == "" || lost.Receipt.Binding.CommandID != uncertain.CommandID {
			t.Fatal("lost prepared acknowledgement did not close output and retain the exact unknown command", err, lost.Receipt.Outcome)
		}
		assertUse(t, issued, "finalized", 1, uncertain.CommandID)
	})
}
