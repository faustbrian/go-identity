//go:build integration

package passwordintegration_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"testing"
	"time"

	capability "github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	reference "github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	database "github.com/faustbrian/go-postgres"
)

type nativePrivacyDownloadAfterOpenStorage struct {
	storage   sessionpg.PrivacyDownloadStorage
	afterOpen func() error
}

func (s nativePrivacyDownloadAfterOpenStorage) OpenPrivacyDownloadArchive(ctx context.Context, archive kernel.PrivacyDownloadArchive) (io.ReadCloser, error) {
	reader, err := s.storage.OpenPrivacyDownloadArchive(ctx, archive)
	if err != nil {
		return nil, err
	}
	if err := s.afterOpen(); err != nil {
		_ = reader.Close()
		return nil, err
	}
	return reader, nil
}

// This composes the real native download owner with Reference's private local
// ciphertext reader. Fixture file installation is test setup, not an assertion
// that the production archive renderer or storage writer produced this object.
func proveNativePrivacyDownloadConsumption(t *testing.T, ctx context.Context, pool *database.Pool, issuer *sessionpg.PrivacyDownloadIssuer, statusOwner *sessionpg.PrivacyExportStatusReader, issuedConfig sessionpg.PrivacyDownloadIssuerConfig, issueRequest sessionpg.PrivacyDownloadIssueRequest, issue func() sessionpg.PrivacyDownloadIssueResult, manifest identity.PrivacyExportSealedManifestV1, ciphertext nativePrivacyDownloadCiphertext, cookieWire, csrfWire string) {
	t.Helper()
	if _, err := identity.ParseCommandID(string(ciphertext.objectID)); err != nil || len(ciphertext.bytes) == 0 {
		t.Fatal("download consumption requires the original reserved object's encrypted bytes", err)
	}
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal("protect task-owned archive fixture root", err)
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		t.Fatal("open task-owned archive fixture root", err)
	}
	t.Cleanup(func() {
		if err := root.Close(); err != nil {
			t.Error("close task-owned archive fixture root", err)
		}
	})
	writeFixture := func(t *testing.T, content []byte) {
		t.Helper()
		file, err := root.OpenFile("object-"+string(ciphertext.objectID), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			t.Fatal("open original ciphertext fixture file", err)
		}
		count, writeErr := file.Write(content)
		syncErr := file.Sync()
		closeErr := file.Close()
		if writeErr != nil || count != len(content) || syncErr != nil || closeErr != nil {
			t.Fatal("install exact ciphertext fixture bytes", writeErr, syncErr, closeErr)
		}
	}
	writeFixture(t, ciphertext.bytes)
	storage, err := reference.NewLocalPrivacyDownloadStorage(root)
	if err != nil {
		t.Fatal("compose Reference's actual private ciphertext reader", err)
	}
	config := sessionpg.PrivacyDownloaderConfig{
		Coordinator: issuedConfig.Coordinator, Source: issuedConfig.Source, Authorization: issuedConfig.Authorization,
		PolicyID: issuedConfig.PolicyID, PolicyVersion: issuedConfig.PolicyVersion, AuditRetentionVersion: issuedConfig.AuditRetentionVersion,
		Origin: issuedConfig.Origin, Audience: issuedConfig.Audience, Issuer: issuedConfig.Issuer,
		EvidenceKeys: issuedConfig.EvidenceKeys, Capabilities: issuedConfig.Capabilities, Storage: storage,
	}
	downloader, err := sessionpg.NewPrivacyDownloader(pool, config)
	if err != nil {
		t.Fatal("compose actual native privacy downloader", err)
	}
	request := func(issued sessionpg.PrivacyDownloadIssueResult) sessionpg.PrivacyDownloadRequest {
		return sessionpg.PrivacyDownloadRequest{
			Source: issueRequest.Source, Origin: issueRequest.Origin, ExportID: issueRequest.ExportID,
			PublicationGeneration: issueRequest.PublicationGeneration, Proof: issued.Proof,
		}
	}
	assertDenied := func(t *testing.T, result sessionpg.PrivacyDownloadResult, err error) {
		t.Helper()
		if result.Ciphertext != nil {
			_ = result.Ciphertext.Close()
			t.Fatal("denied or uncertain download released a ciphertext reader")
		}
		if _, ok := result.PlaintextBinding(); ok {
			t.Fatal("denied or uncertain download released decryption metadata")
		}
		if err == nil || result.ByteLength != 0 || result.Receipt.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal("denied or uncertain download reported bytes or committed success", err, result.Receipt.Outcome)
		}
	}
	assertUse := func(t *testing.T, issued sessionpg.PrivacyDownloadIssueResult, wantState string, wantUses int, consumption identity.CommandID) {
		t.Helper()
		var state string
		var uses int
		var command *string
		if err := pool.Raw().QueryRow(ctx, `SELECT state,uses,command_id FROM public.capability_identity_one_use
WHERE tenant_id=$1 AND purpose=$2 AND origin_command_id=$3`, string(issueRequest.Source.TenantID), nativePrivacyDownloadPurpose,
			string(issued.Receipt.Binding.CommandID)).Scan(&state, &uses, &command); err != nil {
			t.Fatal("read original issued proof's primary use state", err)
		}
		if state != wantState || uses != wantUses || (consumption == "" && command != nil) ||
			(consumption != "" && (command == nil || *command != string(consumption))) {
			t.Fatal("download changed the original grant's expected use or command binding", state, uses)
		}
		if consumption == "" {
			return
		}
		commandBytes, err := base64.RawURLEncoding.Strict().DecodeString(string(consumption))
		if err != nil {
			t.Fatal("decode actual consumption command", err)
		}
		var audits int
		if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM audit.identity_command_bindings
WHERE tenant_id=$1 AND command_id=$2`, string(issueRequest.Source.TenantID), commandBytes).Scan(&audits); err != nil || audits != 1 {
			t.Fatal("native consumption did not commit exactly one protected audit", audits, err)
		}
	}
	assertDownload := func(t *testing.T, issued sessionpg.PrivacyDownloadIssueResult) sessionpg.PrivacyDownloadResult {
		t.Helper()
		result, err := downloader.Download(ctx, request(issued))
		if err != nil || result.Ciphertext == nil || result.ByteLength != uint64(len(ciphertext.bytes)) ||
			result.Receipt.Outcome != identity.CommitOutcomeCommitted || result.Receipt.Feature == nil ||
			result.Receipt.Feature.Operation != kernel.PrivacyExportDownloadOperation() ||
			result.Receipt.Feature.BeforeVersion != issueRequest.PublicationGeneration || result.Receipt.Feature.AfterVersion != issueRequest.PublicationGeneration {
			if result.Ciphertext != nil {
				_ = result.Ciphertext.Close()
			}
			t.Fatal("actual native download did not acknowledge the exact bounded ciphertext", err, result.Receipt.Outcome)
		}
		content, readErr := io.ReadAll(io.LimitReader(result.Ciphertext, int64(len(ciphertext.bytes))+1))
		var trailing [1]byte
		count, trailingErr := result.Ciphertext.Read(trailing[:])
		closeErr := result.Ciphertext.Close()
		if readErr != nil || !bytes.Equal(content, ciphertext.bytes) || count != 0 || trailingErr != io.EOF || closeErr != nil {
			t.Fatal("real Reference reader did not return only the exact original encrypted bytes", readErr, trailingErr, closeErr)
		}
		assertUse(t, issued, "finalized", 1, result.Receipt.Binding.CommandID)
		return result
	}

	t.Run("actual ciphertext is released once with its primary spend and audit", func(t *testing.T) {
		issued := issue()
		assertUse(t, issued, "issued", 0, "")
		first := assertDownload(t, issued)
		replay, err := downloader.Download(ctx, request(issued))
		assertDenied(t, replay, err)
		assertUse(t, issued, "finalized", 1, first.Receipt.Binding.CommandID)
	})
	t.Run("native current publication selects the generation and returns committed decryption metadata", func(t *testing.T) {
		issued := issue()
		current := sessionpg.PrivacyDownloadCurrentRequest{Source: issueRequest.Source, Origin: issueRequest.Origin, ExportID: issueRequest.ExportID, Proof: issued.Proof}
		result, err := downloader.DownloadCurrent(ctx, current)
		if err != nil || result.Ciphertext == nil || result.Receipt.Outcome != identity.CommitOutcomeCommitted || result.Receipt.Feature == nil ||
			result.Receipt.Feature.AfterVersion != issueRequest.PublicationGeneration {
			if result.Ciphertext != nil {
				_ = result.Ciphertext.Close()
			}
			t.Fatal("the native current-publication profile did not commit the original generation", err)
		}
		defer result.Ciphertext.Close()
		material, ok := result.PlaintextBinding()
		if !ok || material.Manifest.Record().Digest != manifest.Record().Digest || material.Snapshot.Record().Digest != manifest.Record().SnapshotDigest ||
			material.MaximumBytes < uint64(len(ciphertext.bytes)) {
			t.Fatal("the acknowledged native result lost the original authenticated decryption inputs")
		}
		contents, err := io.ReadAll(io.LimitReader(result.Ciphertext, int64(len(ciphertext.bytes))+1))
		if err != nil || !bytes.Equal(contents, ciphertext.bytes) {
			t.Fatal("current native selection changed the original stream bytes", err)
		}
		assertUse(t, issued, "finalized", 1, result.Receipt.Binding.CommandID)
		replay, err := downloader.Download(ctx, request(issued))
		assertDenied(t, replay, err)
		assertUse(t, issued, "finalized", 1, result.Receipt.Binding.CommandID)
	})
	t.Run("same-length corruption fails before spend and original bytes remain usable", func(t *testing.T) {
		issued := issue()
		corrupt := bytes.Clone(ciphertext.bytes)
		corrupt[len(corrupt)/2] ^= 1
		writeFixture(t, corrupt)
		t.Cleanup(func() { writeFixture(t, ciphertext.bytes) })
		denied, err := downloader.Download(ctx, request(issued))
		assertDenied(t, denied, err)
		assertUse(t, issued, "issued", 0, "")
		writeFixture(t, ciphertext.bytes)
		assertDownload(t, issued)
	})
	wrongToken, err := session.NewToken(32)
	if err != nil {
		t.Fatal("foreign cookie fixture entropy", err)
	}
	wrongCookie, err := session.NewCredential(session.CredentialCookie, wrongToken)
	if err != nil {
		t.Fatal("construct foreign cookie fixture", err)
	}
	for _, variant := range []struct {
		name   string
		change func(*sessionpg.PrivacyDownloadRequest)
	}{
		{name: "missing original origin", change: func(r *sessionpg.PrivacyDownloadRequest) { r.Origin = "" }},
		{name: "foreign original origin", change: func(r *sessionpg.PrivacyDownloadRequest) { r.Origin = "https://another.example.test" }},
		{name: "missing original cookie", change: func(r *sessionpg.PrivacyDownloadRequest) { r.Source.Credential = session.Credential{} }},
		{name: "foreign cookie", change: func(r *sessionpg.PrivacyDownloadRequest) { r.Source.Credential = wrongCookie }},
		{name: "missing original proof", change: func(r *sessionpg.PrivacyDownloadRequest) { r.Proof = capability.Proof{} }},
		{name: "wrong publication generation", change: func(r *sessionpg.PrivacyDownloadRequest) { r.PublicationGeneration++ }},
	} {
		t.Run(variant.name, func(t *testing.T) {
			issued := issue()
			bad := request(issued)
			variant.change(&bad)
			denied, err := downloader.Download(ctx, bad)
			assertDenied(t, denied, err)
			assertUse(t, issued, "issued", 0, "")
			assertDownload(t, issued)
		})
	}
	t.Run("changed ciphertext receipt after actual open denies release", func(t *testing.T) {
		issued := issue()
		originalDigest := sha256.Sum256(ciphertext.bytes)
		changedDigest := sha256.Sum256([]byte("native-after-open-receipt-race-fixture"))
		updateDigest := func(digest [32]byte) error {
			tag, err := pool.Raw().Exec(ctx, `UPDATE identity.privacy_export_objects SET ciphertext_digest=$5
WHERE tenant_id=$1 AND user_id=$2 AND export_id=$3 AND object_id=$4 AND status='published'`,
				string(issueRequest.Source.TenantID), string(issued.Receipt.Binding.UserID), string(issueRequest.ExportID),
				string(ciphertext.objectID), digest[:])
			if err != nil {
				return err
			}
			if tag.RowsAffected() != 1 {
				return errors.New("exact published ciphertext fixture was not changed")
			}
			return nil
		}
		t.Cleanup(func() {
			if err := updateDigest(originalDigest); err != nil {
				t.Error("restore exact ciphertext receipt after race fixture", err)
			}
		})
		opened := false
		racingConfig := config
		racingConfig.Storage = nativePrivacyDownloadAfterOpenStorage{storage: storage, afterOpen: func() error {
			opened = true
			return updateDigest(changedDigest)
		}}
		racing, err := sessionpg.NewPrivacyDownloader(pool, racingConfig)
		if err != nil {
			t.Fatal("compose actual ciphertext observation race", err)
		}
		denied, err := racing.Download(ctx, request(issued))
		assertDenied(t, denied, err)
		if !opened {
			t.Fatal("race fixture did not open and verify the actual ciphertext first")
		}
		var uses int
		if err := pool.Raw().QueryRow(ctx, `SELECT uses FROM public.capability_identity_one_use
WHERE tenant_id=$1 AND purpose=$2 AND origin_command_id=$3`, string(issueRequest.Source.TenantID), nativePrivacyDownloadPurpose,
			string(issued.Receipt.Binding.CommandID)).Scan(&uses); err != nil || uses != 0 {
			t.Fatal("changed post-open ciphertext receipt spent the original proof", uses, err)
		}
	})
	t.Run("lost committed spend acknowledgement releases no output", func(t *testing.T) {
		issued := issue()
		fault := &reauthenticationCommitFault{marker: []byte("UPDATE public.capability_identity_one_use SET uses=uses+1")}
		faultPool, err := database.Connect(ctx, database.Config{DSN: pool.Raw().Config().ConnConfig.ConnString(), MaxConns: 2, Configure: func(config *database.PoolConfig) error {
			config.ConnConfig.DialFunc = fault.dial
			return nil
		}})
		if err != nil {
			t.Fatal("connect actual consumption acknowledgement fault", err)
		}
		if err := kernel.ResolveIssuancePrivacy(ctx, faultPool); err != nil {
			t.Fatal("resolve issuance privacy", err)
		}
		t.Cleanup(func() {
			cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
			defer stop()
			if err := faultPool.Close(cleanup); err != nil {
				t.Error("close consumption acknowledgement fault pool", err)
			}
		})
		faulted, err := sessionpg.NewPrivacyDownloader(faultPool, config)
		if err != nil {
			t.Fatal("compose faulted actual native downloader", err)
		}
		lost, err := faulted.Download(ctx, request(issued))
		assertDenied(t, lost, err)
		var uncertain identity.UnknownCommitError
		if !fault.hit.Load() || !errors.As(err, &uncertain) || lost.Receipt.Outcome != identity.CommitOutcomeUnknown ||
			uncertain.CommandID == "" || lost.Receipt.Binding.CommandID != uncertain.CommandID {
			t.Fatal("lost successful spend acknowledgement was not reported as the exact unknown command", err, lost.Receipt.Outcome)
		}
		assertUse(t, issued, "finalized", 1, uncertain.CommandID)
		retry, err := downloader.Download(ctx, request(issued))
		assertDenied(t, retry, err)
		assertUse(t, issued, "finalized", 1, uncertain.CommandID)
	})
	proveNativePrivacyDownloadPreparedAdmission(t, ctx, pool, config, issueRequest, issue, manifest, ciphertext)
	provePreparedNativePrivacyDownload(t, ctx, pool, config, issueRequest, issue, manifest, ciphertext)
	t.Run("browser ready export issues and delivers exact portable JSON once", func(t *testing.T) {
		portable, err := reference.NewPortablePrivacyDownloader(downloader, root, ciphertext.keys, ciphertext.references)
		if err != nil {
			t.Fatal("compose portable browser download", err)
		}
		proveNativePrivacyDownloadHTTP(t, ctx, pool, issuer, statusOwner, issueRequest, portable, issuedConfig.Audience, cookieWire, csrfWire, ciphertext.plaintext, manifest.Record().ArchiveDigest, nil)
	})
	t.Run("Reference commits a verified portable JSON response, not ciphertext", func(t *testing.T) {
		issued := issue()
		req := sessionpg.PrivacyDownloadCurrentRequest{Source: issueRequest.Source, Origin: issueRequest.Origin, ExportID: issueRequest.ExportID, Proof: issued.Proof}
		wrong, err := reference.NewPortablePrivacyDownloader(downloader, root, ciphertext.keys, map[uint32]string{1: "wrong-retained-archive-key"})
		if err != nil {
			t.Fatal("configure nonmatching retained key fixture", err)
		}
		assertNoPortableBody := func(result reference.PortablePrivacyDownloadResult, err error) {
			t.Helper()
			if result.Body != nil {
				_ = result.Body.Close()
				t.Fatal("unavailable portable export released a body")
			}
			if err == nil || result.ByteLength != 0 || result.SHA256 != ([32]byte{}) {
				t.Fatal("unavailable portable export released digest or size", err)
			}
		}
		bad, err := wrong.Download(ctx, req)
		assertNoPortableBody(bad, err)
		assertUse(t, issued, "issued", 0, "")

		portable, err := reference.NewPortablePrivacyDownloader(downloader, root, ciphertext.keys, ciphertext.references)
		if err != nil {
			t.Fatal("compose actual native portable download and retained keys", err)
		}
		result, err := portable.Download(ctx, req)
		if err != nil || result.Body == nil {
			t.Fatal("obtain acknowledged portable plaintext", err)
		}
		defer result.Body.Close()
		got, readErr := io.ReadAll(io.LimitReader(result.Body, int64(len(ciphertext.plaintext))+1))
		if readErr != nil || !bytes.Equal(got, ciphertext.plaintext) || bytes.Equal(got, ciphertext.bytes) ||
			result.ByteLength != uint64(len(got)) || result.SHA256 != sha256.Sum256(got) || result.SHA256 != manifest.Record().ArchiveDigest {
			t.Fatal("Reference did not release the original renderer bytes and whole-document digest", readErr)
		}
		var consumption identity.CommandID
		if err := pool.Raw().QueryRow(ctx, `SELECT command_id FROM public.capability_identity_one_use
WHERE tenant_id=$1 AND purpose=$2 AND origin_command_id=$3`, string(issueRequest.Source.TenantID), nativePrivacyDownloadPurpose,
			string(issued.Receipt.Binding.CommandID)).Scan(&consumption); err != nil || consumption == "" {
			t.Fatal("read original committed portable spend", err)
		}
		assertUse(t, issued, "finalized", 1, consumption)
		replayed, err := portable.Download(ctx, req)
		assertNoPortableBody(replayed, err)
		assertUse(t, issued, "finalized", 1, consumption)
	})
}
