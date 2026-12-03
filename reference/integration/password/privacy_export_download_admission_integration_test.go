//go:build integration

package passwordintegration_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"

	capability "github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	database "github.com/faustbrian/go-postgres"
)

func proveNativePrivacyDownloadIssueAdmission(t *testing.T, ctx context.Context, pool *database.Pool, owner *sessionpg.PrivacyDownloadIssuer, config sessionpg.PrivacyDownloadIssuerConfig, req sessionpg.PrivacyDownloadIssueRequest, issue func() sessionpg.PrivacyDownloadIssueResult) {
	t.Helper()
	assertDenied := func(t *testing.T, result sessionpg.PrivacyDownloadIssueResult, err error) {
		t.Helper()
		if err == nil || result.Proof != (capability.Proof{}) || !result.ExpiresAt.IsZero() || result.Receipt.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal("denied issuance admission released authority or committed a rotation", err, result.Receipt.Outcome)
		}
	}
	assertCurrent := func(t *testing.T, issued sessionpg.PrivacyDownloadIssueResult) {
		t.Helper()
		if _, origin, _, err := config.Capabilities.ValidateIssuedProof(ctx, pool, issued.Proof, nativePrivacyDownloadPurpose); err != nil || origin != issued.Receipt.Binding.CommandID {
			t.Fatal("refused issuance admission retired the original current grant", err)
		}
	}
	grantCounts := func(t *testing.T) [2]int {
		t.Helper()
		var counts [2]int
		if err := pool.Raw().QueryRow(ctx, `SELECT count(*),count(superseded_by_command_id)
FROM public.capability_identity_one_use WHERE tenant_id=$1 AND purpose=$2`, string(req.Source.TenantID), nativePrivacyDownloadPurpose).Scan(&counts[0], &counts[1]); err != nil {
			t.Fatal("read issuance admission's durable grant and retirement counts", err)
		}
		return counts
	}
	for _, variant := range []struct {
		name    string
		missing bool
	}{
		{name: "refused issuance admission does not rotate"},
		{name: "nil issuance admission denies without rotation", missing: true},
	} {
		t.Run(variant.name, func(t *testing.T) {
			current := issue()
			before := grantCounts(t)
			calls := 0
			var admit sessionpg.PrivacyDownloadAdmit
			if !variant.missing {
				admit = func(admissionCtx context.Context, actor sessionpg.PrivacyDownloadAdmission) error {
					calls++
					if admissionCtx == nil || admissionCtx.Err() != nil || actor.TenantID != current.Receipt.Binding.TenantID || actor.UserID != current.Receipt.Binding.UserID || actor.GrantID != "" || actor.GrantLifetime != 0 {
						t.Fatal("issuance admission did not derive only the original fresh cookie actor")
					}
					return errors.New("fixture refuses issuance admission")
				}
			}
			denied, err := owner.IssueAdmitted(ctx, req, admit)
			assertDenied(t, denied, err)
			if (!variant.missing && calls != 1) || (variant.missing && calls != 0) || grantCounts(t) != before {
				t.Fatal("refused admission changed durable issuance or callback cardinality")
			}
			assertCurrent(t, current)
		})
	}
	wrongToken, err := session.NewToken(32)
	if err != nil {
		t.Fatal("create issuance admission's foreign browser fixture", err)
	}
	wrongCookie, err := session.NewCredential(session.CredentialCookie, wrongToken)
	if err != nil {
		t.Fatal("construct issuance admission's foreign browser fixture", err)
	}
	for _, variant := range []struct {
		name   string
		change func(*sessionpg.PrivacyDownloadIssueRequest)
	}{
		{name: "missing cookie", change: func(r *sessionpg.PrivacyDownloadIssueRequest) { r.Source.Credential = session.Credential{} }},
		{name: "foreign cookie", change: func(r *sessionpg.PrivacyDownloadIssueRequest) { r.Source.Credential = wrongCookie }},
		{name: "missing CSRF", change: func(r *sessionpg.PrivacyDownloadIssueRequest) { r.CSRF = session.CSRFToken{} }},
		{name: "foreign origin", change: func(r *sessionpg.PrivacyDownloadIssueRequest) { r.Origin = "https://another.example.test" }},
	} {
		t.Run("invalid issuance "+variant.name+" never reaches admission", func(t *testing.T) {
			current := issue()
			before := grantCounts(t)
			bad := req
			variant.change(&bad)
			called := false
			denied, err := owner.IssueAdmitted(ctx, bad, func(context.Context, sessionpg.PrivacyDownloadAdmission) error {
				called = true
				return nil
			})
			assertDenied(t, denied, err)
			if called || grantCounts(t) != before {
				t.Fatal("invalid browser custody reached admission or changed durable grants")
			}
			assertCurrent(t, current)
		})
	}
	t.Run("accepted issuance admission rotates only for the fresh cookie actor", func(t *testing.T) {
		current := issue()
		before := grantCounts(t)
		calls := 0
		accepted, err := owner.IssueAdmitted(ctx, req, func(admissionCtx context.Context, actor sessionpg.PrivacyDownloadAdmission) error {
			calls++
			if admissionCtx == nil || admissionCtx.Err() != nil || actor.TenantID != current.Receipt.Binding.TenantID || actor.UserID != current.Receipt.Binding.UserID || actor.GrantID != "" || actor.GrantLifetime != 0 {
				t.Fatal("accepted issuance admission received unverified actor or premature grant metadata")
			}
			assertCurrent(t, current)
			return nil
		})
		if err != nil || calls != 1 || accepted.Proof == (capability.Proof{}) || accepted.ExpiresAt.IsZero() || accepted.Receipt.Outcome != identity.CommitOutcomeCommitted || accepted.Receipt.Binding.CommandID == current.Receipt.Binding.CommandID {
			t.Fatal("accepted issuance admission did not commit a new original proof", err, accepted.Receipt.Outcome)
		}
		if after := grantCounts(t); after != [2]int{before[0] + 1, before[1] + 1} {
			t.Fatal("accepted issuance admission did not commit exactly one grant and retirement")
		}
		assertCurrent(t, accepted)
		if _, _, _, err := config.Capabilities.ValidateIssuedProof(ctx, pool, current.Proof, nativePrivacyDownloadPurpose); err == nil {
			t.Fatal("accepted issuance admission left its predecessor current")
		}
	})
}

// The synthetic stager isolates admission and ownership from archive cryptography,
// which the sibling portable-download fixture exercises with real decryption.
func proveNativePrivacyDownloadPreparedAdmission(t *testing.T, ctx context.Context, pool *database.Pool, config sessionpg.PrivacyDownloaderConfig, issueRequest sessionpg.PrivacyDownloadIssueRequest, issue func() sessionpg.PrivacyDownloadIssueResult, manifest identity.PrivacyExportSealedManifestV1, ciphertext nativePrivacyDownloadCiphertext) {
	t.Helper()
	record := manifest.Record()
	if !manifest.Valid() || record.ArchiveByteLength == 0 || record.ArchiveByteLength > 1<<20 || len(ciphertext.bytes) == 0 {
		t.Fatal("admitted preparation requires the original small authenticated archive fixture")
	}
	bodyBytes := bytes.Repeat([]byte{0x6b}, int(record.ArchiveByteLength))
	request := func(issued sessionpg.PrivacyDownloadIssueResult) sessionpg.PrivacyDownloadCurrentRequest {
		return sessionpg.PrivacyDownloadCurrentRequest{Source: issueRequest.Source, Origin: issueRequest.Origin, ExportID: issueRequest.ExportID, Proof: issued.Proof}
	}
	assertUse := func(t *testing.T, issued sessionpg.PrivacyDownloadIssueResult, state string, uses int, commandID identity.CommandID) {
		t.Helper()
		var gotState string
		var gotUses int
		var gotCommand *string
		if err := pool.Raw().QueryRow(ctx, `SELECT state,uses,command_id FROM public.capability_identity_one_use
WHERE tenant_id=$1 AND purpose=$2 AND origin_command_id=$3`, string(issueRequest.Source.TenantID), nativePrivacyDownloadPurpose, string(issued.Receipt.Binding.CommandID)).Scan(&gotState, &gotUses, &gotCommand); err != nil {
			t.Fatal("read admitted preparation's original durable grant", err)
		}
		if gotState != state || gotUses != uses || (commandID == "" && gotCommand != nil) || (commandID != "" && (gotCommand == nil || *gotCommand != string(commandID))) {
			t.Fatal("download admission changed the original grant's expected spend", gotState, gotUses)
		}
	}
	assertDenied := func(t *testing.T, result sessionpg.PrivacyDownloadPreparedResult, err error) {
		t.Helper()
		if result.Body != nil {
			_ = result.Body.Close()
			t.Fatal("denied download admission released an owned body")
		}
		if err == nil || result.ByteLength != 0 || result.SHA256 != ([32]byte{}) || result.Receipt.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal("denied download admission released plaintext metadata or success", err, result.Receipt.Outcome)
		}
	}
	newDownloader := func(t *testing.T) (*sessionpg.PrivacyDownloader, *nativePrivacyPreparedStorage) {
		t.Helper()
		storage := &nativePrivacyPreparedStorage{storage: config.Storage}
		selected := config
		selected.Storage = storage
		downloader, err := sessionpg.NewPrivacyDownloader(pool, selected)
		if err != nil {
			t.Fatal("compose admitted native prepared downloader", err)
		}
		return downloader, storage
	}
	stage := func(t *testing.T, issued sessionpg.PrivacyDownloadIssueResult, called *bool) nativePrivacyDownloadStageFunc {
		t.Helper()
		return func(stageCtx context.Context, binding kernel.PrivacyDownloadPlaintextBinding, source io.Reader) (io.ReadCloser, error) {
			*called = true
			if stageCtx == nil || stageCtx.Err() != nil || !binding.Manifest.Valid() || binding.Manifest.Record().Digest != record.Digest || !binding.Snapshot.Valid() || binding.Snapshot.Record().Digest != record.SnapshotDigest || binding.MaximumBytes < uint64(len(ciphertext.bytes)) {
				t.Fatal("admitted stager received substituted authenticated archive inputs")
			}
			content, err := io.ReadAll(io.LimitReader(source, int64(len(ciphertext.bytes))+1))
			if err != nil || !bytes.Equal(content, ciphertext.bytes) {
				t.Fatal("admitted stager did not receive the original ciphertext", err)
			}
			assertUse(t, issued, "issued", 0, "")
			return &nativePrivacyPreparedBody{reader: bytes.NewReader(bodyBytes)}, nil
		}
	}
	assertSuccess := func(t *testing.T, downloader *sessionpg.PrivacyDownloader, issued sessionpg.PrivacyDownloadIssueResult, result sessionpg.PrivacyDownloadPreparedResult, err error, staged bool, storage *nativePrivacyPreparedStorage) {
		t.Helper()
		if err != nil || !staged || result.Body == nil || result.ByteLength != record.ArchiveByteLength || result.SHA256 != record.ArchiveDigest || result.Receipt.Outcome != identity.CommitOutcomeCommitted || storage.opened == nil || !storage.opened.closed {
			if result.Body != nil {
				_ = result.Body.Close()
			}
			t.Fatal("admitted preparation did not return acknowledged original plaintext ownership", err, result.Receipt.Outcome)
		}
		defer result.Body.Close()
		content, readErr := io.ReadAll(io.LimitReader(result.Body, int64(len(bodyBytes))+1))
		if readErr != nil || !bytes.Equal(content, bodyBytes) {
			t.Fatal("admitted preparation changed the staged body", readErr)
		}
		assertUse(t, issued, "finalized", 1, result.Receipt.Binding.CommandID)
		replayedAdmission, replayedStage := false, false
		replayed, replayErr := downloader.DownloadCurrentPreparedAdmitted(ctx, request(issued), stage(t, issued, &replayedStage), func(context.Context, sessionpg.PrivacyDownloadAdmission) error {
			replayedAdmission = true
			return nil
		})
		assertDenied(t, replayed, replayErr)
		if replayedAdmission || replayedStage {
			t.Fatal("spent original grant reached download admission or staging")
		}
		assertUse(t, issued, "finalized", 1, result.Receipt.Binding.CommandID)
	}
	spendEstablished := func(t *testing.T, issued sessionpg.PrivacyDownloadIssueResult) {
		t.Helper()
		downloader, storage := newDownloader(t)
		staged := false
		result, err := downloader.DownloadCurrentPrepared(ctx, request(issued), stage(t, issued, &staged))
		assertSuccess(t, downloader, issued, result, err, staged, storage)
	}
	for _, variant := range []struct {
		name    string
		missing bool
	}{
		{name: "refused consume admission preserves the original grant before any archive I/O"},
		{name: "nil consume admission denies before any archive I/O", missing: true},
	} {
		t.Run(variant.name, func(t *testing.T) {
			issued := issue()
			grant, origin, _, err := config.Capabilities.ValidateIssuedProof(ctx, pool, issued.Proof, nativePrivacyDownloadPurpose)
			if err != nil || origin != issued.Receipt.Binding.CommandID {
				t.Fatal("capture original authenticated grant for admission refusal", err)
			}
			payload := grant.Payload()
			downloader, storage := newDownloader(t)
			calls, staged := 0, false
			var admit sessionpg.PrivacyDownloadAdmit
			if !variant.missing {
				admit = func(admissionCtx context.Context, actor sessionpg.PrivacyDownloadAdmission) error {
					calls++
					if admissionCtx == nil || admissionCtx.Err() != nil || actor.TenantID != issued.Receipt.Binding.TenantID || actor.UserID != issued.Receipt.Binding.UserID || actor.GrantID != payload.ID || actor.GrantID == "" || actor.GrantLifetime != payload.ExpiresAt.Sub(payload.IssuedAt) || actor.GrantLifetime <= 0 {
						t.Fatal("consume admission did not receive the verified original grant identity and full signed lifetime")
					}
					if storage.opened != nil || staged {
						t.Fatal("archive I/O happened before consume admission")
					}
					assertUse(t, issued, "issued", 0, "")
					return errors.New("fixture refuses consume admission")
				}
			}
			denied, err := downloader.DownloadCurrentPreparedAdmitted(ctx, request(issued), stage(t, issued, &staged), admit)
			assertDenied(t, denied, err)
			if (!variant.missing && calls != 1) || (variant.missing && calls != 0) || staged || storage.opened != nil {
				t.Fatal("refused consume admission opened or staged the archive")
			}
			assertUse(t, issued, "issued", 0, "")
			spendEstablished(t, issued)
		})
	}
	wrongToken, err := session.NewToken(32)
	if err != nil {
		t.Fatal("create consume admission's foreign cookie fixture", err)
	}
	wrongCookie, err := session.NewCredential(session.CredentialCookie, wrongToken)
	if err != nil {
		t.Fatal("construct consume admission's foreign cookie fixture", err)
	}
	for _, variant := range []struct {
		name   string
		change func(*sessionpg.PrivacyDownloadCurrentRequest)
	}{
		{name: "missing proof", change: func(r *sessionpg.PrivacyDownloadCurrentRequest) { r.Proof = capability.Proof{} }},
		{name: "missing cookie", change: func(r *sessionpg.PrivacyDownloadCurrentRequest) { r.Source.Credential = session.Credential{} }},
		{name: "foreign cookie", change: func(r *sessionpg.PrivacyDownloadCurrentRequest) { r.Source.Credential = wrongCookie }},
		{name: "foreign origin", change: func(r *sessionpg.PrivacyDownloadCurrentRequest) { r.Origin = "https://another.example.test" }},
	} {
		t.Run("invalid consume "+variant.name+" never reaches admission", func(t *testing.T) {
			issued := issue()
			downloader, storage := newDownloader(t)
			bad := request(issued)
			variant.change(&bad)
			admitted, staged := false, false
			denied, err := downloader.DownloadCurrentPreparedAdmitted(ctx, bad, stage(t, issued, &staged), func(context.Context, sessionpg.PrivacyDownloadAdmission) error {
				admitted = true
				return nil
			})
			assertDenied(t, denied, err)
			if admitted || staged || storage.opened != nil {
				t.Fatal("invalid original custody reached admission or archive I/O")
			}
			assertUse(t, issued, "issued", 0, "")
			spendEstablished(t, issued)
		})
	}
	t.Run("retired authenticated proof never reaches consume admission", func(t *testing.T) {
		retired := issue()
		current := issue()
		downloader, storage := newDownloader(t)
		admitted, staged := false, false
		denied, err := downloader.DownloadCurrentPreparedAdmitted(ctx, request(retired), stage(t, retired, &staged), func(context.Context, sessionpg.PrivacyDownloadAdmission) error {
			admitted = true
			return nil
		})
		assertDenied(t, denied, err)
		if admitted || staged || storage.opened != nil {
			t.Fatal("retired original proof reached admission or archive I/O")
		}
		assertUse(t, retired, "issued", 0, "")
		assertUse(t, current, "issued", 0, "")
		spendEstablished(t, current)
	})
	t.Run("accepted consume admission precedes archive I/O and spends the exact original grant", func(t *testing.T) {
		issued := issue()
		grant, origin, _, err := config.Capabilities.ValidateIssuedProof(ctx, pool, issued.Proof, nativePrivacyDownloadPurpose)
		if err != nil || origin != issued.Receipt.Binding.CommandID {
			t.Fatal("capture original authenticated grant for accepted admission", err)
		}
		payload := grant.Payload()
		downloader, storage := newDownloader(t)
		calls, staged := 0, false
		result, err := downloader.DownloadCurrentPreparedAdmitted(ctx, request(issued), stage(t, issued, &staged), func(admissionCtx context.Context, actor sessionpg.PrivacyDownloadAdmission) error {
			calls++
			if admissionCtx == nil || admissionCtx.Err() != nil || actor.TenantID != issued.Receipt.Binding.TenantID || actor.UserID != issued.Receipt.Binding.UserID || actor.GrantID != payload.ID || actor.GrantLifetime != payload.ExpiresAt.Sub(payload.IssuedAt) || actor.GrantLifetime <= 0 {
				t.Fatal("accepted consume admission substituted original actor, grant ID or full signed lifetime")
			}
			if storage.opened != nil || staged {
				t.Fatal("accepted consume admission ran after archive I/O")
			}
			assertUse(t, issued, "issued", 0, "")
			return nil
		})
		if calls != 1 {
			if result.Body != nil {
				_ = result.Body.Close()
			}
			t.Fatal("accepted consume admission was not called exactly once")
		}
		assertSuccess(t, downloader, issued, result, err, staged, storage)
	})
}
