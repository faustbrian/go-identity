//go:build integration

package passwordintegration_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"

	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	"github.com/faustbrian/go-capability/v2"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	database "github.com/faustbrian/go-postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

const nativePrivacyDownloadIssueProfile = "privacy-export-download-issue"
const nativePrivacyDownloadPurpose = "identity.privacy-export.download"
const nativePrivacyDownloadOrigin = "https://identity.example.test"

func TestNativePrivacyExportDownloadIssuanceIntegration(t *testing.T) {
	testIsolatedPrimaryPasswordCredentialIntegration(t, "", nativePrivacyDownloadIssueProfile)
}

type nativePrivacyDownloadBrowser struct {
	issuer *sessionpg.PrivacyDownloadIssuer
	status *sessionpg.PrivacyExportStatusReader
	config sessionpg.PrivacyDownloadIssuerConfig
	issue  sessionpg.PrivacyDownloadIssueRequest
}

func prepareNativePrivacyDownloadBrowser(t *testing.T, ctx context.Context, pool *database.Pool, config passwordpg.ReauthenticationConfig, source passwordpg.ReauthenticationRequest, signer *capabilitypg.Issuer, key identity.PrivacyExportEvidenceKey, intent identity.PrivacyExportRequestCommand, exportID identity.PrivacyExportJobID, origin string) nativePrivacyDownloadBrowser {
	t.Helper()
	csrf, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	csrfMaterial := bytes.Repeat([]byte{96}, 32)
	csrfKey, err := session.NewCSRFKey(3, csrfMaterial)
	clear(csrfMaterial)
	if err != nil {
		t.Fatal(err)
	}
	state, err := csrf.Digest(csrfKey, session.CSRFBinding{TenantID: intent.Binding.TenantID, SessionID: intent.SessionID, SessionVersion: intent.SessionVersion})
	if err != nil {
		t.Fatal(err)
	}
	bindings, _ := state.Bindings()
	stateWire, _ := json.Marshal(bindings)
	if _, err := pool.Raw().Exec(ctx, `UPDATE reauth_sessions.sessions SET record=jsonb_set(jsonb_set(record,'{Schema}','2'::jsonb),'{CSRF}',$2::jsonb) WHERE session_id=$1`, intent.SessionID, stateWire); err != nil {
		t.Fatal("install original session synchronizer", err)
	}
	token, err := session.ParseToken(source.Session.Token())
	if err != nil {
		t.Fatal(err)
	}
	cookie, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	const deployment = "native-download-fixture"
	const outputKey = "native-download-output"
	prepKey, signature := bytes.Repeat([]byte{97}, 32), bytes.Repeat([]byte{74}, 32)
	prep, err := capabilitypg.NewIssuancePreparationCodec(signer, capabilitypg.IssuancePreparationConfig{Deployment: deployment,
		ActiveEnvelopeKey: "download-checkpoint", EnvelopeKeys: map[string][]byte{"download-checkpoint": prepKey},
		VerificationKeys: []capabilitypg.PreparationVerificationKey{{ID: "privacy-issuance-test", HMAC: signature}}, Clock: time.Now})
	clear(prepKey)
	clear(signature)
	if err != nil {
		t.Fatal(err)
	}
	outputMaterial := bytes.Repeat([]byte{98}, 32)
	provider, err := keyring.New(map[string][]byte{outputKey: outputMaterial})
	clear(outputMaterial)
	if err != nil {
		t.Fatal(err)
	}
	output, err := envelope.NewService(provider)
	if err != nil {
		t.Fatal(err)
	}
	cfg := sessionpg.PrivacyDownloadIssuerConfig{Coordinator: config.Coordinator, Authorization: passwordQueryPolicy{}, PolicyID: "privacy-export-download", PolicyVersion: 9, AuditRetentionVersion: 1,
		Source: sessionpg.SessionServiceConfig{Repository: config.Session, Profile: config.Profile, Validation: session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: config.Profile.Audience,
			Clock: clock.System{}, MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: config.LookupKeys}},
		Origin: origin, Audience: config.PrivacyExport.Audience, Issuer: config.Issuer, TTL: time.Minute,
		CSRF: csrfKey, EvidenceKeys: []identity.PrivacyExportEvidenceKey{key}, Capabilities: signer, Preparation: prep, Envelopes: output, EnvelopeKey: outputKey, Deployment: deployment}
	owner, err := sessionpg.NewPrivacyDownloadIssuer(pool, cfg)
	if err != nil {
		t.Fatal("compose exact session issuance owner", err)
	}
	req := sessionpg.PrivacyDownloadIssueRequest{Source: session.GetRequest{TenantID: intent.Binding.TenantID, Credential: cookie}, CSRF: csrf,
		Origin: cfg.Origin, ExportID: exportID, PublicationGeneration: 1}
	status := proveNativePrivacyExportOwnerStatus(t, ctx, pool, cfg, req)
	return nativePrivacyDownloadBrowser{issuer: owner, status: status, config: cfg, issue: req}
}

func waitNativePrivacyDownloadCreationBoundary(t *testing.T, ctx context.Context, createdAtMicroseconds int64) {
	t.Helper()
	// Signed windows use UTC seconds. Wait only for the first representable
	// instant at or after this fixture's newly created artifact.
	created := time.UnixMicro(createdAtMicroseconds)
	boundary := created.Truncate(time.Second)
	if boundary.Before(created) {
		boundary = boundary.Add(time.Second)
	}
	if delay := time.Until(boundary); delay > 0 {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
}

func proveNativePrivacyDownloadIssue(t *testing.T, ctx context.Context, pool *database.Pool, config passwordpg.ReauthenticationConfig, source passwordpg.ReauthenticationRequest, signer *capabilitypg.Issuer, key identity.PrivacyExportEvidenceKey, intent identity.PrivacyExportRequestCommand, publication kernel.PrivacyExportWorkerPublication, manifest identity.PrivacyExportSealedManifestV1, ciphertext nativePrivacyDownloadCiphertext) {
	t.Helper()
	published, ok := publication.Record()
	if !ok || published.State != "published" || !manifest.Valid() {
		t.Fatal("original work did not publish its authenticated archive")
	}
	browser := prepareNativePrivacyDownloadBrowser(t, ctx, pool, config, source, signer, key, intent, manifest.Record().ExportID, nativePrivacyDownloadOrigin)
	owner, statusOwner, cfg, req := browser.issuer, browser.status, browser.config, browser.issue
	op := kernel.PrivacyExportDownloadIssuanceOperation()
	for _, variant := range []struct {
		name   string
		change func(*sessionpg.PrivacyDownloadIssueRequest)
	}{
		{name: "missing CSRF", change: func(r *sessionpg.PrivacyDownloadIssueRequest) { r.CSRF = session.CSRFToken{} }},
		{name: "foreign origin", change: func(r *sessionpg.PrivacyDownloadIssueRequest) { r.Origin = "https://another.example.test" }},
		{name: "wrong publication generation", change: func(r *sessionpg.PrivacyDownloadIssueRequest) { r.PublicationGeneration++ }},
	} {
		t.Run(variant.name, func(t *testing.T) {
			bad := req
			variant.change(&bad)
			if got, err := owner.Issue(ctx, bad); err == nil || got.Proof != (capability.Proof{}) || got.Receipt.Outcome == identity.CommitOutcomeCommitted {
				t.Fatal("invalid custody issued download authority", err)
			}
		})
	}
	waitNativePrivacyDownloadCreationBoundary(t, ctx, manifest.Record().CreatedAtMicroseconds)
	issued := func() sessionpg.PrivacyDownloadIssueResult {
		t.Helper()
		result, err := owner.Issue(ctx, req)
		if err != nil || result.Proof == (capability.Proof{}) || result.Receipt.Outcome != identity.CommitOutcomeCommitted || result.Receipt.Feature == nil ||
			result.Receipt.Feature.Operation != op || result.Receipt.Feature.BeforeVersion != 1 || result.Receipt.Feature.AfterVersion != 1 {
			t.Fatal("native ready owner did not issue one bound proof", result.Receipt.Outcome, err)
		}
		grant, origin, _, err := signer.ValidateIssuedProof(ctx, pool, result.Proof, nativePrivacyDownloadPurpose)
		if err != nil || origin != result.Receipt.Binding.CommandID {
			t.Fatal("the revealed proof has no exact live durable origin", err)
		}
		command, err := base64.RawURLEncoding.Strict().DecodeString(string(origin))
		if err != nil {
			t.Fatal(err)
		}
		var audits int
		if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM audit.identity_command_bindings WHERE tenant_id=$1 AND command_id=$2`, string(intent.Binding.TenantID), command).Scan(&audits); err != nil || audits != 1 {
			t.Fatal("exact issuance audit not committed", audits, err)
		}
		if grant.Payload().Resource != string(req.ExportID) || grant.Payload().Subject != string(intent.Binding.UserID) || grant.Payload().MaxUses != 1 ||
			grant.Payload().Caveats["session_id"] != intent.SessionID || grant.Payload().Caveats["origin"] != cfg.Origin || !grant.Payload().ExpiresAt.Equal(result.ExpiresAt) {
			t.Fatal("signed proof substituted scope, original browser, or expiry")
		}
		return result
	}
	first := issued()
	next := issued()
	if first.Receipt.Binding == next.Receipt.Binding {
		t.Fatal("rotation reused the original command")
	}
	if _, _, _, err := signer.ValidateIssuedProof(ctx, pool, first.Proof, nativePrivacyDownloadPurpose); err == nil {
		t.Fatal("the unused predecessor stayed current after successful rotation")
	}
	if _, origin, _, err := signer.ReadIssuanceOrigin(ctx, pool, first.Proof, nativePrivacyDownloadPurpose); err != nil || origin != first.Receipt.Binding.CommandID {
		t.Fatal("rotation removed original committed evidence", err)
	}
	t.Run("audit refusal rolls back replacement and retirement", func(t *testing.T) {
		if _, err := pool.Raw().Exec(ctx, `CREATE FUNCTION audit.reject_live_privacy_download_test() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF EXISTS (SELECT 1 FROM public.capability_identity_one_use WHERE tenant_id=NEW.tenant_id AND purpose='identity.privacy-export.download'
    AND origin_command_id=translate(rtrim(encode(NEW.command_id,'base64'),'='),'+/','-_')) THEN
    RAISE EXCEPTION 'fixture refused success audit';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER reject_live_privacy_download_test BEFORE INSERT ON audit.identity_command_bindings FOR EACH ROW EXECUTE FUNCTION audit.reject_live_privacy_download_test()`); err != nil {
			t.Fatal("setup atomicity fault", err)
		}
		t.Cleanup(func() {
			if _, err := pool.Raw().Exec(ctx, `DROP TRIGGER reject_live_privacy_download_test ON audit.identity_command_bindings; DROP FUNCTION audit.reject_live_privacy_download_test()`); err != nil {
				t.Error("cleanup atomicity fault", err)
			}
		})
		failed, err := owner.Issue(ctx, req)
		if err == nil || failed.Proof != (capability.Proof{}) || failed.Receipt.Outcome != identity.CommitOutcomeNotCommitted {
			t.Fatal("late audit rejection exposed proof or failed to roll back", failed.Receipt.Outcome, err)
		}
		var issued, retired int
		if err := pool.Raw().QueryRow(ctx, `SELECT count(*),count(superseded_by_command_id) FROM public.capability_identity_one_use
WHERE tenant_id=$1 AND purpose=$2`, string(intent.Binding.TenantID), nativePrivacyDownloadPurpose).Scan(&issued, &retired); err != nil || issued != 2 || retired != 1 {
			t.Fatal("failed issuance changed durable grant or retirement custody", issued, retired, err)
		}
		if _, origin, _, err := signer.ValidateIssuedProof(ctx, pool, next.Proof, nativePrivacyDownloadPurpose); err != nil || origin != next.Receipt.Binding.CommandID {
			t.Fatal("failed rotation disabled the previous current grant", err)
		}
	})
	t.Run("lost successful commit acknowledgement never reveals proof", func(t *testing.T) {
		fault := &reauthenticationCommitFault{marker: []byte("INSERT INTO public.capability_identity_one_use(")}
		faultPool, err := database.Connect(ctx, database.Config{DSN: pool.Raw().Config().ConnConfig.ConnString(), MaxConns: 2, Configure: func(config *database.PoolConfig) error {
			config.ConnConfig.DialFunc = fault.dial
			return nil
		}})
		if err != nil {
			t.Fatal(err)
		}
		if err := kernel.ResolveIssuancePrivacy(ctx, faultPool); err != nil {
			t.Fatal("resolve issuance privacy", err)
		}
		t.Cleanup(func() {
			cleanup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if err := faultPool.Close(cleanup); err != nil {
				t.Error("cleanup fault pool", err)
			}
		})
		configured, err := sessionpg.NewPrivacyDownloadIssuer(faultPool, cfg)
		if err != nil {
			t.Fatal(err)
		}
		lost, err := configured.Issue(ctx, req)
		var uncertain identity.UnknownCommitError
		if !fault.hit.Load() || !errors.As(err, &uncertain) || lost.Proof != (capability.Proof{}) || !lost.ExpiresAt.IsZero() || lost.Receipt.Outcome != identity.CommitOutcomeUnknown ||
			lost.Receipt.Binding.CommandID != uncertain.CommandID || uncertain.CommandID == "" {
			t.Fatal("unknown acknowledgement disclosed proof or changed the result", lost.Receipt.Outcome, err)
		}
		var issued, retired int
		if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FILTER(WHERE origin_command_id=$3 AND superseded_by_command_id IS NULL),count(*) FILTER(WHERE superseded_by_command_id=$3)
FROM public.capability_identity_one_use WHERE tenant_id=$1 AND purpose=$2`, string(intent.Binding.TenantID), nativePrivacyDownloadPurpose, string(uncertain.CommandID)).Scan(&issued, &retired); err != nil || issued != 1 || retired != 1 {
			t.Fatal("the lost reply was not backed by a real atomic commit", issued, retired, err)
		}
	})
	proveNativePrivacyDownloadIssueAdmission(t, ctx, pool, owner, cfg, req, issued)
	csrfWire, err := req.CSRF.Reveal()
	if err != nil {
		t.Fatal("transfer the original synchronizer to the browser fixture", err)
	}
	proveNativePrivacyDownloadConsumption(t, ctx, pool, owner, statusOwner, cfg, req, issued, manifest, ciphertext, source.Session.Token(), csrfWire)
	proveNativePrivacyExportCancellation(t, ctx, pool, cfg, req, statusOwner, source.Session.Token(), csrfWire)
	t.Run("revoked original cookie cannot rotate", func(t *testing.T) {
		if _, err := pool.Raw().Exec(ctx, `UPDATE reauth_sessions.sessions SET state='revoked' WHERE session_id=$1`, intent.SessionID); err != nil {
			t.Fatal("revoke the original fixture session", err)
		}
		admissions := 0
		result, err := owner.IssueAdmitted(ctx, req, func(context.Context, sessionpg.PrivacyDownloadAdmission) error {
			admissions++
			return identity.ForbiddenError{}
		})
		// Native subject admission runs before inspecting the job. Cancellation
		// must not mask a regression in the independent original-cookie gate.
		if admissions != 0 || err == nil || result.Proof != (capability.Proof{}) || result.Receipt.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal("revoked browser issued a replacement proof", err)
		}
		status, err := statusOwner.Status(ctx, sessionpg.PrivacyExportStatusRequest{Source: req.Source, Origin: req.Origin, ExportID: req.ExportID})
		if !errors.Is(err, session.ErrUnauthenticated) || status.ExportID != "" || status.Version != 0 || status.Contributors != nil || status.ErasureOperation != nil {
			t.Fatal("revoked original cookie read export status", err)
		}
	})
}
