//go:build integration

package passwordintegration_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	kernel "github.com/faustbrian/go-identity/postgres"
	"io/fs"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	"github.com/faustbrian/go-capability/v2"
	"github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	"github.com/faustbrian/go-identity/session"
	primitive "github.com/faustbrian/go-password/v2"
	database "github.com/faustbrian/go-postgres"
)

func TestNativePrivacyExportPrimaryIntegration(t *testing.T) {
	testIsolatedPrimaryPasswordCredentialIntegration(t, "", "privacy-export-primary")
}

func testNativePrivacyExportPrimary(t *testing.T, ctx context.Context, pool *database.Pool, config passwordpg.ReauthenticationConfig, request passwordpg.ReauthenticationRequest, original session.SessionSpec, profile string) {
	t.Helper()
	queue := profile == "privacy-export-queue" || nativePrivacyWorkerProfile(profile)
	if queue {
		installNativePrivacyQueueHistory(t, ctx, pool, profile)
		config.Coordinator.TrackLifecyclePositions = true
	}
	migrations := capabilitypg.Migrations()
	files, err := fs.ReadDir(migrations, ".")
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		wire, err := fs.ReadFile(migrations, file.Name())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Raw().Exec(ctx, strings.Split(string(wire), "-- +migrations Down")[0]); err != nil {
			t.Fatal("capability migration failed", err)
		}
	}
	const action = "identity.privacy-export.request"
	config.Issuer = "https://identity.example.test"
	request.Target = passwordpg.ReauthenticationTarget{Purpose: action, Action: action, Audience: "privacy-export-test"}
	config.Targets = append(config.Targets, request.Target)
	material := bytes.Repeat([]byte{74}, 32)
	signer, err := capability.NewHMACSHA256Signer("privacy-issuance-test", material)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := capability.NewHMACSHA256Verifier(material)
	clear(material)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := capability.NewKeySet([]capability.Key{{Issuer: config.Issuer, ID: "privacy-issuance-test", Verifier: verifier}})
	if err != nil {
		t.Fatal(err)
	}
	crypto := capability.ServiceConfig{Issuer: config.Issuer, Signer: signer, Resolver: keys, Clock: time.Now, Limits: capability.DefaultLimits()}
	issuer, err := capabilitypg.NewIssuer(capabilitypg.IssuerConfig{
		Crypto:   crypto,
		Audience: request.Target.Audience, CurrentReplayKeyVersion: 1, RetainedReplayKeys: map[uint32][32]byte{1: {75}}, PreparationTimeout: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	config.PrivacyExport = &passwordpg.PrivacyExportProofIssuanceConfig{Issuer: issuer, Audience: request.Target.Audience}
	service, err := passwordpg.NewReauthenticationService(pool, config)
	if err != nil {
		t.Fatal("compose actual privacy primary", err)
	}
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	intent := identity.PrivacyExportRequestCommand{
		Binding:                 identity.CommandBinding{CommandID: id, TenantID: original.TenantID, UserID: original.UserID, ActorID: identity.ActorID(original.UserID), ActorKind: request.Caller.Request.Subject.Kind, OperationID: action, PolicyID: "privacy-export", PolicyVersion: 9, SchemaID: "identity-privacy-export", SchemaVersion: 1, CorrelationID: string(id)},
		ExpectedIdentityVersion: 9, ExpectedAuthorityVersion: 3, ExpectedPrivacyEpoch: 1,
		SessionID: original.SessionID, SessionVersion: original.Version, MaximumBytes: 1 << 20, ArtifactTTL: time.Hour,
	}
	for i, owner := range identity.PrivacyExportContributorsV1() {
		projection := identity.PrivacyExportSubjectJournalV1
		if queue && i == 0 {
			projection = identity.PrivacyExportStagedSubjectV1
		}
		if profile == nativePrivacyLocaleJournalProfile && (owner == "identity/session" || owner == "identity/anonymous" || owner == "passkey" || owner == "oauth-server") {
			projection = identity.PrivacyExportStagedSubjectV1
		}
		if profile == nativePrivacyLocalSealProfile && owner != "identity/i18n" {
			projection = identity.PrivacyExportStagedSubjectV1
		}
		if profile == nativePrivacyTOTPCaptureProfile && owner == "identity/mfa" {
			projection = identity.PrivacyExportStagedSubjectV1
		}
		intent.Projections = append(intent.Projections, identity.PrivacyExportProjectionSpecV1{ContributorID: owner, ProjectionID: projection})
	}
	if _, err := identity.PrivacyExportIntentDigest(intent); err != nil {
		t.Fatal("fixture did not supply a valid unsigned privacy intent", err)
	}
	if generic, err := service.Verify(ctx, request); err == nil || generic.Proof != (auth.ReauthenticationProof{}) {
		t.Fatal("privacy target exposed an independent generic proof")
	}
	wrong := request
	wrong.Password, err = primitive.NewSecret([]byte("wrong-fixture-password"))
	if err != nil {
		t.Fatal(err)
	}
	defer wrong.Password.Destroy()
	if got, err := service.VerifyPrivacyExport(ctx, wrong, intent); err != nil || got.CommandID != "" || got.Proof.ValidateBounds(1, 16<<10) == nil {
		t.Fatal("wrong password issued privacy authority", err)
	}
	other := intent
	other.SessionVersion++
	if got, err := service.VerifyPrivacyExport(ctx, request, other); err == nil || got.Proof.ValidateBounds(1, 16<<10) == nil {
		t.Fatal("foreign session version issued privacy authority")
	}
	issued, err := service.VerifyPrivacyExport(ctx, request, intent)
	if err != nil || issued.Outcome != identity.CommitOutcomeCommitted || issued.CommandID == id {
		t.Fatal("native privacy child did not commit", err, issued.Outcome)
	}
	grant, origin, replay, err := issuer.ValidateIssuedProof(ctx, pool, issued.Proof, action)
	if err != nil || origin != issued.CommandID || replay != 1 {
		t.Fatal("no durable same-command privacy issuance", err)
	}
	signed := intent
	signed.Proof = grant
	if _, err = identity.NewPrivacyExportRequestCommand(signed); err != nil {
		t.Fatal("signed child did not bind the exact intended export", err)
	}
	signed.MaximumBytes++
	if _, err = identity.NewPrivacyExportRequestCommand(signed); err == nil {
		t.Fatal("child permitted another export intent")
	}
	assertPrivacyIssueEffects(t, ctx, pool, issued.CommandID, 1, 1, 1, 1)
	recovered, err := service.Recover(ctx, original.TenantID, issued.CommandID, request.Caller)
	if err != nil || recovered.Outcome != identity.CommitOutcomeCommitted || recovered.Proof != (auth.ReauthenticationProof{}) {
		t.Fatal("recovery altered the original outcome or revealed proof", err)
	}
	if queue {
		proveNativePrivacyQueueFromPassword(t, ctx, pool, config, issuer, crypto, intent, issued.Proof, request, profile)
		return
	}
	t.Run("late-rollback", func(t *testing.T) {
		if _, err := pool.Raw().Exec(ctx, `CREATE FUNCTION identity_password.reject_privacy_test_outbox() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fixture failure'; END $$;
CREATE TRIGGER reject_privacy_test_outbox BEFORE INSERT ON public.identity_outbox_bindings FOR EACH ROW EXECUTE FUNCTION identity_password.reject_privacy_test_outbox()`); err != nil {
			t.Fatal("setup late failure", err)
		}
		t.Cleanup(func() {
			if _, err := pool.Raw().Exec(ctx, `DROP TRIGGER reject_privacy_test_outbox ON public.identity_outbox_bindings; DROP FUNCTION identity_password.reject_privacy_test_outbox()`); err != nil {
				t.Error("cleanup late failure", err)
			}
		})
		failed, err := service.VerifyPrivacyExport(ctx, request, intent)
		if err == nil || failed.CommandID == "" || failed.Outcome != identity.CommitOutcomeNotCommitted || failed.Proof.ValidateBounds(1, 16<<10) == nil {
			t.Fatal("late failure disclosed proof or did not roll back", err, failed.Outcome)
		}
		assertPrivacyIssueEffects(t, ctx, pool, failed.CommandID, 0, 0, 1, 0)
	})
	t.Run("lost-commit-acknowledgement", func(t *testing.T) {
		fault := &reauthenticationCommitFault{}
		faultPool, err := database.Connect(ctx, database.Config{DSN: pool.Raw().Config().ConnConfig.ConnString(), MaxConns: 2, Configure: func(c *database.PoolConfig) error {
			c.ConnConfig.DialFunc = fault.dial
			return nil
		}})
		if err != nil {
			t.Fatal("could not install disposable commit acknowledgement fault", err)
		}
		if err := kernel.ResolveIssuancePrivacy(ctx, faultPool); err != nil {
			t.Fatal("resolve issuance privacy", err)
		}
		t.Cleanup(func() {
			cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
			defer stop()
			if err := faultPool.Close(cleanup); err != nil {
				t.Error("could not close acknowledgement fault pool")
			}
		})
		faultService, err := passwordpg.NewReauthenticationService(faultPool, config)
		if err != nil {
			t.Fatal(err)
		}
		uncertain, err := faultService.VerifyPrivacyExport(ctx, request, intent)
		if err == nil || !fault.hit.Load() || uncertain.Outcome != identity.CommitOutcomeUnknown || uncertain.CommandID == "" || uncertain.Proof.ValidateBounds(1, 16<<10) == nil {
			t.Fatal("ambiguous outcome exposed proof or claimed certainty", err, uncertain.Outcome)
		}
		assertPrivacyIssueEffects(t, ctx, pool, uncertain.CommandID, 1, 1, 1, 1)
		got, err := service.Recover(ctx, original.TenantID, uncertain.CommandID, request.Caller)
		if err != nil || got.Outcome != identity.CommitOutcomeCommitted || got.Proof != (auth.ReauthenticationProof{}) {
			t.Fatal("recovery from lost acknowledgement returned authority or lost the outcome", err)
		}
	})
	t.Run("original-cookie-synchronizer", func(t *testing.T) {
		key, _ := session.NewCSRFKey(3, bytes.Repeat([]byte{81}, 32))
		token, _ := session.ParseCSRFToken(base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{82}, 32)))
		wrong, _ := session.ParseCSRFToken(base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{83}, 32)))
		state, err := token.Digest(key, session.CSRFBinding{TenantID: original.TenantID, SessionID: original.SessionID, SessionVersion: original.Version})
		if err != nil {
			t.Fatal(err)
		}
		bindings, _ := state.Bindings()
		stateWire, _ := json.Marshal(bindings)
		if _, err := pool.Raw().Exec(ctx, `UPDATE reauth_sessions.sessions SET record=jsonb_set(jsonb_set(record,'{Schema}','2'::jsonb),'{CSRF}',$2::jsonb) WHERE session_id=$1`, original.SessionID, stateWire); err != nil {
			t.Fatal("install session-bound synchronizer", err)
		}
		cookie, err := passwordpg.NewCookieVerificationWorkflow(service, []session.CSRFKey{key})
		if err != nil {
			t.Fatal(err)
		}
		caller := request.Caller.Clone()
		caller.PolicyRevision = authorization.Revision(config.Coordinator.QueryPolicy.PolicyVersion)
		caller.Request.Tenant = authorization.TenantID(request.TenantID)
		caller.Request.Action = "identity.password.verify"
		caller.Request.Resource = authorization.Resource{Type: "identity.request-admission", ID: "identity.password.verify"}
		input := password.CookieVerificationRequest{Request: password.VerificationRequest{TenantID: request.TenantID, Session: request.Session, Password: request.Password, Target: password.VerificationTarget(request.Target), Caller: caller, Network: request.Network, Device: request.Device}, CSRFToken: wrong}
		denied, err := cookie.VerifyPrivacyExport(ctx, input, intent)
		if err == nil || denied.Outcome == identity.CommitOutcomeCommitted || denied.Proof.ValidateBounds(1, 16<<10) == nil {
			t.Fatal("wrong synchronizer issued the child", err)
		}
		input.CSRFToken = token
		allowed, err := cookie.VerifyPrivacyExport(ctx, input, intent)
		if err != nil || allowed.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("original synchronizer did not commit the child", err, allowed.Outcome)
		}
		if _, origin, _, err := issuer.ValidateIssuedProof(ctx, pool, allowed.Proof, action); err != nil || origin != allowed.CommandID {
			t.Fatal("cookie workflow returned nonnative authority", err)
		}
		assertPrivacyIssueEffects(t, ctx, pool, allowed.CommandID, 1, 1, 1, 1)
	})
}

func assertPrivacyIssueEffects(t *testing.T, ctx context.Context, pool *database.Pool, id identity.CommandID, proof, child, audit, event int) {
	t.Helper()
	raw, err := base64.RawURLEncoding.Strict().DecodeString(string(id))
	if err != nil {
		t.Fatal(err)
	}
	var gotProof, gotChild, gotAudit, gotEvent int
	if err := pool.Raw().QueryRow(ctx, `SELECT
(SELECT count(*) FROM identity_password.reauthentication_records WHERE command_id=$1),
(SELECT count(*) FROM public.capability_identity_one_use WHERE origin_command_id=$2 AND purpose='identity.privacy-export.request'),
(SELECT count(*) FROM audit.identity_command_bindings WHERE command_id=$1),
(SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$1)`, raw, string(id)).Scan(&gotProof, &gotChild, &gotAudit, &gotEvent); err != nil || gotProof != proof || gotChild != child || gotAudit != audit || gotEvent != event {
		t.Fatal("unexpected original password, capability, audit or lifecycle effects", gotProof, gotChild, gotAudit, gotEvent, err)
	}
}
