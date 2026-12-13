//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"strconv"
	"testing"
	"time"

	proofauth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5/stdlib"
)

const referenceOTPReplacementRecoveryCodes = 10

func installReferenceOTPReplacementIndexes(t *testing.T, ctx context.Context, f liveStores, stores reference.StoreSet, features reference.FeatureSet) {
	t.Helper()
	if err := features.Initialize(ctx); err == nil {
		t.Fatal("selected OTP replacement initialized before native indexes")
	}
	source, err := stores.MFAOTPReplacementIndexMigrations(ctx)
	if err != nil {
		t.Fatal("select native OTP replacement indexes", err)
	}
	db := stdlib.OpenDBFromPool(f.pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	ledger, err := backend.ForNamespace(reference.MFAOTPReplacementIndexNamespace)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(source, ledger)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("apply replacement indexes through the native runner", err)
	}
}

func proveReferenceOTPReplacementLateDisable(t *testing.T, ctx context.Context, config reference.StoreConfiguration, deps reference.ReferenceDependencies, workerConfigs []deliverypg.WorkerConfig) {
	t.Helper()
	enrollment := *config.MFAOTPEnrollment
	active := *enrollment.ActiveStepUp
	active.Native.AllowedPurposes = []proofauth.Purpose{"identity.mfa.factor-update", "identity.mfa.disable"}
	active.Disable = &mfapg.DisableConfig{MaximumAge: time.Minute, PrimaryMaximumAge: 5 * time.Minute, RecoveryPath: proofauth.RecoveryPathEmail}
	enrollment.ActiveStepUp = &active
	config.MFAOTPEnrollment = &enrollment
	stores, err := reference.ComposeStores(config, deps)
	if err != nil {
		t.Fatal("compose OTP replacement with late Disable selection", err)
	}
	t.Cleanup(func() {
		bounded, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := stores.Close(bounded); err != nil {
			t.Error("close the reconstructed OTP graph", err)
		}
	})
	plan, err := stores.ReferenceMigrationPlan(ctx, reference.ReferenceMigrationPlanRequest{
		Modules: []reference.ModuleID{"identity/session/postgres"},
	})
	if err != nil || len(plan.Plan.Steps) != 0 {
		t.Fatal("late OTP Disable must not rewrite installed replacement history", err, plan.Plan.Steps)
	}
	providers, err := reference.ComposeProviders(stores)
	if err != nil {
		t.Fatal(err)
	}
	workers, err := reference.ComposeWorkers(stores, providers, workerConfigs...)
	if err != nil {
		t.Fatal(err)
	}
	features, err := reference.ComposeFeatures(stores, providers, workers)
	if err != nil {
		t.Fatal(err)
	}
	if err := features.Initialize(ctx); err != nil {
		t.Fatal("initialize OTP replacement with late Disable on the installed database", err)
	}
	if _, err := features.MFAOTPDisable(); err != nil {
		t.Fatal("late Disable was not available from the reconstructed graph", err)
	}
}

func TestReferencePostgresOTPFactorReplacement(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true,
		mfaOTPEnrollment: true,
		mfaOTPActive:     true,
		mfaOTPManage:     true,
		mfaOTPReplacement: func(t *testing.T, ctx context.Context, journey referenceOTPFactorReplacementJourney) {
			management, err := journey.Features.MFAOTPFactorReplacement()
			if err != nil {
				t.Fatal(err)
			}
			confirmation, err := journey.Features.MFAOTPReplacementConfirmation()
			if err != nil {
				t.Fatal(err)
			}
			proveReferenceOTPFactorReplacement(t, ctx, journey.Stores, journey.Workers, journey.Client, journey.Base, journey.Messages, referenceOTPFactorReplacementWitness{
				Management: management, Confirmation: confirmation, Request: journey.Request,
				Features:      journey.Features,
				SourceCookies: journey.SourceCookies, RecoveryCodeCount: referenceOTPReplacementRecoveryCodes,
			})
		},
	}, true)
}

// Borrow these existing native owners after the genuine OTP login and active
// action-proof stage, before its rename consumes that proof. The primary fixture
// selects replacement on the actual native management/send/confirmation owners;
// this witness adds neither a Reference production selection nor a fake owner.
type referenceOTPFactorReplacementWitness struct {
	Features     reference.FeatureSet
	Management   mfa.FactorManagementService
	Confirmation mfa.OTPCompletionService
	Request      mfa.FactorUpdateRequest
	// Retain the actual HTTP cookies from both the original password signin and
	// the later OTP signin. Do not construct replacement cookies from stored rows.
	SourceCookies     [][]*http.Cookie
	RecoveryCodeCount int
}

// The handoff contains the original public-workflow inputs, not reconstructed
// session or factor authority. Its caller supplies the real selected owners.
type referenceOTPFactorReplacementJourney struct {
	Stores        liveStores
	Features      reference.FeatureSet
	Workers       reference.WorkerSet
	Client        *http.Client
	Base          string
	Messages      <-chan string
	Request       mfa.FactorUpdateRequest
	SourceCookies [][]*http.Cookie
}

type referenceOTPFactorReplacementHook func(*testing.T, context.Context, referenceOTPFactorReplacementJourney)

func proveReferenceOTPFactorReplacement(t *testing.T, ctx context.Context, f liveStores, workers reference.WorkerSet, client *http.Client, base string, messages <-chan string, fixture referenceOTPFactorReplacementWitness) {
	t.Helper()
	request := fixture.Request
	if fixture.Management == nil || fixture.Confirmation == nil || client == nil || len(fixture.SourceCookies) < 2 || fixture.RecoveryCodeCount < 1 || fixture.RecoveryCodeCount > 64 || f.config.MFAOTPEnrollment == nil {
		t.Fatal("OTP replacement requires real native owners, saved signin cookies and the selected recovery policy")
	}
	if request.FactorProof.Method != "otp" || request.FactorProof.Purpose != "identity.mfa.factor-update" || request.ExpectedVersion == 0 || request.CommandID != "" {
		t.Fatal("OTP replacement must borrow the original fresh active OTP action proof and owned factor version")
	}
	request.Action, request.Name = mfa.Replace, ""
	key, err := identity.NewIdempotencyKey([]byte("reference-otp-factor-replacement"))
	if err != nil {
		t.Fatal(err)
	}
	request.IdempotencyKey = key
	if err := request.Validate(); err != nil {
		t.Fatal("genuine replacement input did not reach the native contract", err)
	}
	user := identity.UserID(request.Caller.Request.Subject.ID)
	before := observeReferenceOTPReplacementFactor(t, ctx, f, request.TenantID, user, request.FactorID)
	if before.state != 2 || !before.confirmed || before.recipientFields != 3 || !before.email || before.rowVersion != request.ExpectedVersion || before.activeFactors != 1 || before.activeSets != 1 || before.pendingSets != 0 || before.codes == 0 || before.unusedCodes != before.codes {
		t.Fatal("replacement predecessor is not the genuine active email OTP factor with original usable recovery custody")
	}
	transport := *client
	transport.Jar = nil
	transport.Timeout = 5 * time.Second
	read := func(cookies []*http.Cookie) sessionhttp.GetResponse {
		t.Helper()
		r, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/v1/session/get", nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, cookie := range cookies {
			r.AddCookie(cookie)
		}
		response, err := transport.Do(r)
		if err != nil {
			t.Fatal("read the original saved signin cookie", err)
		}
		payload, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		var result sessionhttp.GetResponse
		if response.StatusCode != http.StatusOK || readErr != nil || closeErr != nil || len(payload) > 16384 || json.Unmarshal(payload, &result) != nil || len(response.Cookies()) != 0 || response.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("saved signin cookie lost the ordinary private session response", response.StatusCode)
		}
		return result
	}
	originals := make([]sessionhttp.GetResponse, len(fixture.SourceCookies))
	seenSessions := make(map[string]bool)
	foundOriginalSource := false
	for i, cookies := range fixture.SourceCookies {
		originals[i] = read(cookies)
		current := originals[i]
		if !current.Authenticated || current.Session == nil || current.Principal == nil || current.Principal.TenantID != request.TenantID || current.Principal.UserID != user || seenSessions[current.Session.ID] {
			t.Fatal("replacement needs distinct genuine saved sessions of the same original user")
		}
		seenSessions[current.Session.ID] = true
		for _, cookie := range cookies {
			if cookie != nil && cookie.Value == request.Session.Token() {
				foundOriginalSource = true
			}
		}
	}
	if !foundOriginalSource {
		t.Fatal("saved cookies omitted the actual active-proof source session")
	}
	sessionRecords := func() string {
		t.Helper()
		var digest string
		err := f.pool.Raw().QueryRow(ctx, `SELECT encode(sha256(convert_to(
 COALESCE(jsonb_agg(to_jsonb(s) ORDER BY s.session_id)::text,'[]'),'UTF8')),'hex')
 FROM session_store.sessions s WHERE s.tenant_id=$1 AND s.user_id=$2`,
			string(request.TenantID), string(user)).Scan(&digest)
		if err != nil || len(digest) != 64 {
			t.Fatal("observe original persisted session records", err)
		}
		return digest
	}
	originalSessionRecords := sessionRecords()
	assertSessionsPreserved := func(phase string) {
		t.Helper()
		for i, cookies := range fixture.SourceCookies {
			before, after := originals[i], read(cookies)
			// NeedsRefresh reflects the clock of the GET and can flip without
			// any session mutation. Keep the stable eligible-at time in scope.
			before.NeedsRefresh, after.NeedsRefresh = false, false
			if !reflect.DeepEqual(before, after) {
				t.Fatal("OTP replacement changed original session metadata or lifetime", phase, i)
			}
		}
		if sessionRecords() != originalSessionRecords {
			t.Fatal("OTP replacement changed original persisted sessions", phase)
		}
	}
	protected := observeReferenceOTPReplacementProtected(t, ctx, f, request.TenantID, user)
	for _, denial := range []struct {
		name   string
		change func(*mfa.FactorUpdateRequest)
	}{
		{"stale-version", func(r *mfa.FactorUpdateRequest) { r.ExpectedVersion++ }},
		{"changed-proof", func(r *mfa.FactorUpdateRequest) {
			r.FactorProof.IssuedAt = r.FactorProof.IssuedAt.Add(time.Microsecond)
		}},
	} {
		denied := request
		denial.change(&denied)
		denied.IdempotencyKey, err = identity.NewIdempotencyKey([]byte("reference-otp-replace-denied-" + denial.name))
		if err != nil || denied.Validate() != nil {
			t.Fatal("replacement denial must reach the native owner", denial.name)
		}
		result, err := fixture.Management.FactorUpdate(ctx, denied)
		if err == nil || result.Outcome == identity.CommitOutcomeCommitted || result.Factor.ID != "" || result.Replacement != nil || observeReferenceOTPReplacementProtected(t, ctx, f, request.TenantID, user) != protected {
			t.Fatal("native replacement denial changed protected authority or disclosed a successor", denial.name, err)
		}
		assertSessionsPreserved(denial.name)
	}
	// Enrollment and login share the native MFA send family. Honor the latest
	// retained send and unchanged configured interval, as the existing OTP login
	// fixture does, before starting this finite replacement ceremony.
	profile, _, err := f.config.MFAOTPEnrollment.Policy.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	var lastSent time.Time
	if err := f.pool.Raw().QueryRow(ctx, `SELECT max(sent_at[cardinality(sent_at)]) FROM otp_store.send_families WHERE tenant_id=$1`, string(request.TenantID)).Scan(&lastSent); err != nil {
		t.Fatal("observe the retained native OTP resend interval", err)
	}
	timer := time.NewTimer(max(0, time.Until(lastSent.Add(profile.ResendInterval))))
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
		t.Fatal("genuine replacement exceeded its original send/freshness budget")
	}
	started, err := fixture.Management.FactorUpdate(ctx, request)
	if err != nil || started.Outcome != identity.CommitOutcomeCommitted || started.CommandID == "" || started.Replacement == nil {
		t.Fatal("native OTP replacement did not confirm a new pending ceremony", err)
	}
	replacement := started.Replacement
	defer func() {
		for _, code := range replacement.RecoveryMaterial.Codes {
			code.Destroy()
		}
	}()
	successor := mfa.FactorID(replacement.Enrollment.ID)
	if successor == "" || successor == request.FactorID || replacement.Enrollment.FactorMethod != "otp" || len(replacement.RecoveryMaterial.Codes) != fixture.RecoveryCodeCount || started.Factor.ID != successor || started.Factor.State != mfa.FactorPending || started.Factor.Version != 1 {
		t.Fatal("fresh OTP replacement did not disclose exactly its pending successor and selected one-time recovery material")
	}
	oldPending := observeReferenceOTPReplacementFactor(t, ctx, f, request.TenantID, user, request.FactorID)
	wantOldPending := before
	wantOldPending.rowVersion++
	if oldPending != wantOldPending {
		t.Fatal("replacement initiation retired predecessor/codes or changed active authority before confirmation")
	}
	newPending := observeReferenceOTPReplacementFactor(t, ctx, f, request.TenantID, user, successor)
	if newPending.state != 1 || newPending.confirmed || newPending.rowVersion != 1 || newPending.authorityVersion != before.authorityVersion || newPending.activeFactors != 1 || newPending.recipientFields != 3 || newPending.recipientDigest != before.recipientDigest || !newPending.email || newPending.predecessor != string(request.FactorID) || newPending.predecessorVersion != oldPending.rowVersion || newPending.pendingSets != 1 || newPending.activeSets != 0 || newPending.codes != fixture.RecoveryCodeCount || newPending.unusedCodes != newPending.codes {
		t.Fatal("replacement pending state did not retain the exact original verified recipient or inactive successor recovery set")
	}
	commandBytes, err := base64.RawURLEncoding.Strict().DecodeString(string(started.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	var lineage bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT e.action=3 AND e.before_version=$5::text::numeric AND e.after_version=$5::text::numeric+1
 AND e.before_authority=e.after_authority AND e.replacement_factor_id=$4 AND e.proof_id=$6
 AND n.created_command_id=e.command_id AND n.created_purpose=e.purpose
 FROM identity_mfa.otp_factor_update_effects e JOIN identity_mfa.otp_factors n
 ON n.tenant_id=e.tenant_id AND n.user_id=e.user_id AND n.factor_id=e.replacement_factor_id
 WHERE e.tenant_id=$1 AND e.user_id=$2 AND e.command_id=$3`, string(request.TenantID), string(user), commandBytes,
		string(successor), strconv.FormatUint(request.ExpectedVersion, 10), string(request.FactorProof.ID)).Scan(&lineage); err != nil || !lineage {
		t.Fatal("pending successor lost its actual management command/proof lineage", err)
	}
	assertSessionsPreserved("pending initiation")
	request.CommandID = started.CommandID
	pendingProtected := observeReferenceOTPReplacementProtected(t, ctx, f, request.TenantID, user)
	replay, err := fixture.Management.FactorUpdate(ctx, request)
	if err != nil || replay.Outcome != identity.CommitOutcomeCommitted || replay.CommandID != started.CommandID || replay.Factor.ID != "" || replay.Replacement != nil || observeReferenceOTPReplacementProtected(t, ctx, f, request.TenantID, user) != pendingProtected {
		t.Fatal("original replacement retry created another successor or redelivered recovery material", err)
	}
	freshReplay := request
	freshReplay.CommandID = ""
	freshReplay.ExpectedVersion = oldPending.rowVersion
	freshReplay.IdempotencyKey, err = identity.NewIdempotencyKey([]byte("reference-otp-replace-used-proof"))
	if err != nil {
		t.Fatal(err)
	}
	denied, err := fixture.Management.FactorUpdate(ctx, freshReplay)
	if err == nil || denied.Outcome == identity.CommitOutcomeCommitted || denied.Replacement != nil || denied.Factor.ID != "" || observeReferenceOTPReplacementProtected(t, ctx, f, request.TenantID, user) != pendingProtected {
		t.Fatal("a consumed real OTP action proof authorized a second replacement", err)
	}
	caller := request.Caller.Clone()
	caller.Request.Action = "identity.mfa.otp-send"
	sendKey, err := identity.NewIdempotencyKey([]byte("reference-otp-replacement-send"))
	if err != nil {
		t.Fatal(err)
	}
	custody := &mfa.OTPEnrollmentContext{Session: request.Session, CSRFToken: request.CSRFToken}
	sent, err := fixture.Confirmation.OtpSend(ctx, mfa.OtpSendRequest{TenantID: request.TenantID, FactorID: successor, Channel: delivery.ChannelEmail,
		Caller: caller, Origin: request.Origin, Network: request.Network, IdempotencyKey: sendKey, Enrollment: custody})
	if err != nil || sent.Outcome != identity.CommitOutcomeCommitted || sent.DeliveryState != delivery.StateQueued {
		t.Fatal("native replacement could not queue the successor's actual confirmation code", err)
	}
	if _, err := workers.ProcessDeliveryOne(ctx, 0); err != nil {
		t.Fatal(err)
	}
	var raw string
	select {
	case raw = <-messages:
	case <-ctx.Done():
		t.Fatal("genuine replacement confirmation delivery unavailable")
	}
	caller.Request.Action = "identity.mfa.otp-verify"
	wrong := "000000"
	if raw == wrong {
		wrong = "000001"
	}
	wrongCode, err := proofauth.NewOneTimeCode(wrong)
	if err != nil {
		t.Fatal(err)
	}
	wrongCommand, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	check := mfa.OtpVerifyRequest{TenantID: request.TenantID, CommandID: wrongCommand, FactorID: successor, Code: wrongCode,
		Caller: caller, Origin: request.Origin, Network: request.Network, Enrollment: custody}
	beforeWrongCode := observeReferenceOTPReplacementProtected(t, ctx, f, request.TenantID, user)
	rejected, err := fixture.Confirmation.OtpVerify(ctx, check)
	if err == nil || rejected.Outcome == identity.CommitOutcomeCommitted || rejected.Enrollment.ID != "" || observeReferenceOTPReplacementProtected(t, ctx, f, request.TenantID, user) != beforeWrongCode {
		t.Fatal("wrong delivered successor code changed factor, recovery or session authority", err)
	}
	assertReferenceOTPReplacementNoCredential(t, rejected)
	assertSessionsPreserved("wrong confirmation code")
	check.CommandID, err = identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	check.Code, err = proofauth.NewOneTimeCode(raw)
	if err != nil {
		t.Fatal(err)
	}
	confirmed, err := fixture.Confirmation.OtpVerify(ctx, check)
	if err != nil || confirmed.Outcome != identity.CommitOutcomeCommitted || confirmed.Enrollment.ID != replacement.Enrollment.ID || confirmed.Enrollment.FactorMethod != "otp" {
		t.Fatal("actual delivered successor code did not commit replacement confirmation", err)
	}
	assertReferenceOTPReplacementNoCredential(t, confirmed)
	oldFinal := observeReferenceOTPReplacementFactor(t, ctx, f, request.TenantID, user, request.FactorID)
	newFinal := observeReferenceOTPReplacementFactor(t, ctx, f, request.TenantID, user, successor)
	if oldFinal.state != 3 || oldFinal.recipientFields != 0 || oldFinal.rowVersion != oldPending.rowVersion+1 || oldFinal.activeSets != 0 || oldFinal.retiredSets != 1 || oldFinal.codeDigest != before.codeDigest || oldFinal.codes != before.codes || oldFinal.unusedCodes != before.unusedCodes {
		t.Fatal("confirmed replacement did not retire exactly the predecessor and its original recovery set")
	}
	if newFinal.state != 2 || !newFinal.confirmed || newFinal.recipientDigest != before.recipientDigest || newFinal.recipientFields != 3 || newFinal.activeSets != 1 || newFinal.pendingSets != 0 || newFinal.retiredSets != 0 || newFinal.codes != fixture.RecoveryCodeCount || newFinal.codeDigest != newPending.codeDigest || newFinal.unusedCodes != newFinal.codes || newFinal.authorityVersion != before.authorityVersion+1 || newFinal.activeFactors != 1 || oldFinal.authorityVersion != newFinal.authorityVersion {
		t.Fatal("confirmed successor did not become the sole active factor with its original pending recovery material")
	}
	for _, cookies := range fixture.SourceCookies {
		if current := read(cookies); current.Authenticated || current.Session != nil || current.Principal != nil {
			t.Fatal("replacement confirmation retained an original saved user session")
		}
	}
	savedIDs := make([]string, len(originals))
	for i, original := range originals {
		savedIDs[i] = original.Session.ID
	}
	var stillActive, savedRevoked int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FILTER(WHERE state='active'),
 count(*) FILTER(WHERE session_id=ANY($3::text[]) AND state='revoked')
 FROM session_store.sessions WHERE tenant_id=$1 AND user_id=$2`, string(request.TenantID), string(user), savedIDs).Scan(&stillActive, &savedRevoked); err != nil || stillActive != 0 || savedRevoked != len(savedIDs) {
		t.Fatal("confirmation only invalidated authentication instead of persisting the required original-session revocation", err)
	}
	finalProtected := observeReferenceOTPReplacementProtected(t, ctx, f, request.TenantID, user)
	reconfirmed, err := fixture.Confirmation.OtpVerify(ctx, check)
	if err != nil || reconfirmed.Outcome != identity.CommitOutcomeCommitted || observeReferenceOTPReplacementProtected(t, ctx, f, request.TenantID, user) != finalProtected {
		t.Fatal("original confirmation replay changed its committed replacement effects", err)
	}
	assertReferenceOTPReplacementNoCredential(t, reconfirmed)
	check.CommandID, err = identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	reused, err := fixture.Confirmation.OtpVerify(ctx, check)
	if err == nil || reused.Outcome == identity.CommitOutcomeCommitted || reused.Enrollment.ID != "" || observeReferenceOTPReplacementProtected(t, ctx, f, request.TenantID, user) != finalProtected {
		t.Fatal("consumed successor code authorized another confirmation or session", err)
	}
	assertReferenceOTPReplacementNoCredential(t, reused)
	proveReferenceOTPReplacementSuccessorLogin(t, ctx, f, fixture.Features, workers, client, base, messages, request, successor)
}

func assertReferenceOTPReplacementNoCredential(t *testing.T, result mfa.OtpVerifyResult) {
	t.Helper()
	if _, err := result.Session.Session.Bindings(); err == nil || result.CSRFToken != (session.CSRFToken{}) || result.StepUpProof.Bindings().Proof.ID != "" {
		t.Fatal("OTP replacement confirmation disclosed login or action-proof authority")
	}
}

type referenceOTPReplacementFactor struct {
	state, recipientFields, activeFactors int
	pendingSets, activeSets, retiredSets  int
	codes, unusedCodes                    int
	rowVersion, authorityVersion          uint64
	predecessorVersion                    uint64
	predecessor, recipientDigest          string
	codeDigest                            string
	email, confirmed                      bool
}

func observeReferenceOTPReplacementFactor(t *testing.T, ctx context.Context, f liveStores, tenant identity.TenantID, user identity.UserID, factor mfa.FactorID) referenceOTPReplacementFactor {
	t.Helper()
	var result referenceOTPReplacementFactor
	var version, authority, predecessorVersion string
	err := f.pool.Raw().QueryRow(ctx, `SELECT f.state,f.row_version::text,a.version::text,a.active_factors,
 num_nonnulls(f.identifier_id,f.identifier_version,f.verification_version),f.channel='email',f.confirmed_at IS NOT NULL,
 COALESCE(f.replaces_factor_id,''),COALESCE(f.replaces_version::text,'0'),
 encode(sha256(convert_to(jsonb_build_array(f.identifier_id,f.identifier_version,f.verification_version)::text,'UTF8')),'hex'),
 (SELECT count(*) FROM identity_mfa.recovery_sets s WHERE s.tenant_id=f.tenant_id AND s.user_id=f.user_id AND s.factor_id=f.factor_id AND s.state=1),
 (SELECT count(*) FROM identity_mfa.recovery_sets s WHERE s.tenant_id=f.tenant_id AND s.user_id=f.user_id AND s.factor_id=f.factor_id AND s.state=2),
 (SELECT count(*) FROM identity_mfa.recovery_sets s WHERE s.tenant_id=f.tenant_id AND s.user_id=f.user_id AND s.factor_id=f.factor_id AND s.state=3),
 (SELECT count(*) FROM identity_mfa.recovery_sets s JOIN identity_mfa.recovery_codes c USING(tenant_id,set_id) WHERE s.tenant_id=f.tenant_id AND s.user_id=f.user_id AND s.factor_id=f.factor_id),
 (SELECT count(*) FROM identity_mfa.recovery_sets s JOIN identity_mfa.recovery_codes c USING(tenant_id,set_id) WHERE s.tenant_id=f.tenant_id AND s.user_id=f.user_id AND s.factor_id=f.factor_id AND c.consumed_at IS NULL),
 encode(sha256(convert_to(COALESCE((SELECT jsonb_agg(to_jsonb(c) ORDER BY c.set_id,c.code_index)::text FROM identity_mfa.recovery_sets s JOIN identity_mfa.recovery_codes c USING(tenant_id,set_id) WHERE s.tenant_id=f.tenant_id AND s.user_id=f.user_id AND s.factor_id=f.factor_id),'[]'),'UTF8')),'hex')
 FROM identity_mfa.otp_factors f JOIN identity_mfa.factor_authorities a USING(tenant_id,user_id)
 WHERE f.tenant_id=$1 AND f.user_id=$2 AND f.factor_id=$3`, string(tenant), string(user), string(factor)).Scan(
		&result.state, &version, &authority, &result.activeFactors, &result.recipientFields, &result.email, &result.confirmed,
		&result.predecessor, &predecessorVersion, &result.recipientDigest, &result.pendingSets, &result.activeSets, &result.retiredSets,
		&result.codes, &result.unusedCodes, &result.codeDigest)
	if err != nil {
		t.Fatal("observe the actual native OTP replacement factor and recovery state", err)
	}
	result.rowVersion, err = strconv.ParseUint(version, 10, 64)
	if err != nil || result.rowVersion == 0 {
		t.Fatal("native OTP replacement row version is malformed")
	}
	result.authorityVersion, err = strconv.ParseUint(authority, 10, 64)
	if err != nil || result.authorityVersion == 0 {
		t.Fatal("native OTP replacement authority version is malformed")
	}
	result.predecessorVersion, err = strconv.ParseUint(predecessorVersion, 10, 64)
	if err != nil {
		t.Fatal("native OTP replacement predecessor version is malformed")
	}
	return result
}

func observeReferenceOTPReplacementProtected(t *testing.T, ctx context.Context, f liveStores, tenant identity.TenantID, user identity.UserID) string {
	t.Helper()
	var digest string
	err := f.pool.Raw().QueryRow(ctx, `SELECT encode(sha256(convert_to(jsonb_build_object(
 'factors',(SELECT jsonb_agg(to_jsonb(r) ORDER BY r.factor_id) FROM identity_mfa.otp_factors r WHERE r.tenant_id=$1 AND r.user_id=$2),
 'authority',(SELECT to_jsonb(r) FROM identity_mfa.factor_authorities r WHERE r.tenant_id=$1 AND r.user_id=$2),
 'sets',(SELECT jsonb_agg(to_jsonb(r) ORDER BY r.set_id) FROM identity_mfa.recovery_sets r WHERE r.tenant_id=$1 AND r.user_id=$2),
 'codes',(SELECT jsonb_agg(to_jsonb(c) ORDER BY c.set_id,c.code_index) FROM identity_mfa.recovery_sets s JOIN identity_mfa.recovery_codes c USING(tenant_id,set_id) WHERE s.tenant_id=$1 AND s.user_id=$2),
 'proofs',(SELECT jsonb_agg(to_jsonb(r) ORDER BY r.proof_id) FROM identity_mfa.otp_factor_verifications r WHERE r.tenant_id=$1 AND r.user_id=$2),
 'effects',(SELECT jsonb_agg(to_jsonb(r) ORDER BY r.command_id) FROM identity_mfa.otp_factor_update_effects r WHERE r.tenant_id=$1 AND r.user_id=$2),
 'sessions',(SELECT jsonb_agg(to_jsonb(r) ORDER BY r.session_id) FROM session_store.sessions r WHERE r.tenant_id=$1 AND r.user_id=$2)
 )::text,'UTF8')),'hex')`, string(tenant), string(user)).Scan(&digest)
	if err != nil || len(digest) != 64 {
		t.Fatal("observe protected native replacement state without disclosing custody", err)
	}
	return digest
}
