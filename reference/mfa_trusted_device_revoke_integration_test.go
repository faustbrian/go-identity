//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"strconv"
	"testing"
	"time"

	bearerauth "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestReferenceTrustedDeviceRevokeFromRealSessionAndFreshTOTP(t *testing.T) {
	fixture := &referenceTrustedDeviceRevokeFixture{}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, activeStepUp: true,
		trustedDeviceRevokeStepUp: true, passwordMFA: true,
		passwordTOTPTrustedDevice: &referencePasswordTOTPTrustedDeviceFixture{trustRequested: true},
		trustedDeviceRevocation:   fixture,
	}, true)
	if !fixture.completed {
		t.Fatal("selected genuine enrollment fixture did not exercise device revocation")
	}
	if !fixture.ready {
		t.Fatal("selected device revocation graph did not pass actual server readiness after index cutover")
	}
}

type referenceTrustedDeviceRevokeContextKey struct{}

type referenceTrustedDeviceRevokeFixture struct {
	http          bool
	configuration *reference.StoreConfiguration
	dependencies  reference.ReferenceDependencies
	worker        deliverypg.WorkerConfig
	ready         bool
	completed     bool
}

func (p *referenceTrustedDeviceRevokeFixture) configure(t *testing.T, c *reference.StoreConfiguration, dependencies reference.ReferenceDependencies, worker deliverypg.WorkerConfig) {
	t.Helper()
	if c.MFAEnrollment == nil || c.MFAEnrollment.ActiveStepUp == nil || !c.MFAEnrollment.ActiveStepUp.TrustedDeviceRevoke || c.PasswordSignin == nil || c.PasswordSignin.TrustedDevice == nil {
		t.Fatal("device revocation requires genuine selected enrollment, step-up and trusted-device issuance owners")
	}
	// This journey crosses genuine TOTP periods for two logins and two proofs.
	// Keep its original primary eligible without changing clocks or native limits.
	c.MFAEnrollment.TrustedDeviceRevoke = &mfapg.TrustedDeviceRevokeConfig{MaximumAge: 3 * time.Minute}
	if p.http {
		p.configureHTTP(c)
	}
	p.configuration, p.dependencies, p.worker = c, dependencies, worker
}

func (p *referenceTrustedDeviceRevokeFixture) assertReadiness(t *testing.T, ctx context.Context, server *reference.Server) {
	t.Helper()
	if readiness := server.Readiness(ctx); !readiness.Ready {
		t.Fatal("selected device revocation server remained unready after native index cutover", readiness.Failures)
	}
	p.ready = true
}

func (p *referenceTrustedDeviceRevokeFixture) installIndexes(t *testing.T, ctx context.Context, stores reference.StoreSet, features reference.FeatureSet, pool *database.Pool) {
	t.Helper()
	if err := features.Initialize(ctx); err == nil {
		t.Fatal("selected device revocation initialized without its required concurrent indexes")
	}
	source, err := stores.MFATrustedDeviceRevocationIndexMigrationSource()
	if err != nil {
		t.Fatal(err)
	}
	history, err := source.Load(ctx)
	if err != nil || len(history) != 2 {
		t.Fatal("device revocation lost its two separate concurrent index stages", err)
	}
	for _, stage := range history {
		if stage.TransactionMode() != migrations.TransactionModeNone {
			t.Fatal("device revocation concurrent index entered transactional Reference history")
		}
	}
	db := stdlib.OpenDBFromPool(pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	backend, err = backend.ForNamespace(reference.MFATrustedDeviceRevocationIndexNamespace)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(source, backend)
	if err != nil {
		t.Fatal(err)
	}
	installed, err := runner.Up(ctx)
	if err != nil || len(installed.Records()) != 2 {
		t.Fatal("native runner did not install both required concurrent device indexes", err)
	}
	var ready int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM pg_catalog.pg_index
WHERE indexrelid IN('identity_mfa.mfa_trusted_device_active_scope'::regclass,'identity_mfa.mfa_trusted_device_revoked_command_scope'::regclass)
AND indisvalid AND indisready`).Scan(&ready); err != nil || ready != 2 {
		t.Fatal("native runner did not leave both selected device indexes ready and valid", err)
	}
}

// Every account, session, factor, device and signed proof is produced through
// the selected native public owners. Only the existing HTTPS fixture transport
// and its delivery provider are synthetic; no authentication row is seeded.
func (p *referenceTrustedDeviceRevokeFixture) prove(t *testing.T, ctx context.Context, stores liveStores, features reference.FeatureSet, client *http.Client, base, origin string, factor mfa.FactorID, secret []byte, bearer, csrfWire string) {
	t.Helper()
	service, err := features.MFATrustedDeviceRevocation()
	if err != nil {
		t.Fatal("selected native trusted-device revocation unavailable", err)
	}
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.ParseToken(bearer)
	if err != nil {
		t.Fatal("genuine source session credential unavailable")
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	current, err := sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
	if err != nil || !current.Authenticated {
		t.Fatal("genuine current source session unavailable", err)
	}
	owner, err := current.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	if !p.http {
		assertReferenceTrustedDeviceRevokeHTTPUnselected(t, ctx, client, base, origin, bearer, csrfWire, p.configuration)
	}
	first := issueReferenceTrustedDeviceRevokeDevice(t, ctx, stores, client, base, origin, factor, secret, owner.UserID)
	second := issueReferenceTrustedDeviceRevokeDevice(t, ctx, stores, client, base, origin, factor, secret, owner.UserID)
	if first == second {
		t.Fatal("independent genuine logins reused the same trusted-device identity")
	}
	siblingBefore := referenceTrustedDeviceRevokeRow(t, ctx, stores, second)
	proof := p.stepUp(t, ctx, stores, features, client, base, origin, factor, secret, bearer, csrfWire, owner)
	csrf, err := session.ParseCSRFToken(csrfWire)
	if err != nil {
		t.Fatal(err)
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	caller := referenceTrustedDeviceRevokeCaller(owner.UserID, "identity.mfa.trusted-device-revoke")
	request := mfa.TrustedDeviceRevokeRequest{TenantID: otpTenant, CommandID: command, DeviceID: first, FactorProof: proof.Proof,
		Session: bearerauth.NewBearerCredential(bearer), CSRFToken: csrf, Caller: caller, Origin: origin, Network: "127.0.0.1"}
	if err := request.Validate(); err != nil {
		t.Fatal("actual original session/factor request failed public validation", err)
	}
	execute := service.TrustedDeviceRevoke
	if p.http {
		cookie, err := p.configuration.Session.Native.Cookie.DeletionAttributes()
		if err != nil {
			t.Fatal(err)
		}
		execute = func(ctx context.Context, request mfa.TrustedDeviceRevokeRequest) (mfa.TrustedDeviceRevokeResult, error) {
			return invokeReferenceTrustedDeviceRevokeHTTP(t, ctx, client, base, origin, bearer, csrfWire, cookie.Name, request)
		}
		denied, err := invokeReferenceTrustedDeviceRevokeHTTP(t, ctx, client, base, origin, bearer, "", cookie.Name, request)
		var forbidden identity.ForbiddenError
		if !errors.As(err, &forbidden) || denied.Revocation.RevokedCount != 0 {
			t.Fatal("HTTP request without native synchronizer revoked a genuine trusted device")
		}
	}
	factorsBefore := referenceTrustedDeviceRevokeFactorState(t, ctx, stores, owner.UserID)
	result, err := execute(ctx, request)
	requireReferenceTrustedDeviceRevokeResult(t, result, err, command, 1, 1)
	requireReferenceTrustedDeviceRevokeTombstone(t, ctx, stores, first, command, 1)
	requireReferenceTrustedDeviceRevokeLifecycle(t, ctx, stores, owner.UserID, command, 1)
	firstAfter := referenceTrustedDeviceRevokeRow(t, ctx, stores, first)
	if referenceTrustedDeviceRevokeRow(t, ctx, stores, second) != siblingBefore || referenceTrustedDeviceRevokeFactorState(t, ctx, stores, owner.UserID) != factorsBefore {
		t.Fatal("one-device revocation changed the sibling device, TOTP replay state or factor authority")
	}
	requireReferenceTrustedDeviceRevokeProofUse(t, ctx, stores, proof.Proof.ID, command)
	replayed, err := execute(ctx, request)
	if err != nil || !reflect.DeepEqual(replayed, result) || referenceTrustedDeviceRevokeRow(t, ctx, stores, first) != firstAfter {
		t.Fatal("same-command retry changed original count, revision or tombstone", err)
	}
	requireReferenceTrustedDeviceRevokeLifecycle(t, ctx, stores, owner.UserID, command, 1)
	competing := request
	competing.CommandID, err = identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	competing.DeviceID = second
	denied, err := execute(ctx, competing)
	if err == nil || denied.Outcome == identity.CommitOutcomeCommitted || denied.Revocation.RevokedCount != 0 || referenceTrustedDeviceRevokeRow(t, ctx, stores, second) != siblingBefore {
		t.Fatal("consumed original signed factor proof authorized a second revocation", err)
	}
	if p.http {
		var conflict identity.ConflictError
		if !errors.As(err, &conflict) || conflict.CommandID != "" || denied.CommandID != "" || denied.Outcome != identity.CommitOutcomeInvalid {
			t.Fatal("HTTP did not preserve the pre-mutation conflict without a command receipt")
		}
	}
	requireReferenceTrustedDeviceRevokeProofUse(t, ctx, stores, proof.Proof.ID, command)

	// Obtain a later genuine code/proof, not a rewritten replay counter or clock.
	laterProof := p.stepUp(t, ctx, stores, features, client, base, origin, factor, secret, bearer, csrfWire, owner)
	later := request
	later.CommandID, err = identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	later.DeviceID, later.FactorProof = "", laterProof.Proof
	laterResult, err := execute(ctx, later)
	requireReferenceTrustedDeviceRevokeResult(t, laterResult, err, later.CommandID, 1, 2)
	requireReferenceTrustedDeviceRevokeTombstone(t, ctx, stores, second, later.CommandID, 2)
	requireReferenceTrustedDeviceRevokeLifecycle(t, ctx, stores, owner.UserID, later.CommandID, 2)
	if referenceTrustedDeviceRevokeRow(t, ctx, stores, first) != firstAfter {
		t.Fatal("later all-device revocation rewrote the original immutable tombstone")
	}
	requireReferenceTrustedDeviceRevokeProofUse(t, ctx, stores, laterProof.Proof.ID, later.CommandID)
	current, err = sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
	if err != nil || !current.Authenticated {
		t.Fatal("trusted-device revocation unexpectedly revoked the genuine source session", err)
	}

	// Fresh native graph construction drops request-local service custody. The
	// public recovery request contains only original scope and current policy
	// context, never a bearer, synchronizer, TOTP code or factor proof.
	restarted := p.restart(t, ctx)
	query := identity.RecoveryQuery{CommandID: command, TenantID: otpTenant, UserID: owner.UserID, ActorID: identity.ActorID(owner.UserID), ActorKind: authorization.SubjectUser, OperationID: "identity.mfa.trusted-device-revoke", RecordID: string(owner.UserID)}
	recovered, err := restarted.RecoverTrustedDeviceRevoke(ctx, query, caller)
	requireReferenceTrustedDeviceRevokeResult(t, recovered, err, command, 1, 1)
	if !reflect.DeepEqual(recovered, result) {
		t.Fatal("fresh-graph recovery replaced the original revision/count with current authority")
	}
	query.RecordID = "other-user"
	wrongScope, err := restarted.RecoverTrustedDeviceRevoke(ctx, query, caller)
	if err == nil || wrongScope.Revocation.RevokedCount != 0 {
		t.Fatal("changed recovery record scope disclosed original device history", err)
	}
	p.completed = true
}

func (p *referenceTrustedDeviceRevokeFixture) restart(t *testing.T, ctx context.Context) mfa.TrustedDeviceRevocationService {
	t.Helper()
	if p.configuration == nil {
		t.Fatal("selected original Reference configuration unavailable for restart")
	}
	graph, err := reference.ComposeStores(*p.configuration, p.dependencies)
	if err != nil {
		t.Fatal("fresh revocation graph unavailable", err)
	}
	t.Cleanup(func() {
		bounded, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if err := graph.Close(bounded); err != nil {
			t.Error("fresh revocation graph cleanup", err)
		}
	})
	providers, err := reference.ComposeProviders(graph)
	if err != nil {
		t.Fatal(err)
	}
	workers, err := reference.ComposeWorkers(graph, providers, p.worker)
	if err != nil {
		t.Fatal(err)
	}
	features, err := reference.ComposeFeatures(graph, providers, workers)
	if err != nil {
		t.Fatal(err)
	}
	if err := features.Initialize(ctx); err != nil {
		t.Fatal("fresh native graph did not accept already installed exact history", err)
	}
	service, err := features.MFATrustedDeviceRevocation()
	if err != nil {
		t.Fatal(err)
	}
	return service
}

func issueReferenceTrustedDeviceRevokeDevice(t *testing.T, ctx context.Context, stores liveStores, client *http.Client, base, origin string, factor mfa.FactorID, secret []byte, user identity.UserID) mfa.TrustedDeviceID {
	t.Helper()
	code := referenceTrustedDeviceRevokeNextCode(t, ctx, stores, factor, secret)
	invoke := func(path string, body any, cookies []*http.Cookie, variant string) (*http.Response, []byte) {
		t.Helper()
		wire, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(wire)
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, bytes.NewReader(wire))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Origin", origin)
		if variant != "" {
			request.Header.Set("X-MFA-Variant", variant)
		}
		for _, cookie := range cookies {
			request.AddCookie(cookie)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal("genuine trusted-device login transport unavailable")
		}
		data, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(data) > 16384 || response.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("genuine trusted-device login response invalid")
		}
		return response, data
	}
	response, data := invoke("/v1/session/preauth-issue", map[string]string{"method": "password"}, nil, "")
	var flow sessionhttp.PreAuthResponse
	if response.StatusCode != http.StatusOK || json.Unmarshal(data, &flow) != nil || !flow.Issued {
		t.Fatal("trusted-device login preauthentication unavailable", response.StatusCode)
	}
	clear(data)
	cookies := response.Cookies()
	response, data = invoke("/v1/password/signin", map[string]any{"flowID": flow.FlowID, "identifier": "registered@example.invalid", "password": "synthetic-registration-password", "callbackURL": origin + "/reset"}, cookies, "")
	var challenge passwordhttp.SigninResponse
	if response.StatusCode != http.StatusOK || json.Unmarshal(data, &challenge) != nil || !challenge.ChallengeRequired || challenge.SignedIn || response.Header.Get("X-MFA-Token") == "" {
		t.Fatal("trusted-device password primary did not require genuine MFA", response.StatusCode)
	}
	clear(data)
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	response, data = invoke("/v1/mfa/totp-verify", map[string]any{"commandID": command, "preAuthID": flow.FlowID, "challengeID": challenge.ChallengeID, "factorID": factor, "token": response.Header.Get("X-MFA-Token"), "code": code, "callbackURL": origin + "/reset", "trustDevice": true}, cookies, "password")
	defer clear(data)
	var completed struct {
		SignedIn      bool
		CommitOutcome string
		SessionID     string
	}
	if response.StatusCode != http.StatusOK || json.Unmarshal(data, &completed) != nil || !completed.SignedIn || completed.CommitOutcome != "committed" || completed.SessionID == "" || len(response.Cookies()) != 2 {
		t.Fatal("genuine password/TOTP completion did not issue a trusted device", response.StatusCode)
	}
	raw, err := base64.RawURLEncoding.DecodeString(string(command))
	if err != nil {
		t.Fatal(err)
	}
	var device string
	var original bool
	if err := stores.pool.Raw().QueryRow(ctx, `SELECT d.device_id,
d.state='active' AND d.version=1 AND d.session_id=$4 AND d.factor_id=$3
AND d.issuing_purpose='identity.mfa.totp-verify' AND c.state='committed'
FROM identity_mfa.trusted_devices d JOIN identity.commands c
ON c.tenant_id=d.tenant_id AND c.purpose=d.issuing_purpose AND c.command_id=d.issuing_command_id
WHERE d.tenant_id=$1 AND d.user_id=$2 AND d.issuing_command_id=$5`, otpTenant, string(user), string(factor), completed.SessionID, raw).Scan(&device, &original); err != nil || !original {
		t.Fatal("actual issued target lost its original committed session/factor/command binding", err)
	}
	return mfa.TrustedDeviceID(device)
}

func (p *referenceTrustedDeviceRevokeFixture) stepUp(t *testing.T, ctx context.Context, stores liveStores, features reference.FeatureSet, client *http.Client, base, origin string, factor mfa.FactorID, secret []byte, bearer, csrfWire string, owner session.SessionSpec) auth.ReauthenticationProof {
	t.Helper()
	codeWire := referenceTrustedDeviceRevokeNextCode(t, ctx, stores, factor, secret)
	code, err := auth.NewOneTimeCode(codeWire)
	if err != nil {
		t.Fatal(err)
	}
	csrf, err := session.ParseCSRFToken(csrfWire)
	if err != nil {
		t.Fatal(err)
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	var proof auth.ReauthenticationProof
	if p.http {
		cookie, err := p.configuration.Session.Native.Cookie.DeletionAttributes()
		if err != nil {
			t.Fatal(err)
		}
		proofID := proveReferenceActiveStepUpHTTP(t, ctx, client, base, origin, bearer, csrfWire, cookie.Name, command, factor, codeWire, "identity.mfa.trusted-device-revoke")
		if proofID != auth.ProofID(command) {
			t.Fatal("actual HTTPS step-up did not deliver the exact original native proof identity")
		}
	} else {
		service, err := features.MFAActiveStepUp()
		if err != nil {
			t.Fatal(err)
		}
		result, err := service.TotpVerify(ctx, mfa.TotpVerifyRequest{TenantID: otpTenant, CommandID: command, FactorID: factor, Code: code, Origin: origin, Network: "127.0.0.1",
			Caller: referenceTrustedDeviceRevokeCaller(owner.UserID, "identity.mfa.totp-verify"), StepUp: &mfa.TOTPAuthenticatedStepUp{Session: bearerauth.NewBearerCredential(bearer), CSRFToken: csrf, Purpose: "identity.mfa.trusted-device-revoke"}})
		proof = result.StepUpProof.Bindings()
		if err != nil || result.Outcome != identity.CommitOutcomeCommitted || proof.Proof.ID != auth.ProofID(command) || proof.Proof.Purpose != "identity.mfa.trusted-device-revoke" || proof.Proof.Method != "totp" || proof.SessionID != owner.SessionID || proof.SessionVersion != owner.Version {
			t.Fatal("actual active TOTP did not issue original revoke-purpose session-bound proof", err)
		}
	}
	source, err := mfapg.NewFactorVerificationSource(stores.pool, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := source.Reauthentication(ctx, auth.ProofID(command))
	if p.http {
		// HTTPS discloses only its real proof ID. Read the corresponding original
		// signed native record; do not reconstruct an authentication proof DTO.
		proof = signed.Proof
	}
	if err != nil || signed.Proof != proof || signed.CredentialID != string(factor) {
		t.Fatal("native original signed factor evidence unavailable", err)
	}
	if proof.Proof.ID != auth.ProofID(command) || proof.Proof.Purpose != "identity.mfa.trusted-device-revoke" || proof.Proof.Method != "totp" || proof.SessionID != owner.SessionID || proof.SessionVersion != owner.Version {
		t.Fatal("actual issued factor proof lost the original revoke-purpose session binding")
	}
	frame, err := signed.SigningBytes()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(frame)
	key := p.configuration.MFAEnrollment.ActiveStepUp.VerificationKeys[signed.KeyID]
	if !ed25519.Verify(key, frame, signed.Signature) {
		t.Fatal("revoke-purpose factor proof did not have its genuine native signature")
	}
	return proof
}

func referenceTrustedDeviceRevokeNextCode(t *testing.T, ctx context.Context, stores liveStores, factor mfa.FactorID, secret []byte) string {
	t.Helper()
	for {
		var now time.Time
		var previous *string
		if err := stores.pool.Raw().QueryRow(ctx, `SELECT clock_timestamp(),last_step::text FROM identity_mfa.totp_factors WHERE tenant_id=$1 AND factor_id=$2`, otpTenant, string(factor)).Scan(&now, &previous); err != nil {
			t.Fatal("actual enrolled factor replay state unavailable", err)
		}
		if previous == nil {
			return passwordMFAFixtureCode(secret, now.Add(30*time.Second))
		}
		last, err := strconv.ParseInt(*previous, 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		if now.Unix()/30+1 > last {
			return passwordMFAFixtureCode(secret, now.Add(30*time.Second))
		}
		// Wait outside protected SQL for the next genuinely admissible period.
		// Neither native skew/replay policy nor the database clock is modified.
		timer := time.NewTimer(time.Unix(last*30, 0).Add(100 * time.Millisecond).Sub(now))
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			t.Fatal("genuine factor proof did not reach a later replay period", ctx.Err())
		}
	}
}

func referenceTrustedDeviceRevokeCaller(user identity.UserID, action authorization.Action) authorization.DecisionContext {
	return authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{Tenant: otpTenant, Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(user)}, Action: action, Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(user)}, Environment: authorization.Environment{Time: time.Now().UTC()}}}
}

func requireReferenceTrustedDeviceRevokeResult(t *testing.T, result mfa.TrustedDeviceRevokeResult, err error, command identity.CommandID, count uint32, revision uint64) {
	t.Helper()
	if err != nil || result.Validate() != nil || result.CommandID != command || result.Outcome != identity.CommitOutcomeCommitted || result.Revocation.RevokedCount != count {
		t.Fatal("native revocation lost exact original command, committed count or outcome", err)
	}
	propagation, err := result.Revocation.Propagation.Bindings()
	if err != nil || propagation.CommandID != command || propagation.AuthorityVersion != revision || propagation.Status != identity.RevocationPending {
		t.Fatal("native revocation replaced original authority or fabricated completed propagation", err)
	}
}

func referenceTrustedDeviceRevokeRow(t *testing.T, ctx context.Context, stores liveStores, device mfa.TrustedDeviceID) string {
	t.Helper()
	var snapshot string
	if err := stores.pool.Raw().QueryRow(ctx, `SELECT to_jsonb(d)::text FROM identity_mfa.trusted_devices d WHERE tenant_id=$1 AND device_id=$2`, otpTenant, string(device)).Scan(&snapshot); err != nil {
		t.Fatal("native issued device unavailable", err)
	}
	return snapshot
}

func referenceTrustedDeviceRevokeFactorState(t *testing.T, ctx context.Context, stores liveStores, user identity.UserID) string {
	t.Helper()
	var snapshot string
	if err := stores.pool.Raw().QueryRow(ctx, `SELECT jsonb_build_array(
(SELECT to_jsonb(a) FROM identity_mfa.factor_authorities a WHERE tenant_id=$1 AND user_id=$2),
(SELECT jsonb_agg(to_jsonb(f) ORDER BY factor_id) FROM identity_mfa.totp_factors f WHERE tenant_id=$1 AND user_id=$2))::text`, otpTenant, string(user)).Scan(&snapshot); err != nil {
		t.Fatal(err)
	}
	return snapshot
}

func requireReferenceTrustedDeviceRevokeProofUse(t *testing.T, ctx context.Context, stores liveStores, proof auth.ProofID, command identity.CommandID) {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(string(command))
	if err != nil {
		t.Fatal(err)
	}
	var count int
	if err := stores.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity_mfa.factor_verifications
WHERE tenant_id=$1 AND proof_id=$2 AND used_command_id=$3 AND used_purpose='identity.mfa.trusted-device-revoke' AND used_at IS NOT NULL`, otpTenant, string(proof), raw).Scan(&count); err != nil || count != 1 {
		t.Fatal("genuine original factor proof did not retain exactly its committed consuming command", err)
	}
}

func requireReferenceTrustedDeviceRevokeTombstone(t *testing.T, ctx context.Context, stores liveStores, device mfa.TrustedDeviceID, command identity.CommandID, revision uint64) {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(string(command))
	if err != nil {
		t.Fatal(err)
	}
	var exact bool
	if err := stores.pool.Raw().QueryRow(ctx, `SELECT d.state='revoked' AND d.version=2 AND d.revoked_command_id=$3
AND d.revoked_purpose='identity.mfa.trusted-device-revoke' AND d.revocation_authority_version=$4::numeric AND c.state='committed'
FROM identity_mfa.trusted_devices d JOIN identity.commands c ON c.tenant_id=d.tenant_id AND c.purpose=d.revoked_purpose AND c.command_id=d.revoked_command_id
WHERE d.tenant_id=$1 AND d.device_id=$2`, otpTenant, string(device), raw, strconv.FormatUint(revision, 10)).Scan(&exact); err != nil || !exact {
		t.Fatal("actual issued device lost its exact original revocation tombstone", err)
	}
}

func requireReferenceTrustedDeviceRevokeLifecycle(t *testing.T, ctx context.Context, stores liveStores, user identity.UserID, command identity.CommandID, revision uint64) {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(string(command))
	if err != nil {
		t.Fatal(err)
	}
	var count int
	var payload []byte
	if err := stores.pool.Raw().QueryRow(ctx, `SELECT
(SELECT count(*) FROM public.identity_outbox_bindings WHERE tenant_id=$1 AND command_id=$2),
(SELECT m.payload FROM public.identity_outbox_bindings b JOIN public.outbox_messages m ON m.id=b.effect_id
 WHERE b.tenant_id=$1 AND b.command_id=$2 AND b.event_index=0 AND m.topic='trusted_device.revoked.v1')`, otpTenant, raw).Scan(&count, &payload); err != nil || count != 1 {
		t.Fatal("native revocation did not retain exactly one original trusted-device lifecycle event", err)
	}
	var lifecycle struct {
		CommandID     string `json:"command_id"`
		TenantID      string `json:"tenant_id"`
		UserID        string `json:"user_id"`
		OperationID   string `json:"operation_id"`
		SubjectType   string `json:"subject_type"`
		SubjectID     string `json:"subject_id"`
		BeforeVersion string `json:"before_version"`
		AfterVersion  string `json:"after_version"`
	}
	if json.Unmarshal(payload, &lifecycle) != nil || lifecycle.CommandID != string(command) || lifecycle.TenantID != otpTenant || lifecycle.UserID != string(user) || lifecycle.OperationID != "identity.mfa.trusted-device-revoke" || lifecycle.SubjectType != "user" || lifecycle.SubjectID != string(user) || lifecycle.BeforeVersion != strconv.FormatUint(revision-1, 10) || lifecycle.AfterVersion != strconv.FormatUint(revision, 10) {
		t.Fatal("trusted_device.revoked.v1 lost the exact original tenant, command, subject or revocation revision")
	}
}
