//go:build integration

package passwordpostgres

import (
	"bytes"
	"context"
	"encoding/base64"
	kernel "github.com/faustbrian/go-identity/postgres"
	"io/fs"
	"strings"
	"testing"
	"time"

	bearerauth "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	issuerpg "github.com/faustbrian/go-capability/postgres/identity"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	password "github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	"github.com/faustbrian/go-identity/username"
	primitive "github.com/faustbrian/go-password/v2"
	database "github.com/faustbrian/go-postgres"
)

func testPublicPasswordMFAChallenge(t *testing.T, ctx context.Context, pool *database.Pool, policy primitive.Policy, crypto *primitive.Service, hash primitive.EncodedHash, storage sessionpg.Config, profile sessionpg.IdentifierAdmissionConfig, disposePrimary bool) {
	t.Helper()
	_, c := publicSigninFixture(t, pool, policy, crypto, hash, storage, profile)
	base := mfapg.ContinuationMigrationSource{Base: mfapg.MigrationSource{Version: 1}, Version: 2}
	factors := mfapg.TOTPFactorMigrationSource{Base: base, Version: 3}
	history, err := (mfapg.PasswordContinuationMigrationSource{Base: factors, Version: 4}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range history[1:] {
		if _, err := pool.Raw().Exec(ctx, m.UpSQL()); err != nil {
			t.Fatal(err)
		}
	}
	// The MFA continuation reader reads the journal's preparation columns for
	// its OAuth origin branch, so a composed graph carries the kernel
	// preparation history; install its own step on top of this fixture's
	// kernel history.
	preparation, err := (kernel.PreparationMigrationSource{Base: kernel.MigrationSource{}, Version: 100}).Load(ctx)
	if err != nil || len(preparation) == 0 {
		t.Fatal("kernel preparation history", err)
	}
	if _, err := pool.Raw().Exec(ctx, preparation[len(preparation)-1].UpSQL()); err != nil {
		t.Fatal("kernel preparation step", err)
	}
	files, err := fs.ReadDir(issuerpg.Migrations(), ".")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		wire, err := fs.ReadFile(issuerpg.Migrations(), f.Name())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Raw().Exec(ctx, strings.Split(string(wire), "-- +migrations Down")[0]); err != nil {
			t.Fatal(err)
		}
	}
	seedCommand := func(purpose string) []byte {
		id, _ := identity.NewCommandID()
		raw, _ := base64.RawURLEncoding.DecodeString(string(id))
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES($1,$2,$3,$4,1,decode('01','hex'))`, raw, signinTestTenant, purpose, make([]byte, 32)); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES($1,$2,$3)`, raw, signinTestTenant, purpose); err != nil {
			t.Fatal(err)
		}
		return raw
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity_mfa.factor_authorities VALUES($1,$2,1,1,$3,'identity.password.signup')`, signinTestTenant, signinTestUser, seedCommand("identity.password.signup")); err != nil {
		t.Fatal(err)
	}
	factorID, _ := identity.NewCommandID()
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity_mfa.totp_factors(tenant_id,user_id,factor_id,state,enrollment_version,row_version,algorithm,digits,period_seconds,skew_steps,issuer,encrypted_secret,created_command_id,created_purpose,created_at,enrollment_expires_at,confirmed_at) VALUES($1,$2,$3,2,1,1,'SHA1',6,30,1,'test',decode('01','hex'),$4,'identity.mfa.enable',clock_timestamp(),clock_timestamp()+interval '5 minutes',clock_timestamp())`, signinTestTenant, signinTestUser, string(factorID), seedCommand("identity.mfa.enable")); err != nil {
		t.Fatal(err)
	}
	signing := bytes.Repeat([]byte{91}, 32)
	signer, _ := capability.NewHMACSHA256Signer("mfa-signing", signing)
	verifier, _ := capability.NewHMACSHA256Verifier(signing)
	keys, _ := capability.NewKeySet([]capability.Key{{Issuer: "https://identity.test", ID: "mfa-signing", Verifier: verifier}})
	mc := MFAChallengeConfig{Lifetime: time.Minute, MaxAttempts: 3, IssuerURL: "https://identity.test", Issuer: issuerpg.IssuerConfig{Crypto: capability.ServiceConfig{Issuer: "https://identity.test", Signer: signer, Resolver: keys, Clock: time.Now, Limits: capability.DefaultLimits()}, Audience: profile.Audience, CurrentReplayKeyVersion: 1, RetainedReplayKeys: map[uint32][32]byte{1: {92}}, PreparationTimeout: time.Second}, Custody: issuerpg.IssuancePreparationConfig{Deployment: "password-mfa-test", ActiveEnvelopeKey: "mfa-envelope", EnvelopeKeys: map[string][]byte{"mfa-envelope": bytes.Repeat([]byte{93}, 32)}, VerificationKeys: []issuerpg.PreparationVerificationKey{{ID: "mfa-signing", HMAC: signing}}, Clock: time.Now}}
	service, err := NewMFASigninService(pool, c, mc)
	if err != nil {
		t.Fatal("native MFA composition denied", err)
	}
	t.Run("bearer", func(t *testing.T) {
		bearer := c
		bearer.Transport, bearer.CSRFKey, bearer.Issuance.Cookie = password.BearerSignin, session.CSRFKey{}, session.CookiePolicy{}
		if got, err := NewMFASigninService(pool, bearer, mc); err != nil || got == nil {
			t.Fatal("bearer MFA composition under the single-factor bearer restrictions denied", err)
		}
		for name, mutate := range map[string]func(*SigninConfig){
			"CSRF key":      func(b *SigninConfig) { b.CSRFKey = c.CSRFKey },
			"cookie policy": func(b *SigninConfig) { b.Issuance.Cookie = c.Issuance.Cookie },
		} {
			candidate := bearer
			mutate(&candidate)
			if got, err := NewMFASigninService(pool, candidate, mc); err == nil || got != nil {
				t.Fatal("bearer MFA composition accepted cookie state", name)
			}
		}
		candidate := bearer
		candidate.Transport = password.SigninTransport(99)
		if got, err := NewMFASigninService(pool, candidate, mc); err == nil || got != nil {
			t.Fatal("MFA composition accepted an unknown transport")
		}
	})
	usernameConfig := c
	usernameConfig.Username, err = username.NewPolicy(username.ReferencePolicySpec())
	if err != nil {
		t.Fatal(err)
	}
	if mixed, err := NewMFASigninService(pool, usernameConfig, mc); err == nil || mixed != nil {
		t.Fatal("unsupported username/MFA selection admitted a service whose original username outcome cannot recover")
	}
	r, _, _, _ := nativeSigninFlow(t)
	r.TenantID, r.Caller.Request.Tenant, r.Caller.Request.Subject.ID = signinTestTenant, signinTestTenant, signinTestActor
	r.Device = "synthetic-device"
	r.PreAuthID, _ = identity.NewPreAuthTransactionID()
	now := time.Now().UTC().Truncate(time.Microsecond)
	b := session.PreAuthBinding{ID: r.PreAuthID, Intent: session.PreAuthIntent{TenantID: r.TenantID, Action: "identity.password.signin", Origin: r.Origin, CallbackURL: r.CallbackURL, Nonce: [32]byte{2}, Remember: r.Remember, PolicyID: c.PolicyID, PolicyVersion: 3}, IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute)}
	token, _ := session.ParseToken(r.Cookie.Token())
	digest, _ := token.PreAuthDigest(c.FlowKeys[0], b)
	flow, err := session.NewPreAuthTransaction(session.PreAuthTransactionSpec{Binding: b, Cookie: digest, Version: 1})
	if err != nil || sessionpg.InsertPreAuth(ctx, signinTestTx{pool}, storage, flow) != nil {
		t.Fatal("browser fixture rejected", err)
	}
	wrong := r
	wrong.Password, err = primitive.NewSecret([]byte("synthetic-wrong-password"))
	if err != nil {
		t.Fatal(err)
	}
	rejected, rejectionErr := service.Signin(ctx, wrong)
	wrong.Password.Destroy()
	if rejectionErr != nil || rejected.State != auth.SignInStateRejected || rejected.Validate() != nil || rejected.Challenge != (password.MFAChallengeResult{}) {
		t.Fatal("wrong password acquired continuation", rejectionErr)
	}
	var pending string
	if err := pool.Raw().QueryRow(ctx, `SELECT state FROM signin_sessions.preauth_transactions WHERE flow_id=$1`, string(r.PreAuthID)).Scan(&pending); err != nil || pending != "issued" {
		t.Fatal("wrong password consumed original browser", err)
	}
	result, err := service.Signin(ctx, r)
	if err != nil || result.State != auth.SignInStateChallengeRequired || result.Validate() != nil || result.SessionID != "" || result.Issuance.Token != (session.Token{}) || result.CSRFToken != (session.CSRFToken{}) {
		t.Fatal("password did not commit challenge-only outcome", err)
	}
	var sessions, primary, final, continuations, children int
	var flowState string
	if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM signin_sessions.sessions),(SELECT count(*) FROM identity_password.mfa_primary_records),(SELECT count(*) FROM identity_password.signin_records),(SELECT count(*) FROM identity_mfa.continuations),(SELECT count(*) FROM public.capability_identity_one_use),state FROM signin_sessions.preauth_transactions WHERE flow_id=$1`, string(r.PreAuthID)).Scan(&sessions, &primary, &final, &continuations, &children, &flowState); err != nil {
		t.Fatal(err)
	}
	if sessions != 0 || final != 0 || primary != 1 || continuations != 1 || children != 1 || flowState != "consumed" {
		t.Fatal("challenge split from protected effects", sessions, primary, final, continuations, children, flowState)
	}
	if result.Challenge.Proof == (capability.Proof{}) {
		t.Fatal("original commit lost challenge custody")
	}
	child, err := capability.NewService(mc.Issuer.Crypto)
	if err != nil {
		t.Fatal(err)
	}
	grant, err := child.Verify(ctx, result.Challenge.Proof, "identity.mfa.complete", profile.Audience)
	if err != nil {
		t.Fatal("actual signed child denied", err)
	}
	reader, _ := mfapg.NewContinuationReader(pool, time.Second)
	continuation, err := reader.Read(ctx, grant, mc.IssuerURL)
	if err != nil {
		t.Fatal("committed continuation not publicly readable", err)
	}
	scope, _ := continuation.Bindings()
	if scope.PrimaryProofID != auth.ProofID(result.Issuance.CommandID) || scope.SubjectID != identity.SubjectID(signinTestUser) || scope.SourcePreAuthID != r.PreAuthID {
		t.Fatal("primary/browser scope changed")
	}
	boundPrimary, err := service.ReadMFAPasswordPrimary(ctx, result.Challenge.Proof, continuation, flow, r.Caller)
	if err != nil || boundPrimary.Authentication.Proof.ID != scope.PrimaryProofID || boundPrimary.Authentication.Proof.Purpose != session.PasswordMFAPrimaryPurpose || boundPrimary.Authentication.CredentialVersion != 7 {
		t.Fatal("genuine password primary cannot reach completion", err)
	}
	if boundPrimary.Recipient.Validate() != nil || boundPrimary.Recipient.Suppressed || boundPrimary.Recipient.User.ID != signinTestUser || boundPrimary.Recipient.Identifier.Kind != identity.IdentifierEmail {
		t.Fatal("original signin recipient lost")
	}
	changedScope := scope
	changedScope.PrimaryProofDigest[0] ^= 1
	changedContinuation, err := mfa.NewPartialAuthContinuation(changedScope)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.ReadMFAPasswordPrimary(ctx, result.Challenge.Proof, changedContinuation, flow, r.Caller); err == nil {
		t.Fatal("retargeted primary scope admitted completion")
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE authorization_subject_authorities SET version=version+1 WHERE tenant_id=$1 AND policy_namespace=$2 AND subject_id=$3`, string(r.TenantID), c.Profile.PolicyNamespace, string(signinTestUser)); err != nil {
		t.Fatal(err)
	}
	if _, err := service.ReadMFAPasswordPrimary(ctx, result.Challenge.Proof, continuation, flow, r.Caller); err == nil {
		t.Fatal("original signed authorization epoch renewed")
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE authorization_subject_authorities SET version=version-1 WHERE tenant_id=$1 AND policy_namespace=$2 AND subject_id=$3`, string(r.TenantID), c.Profile.PolicyNamespace, string(signinTestUser)); err != nil {
		t.Fatal(err)
	}
	recovery := password.SigninRecoveryRequest{Recovery: result.Recovery, Cookie: r.Cookie, Caller: r.Caller, Origin: r.Origin, Network: r.Network, Device: r.Device}
	restarted, err := NewMFASigninService(pool, c, mc)
	if err != nil {
		t.Fatal(err)
	}
	recovered, err := restarted.RecoverSignin(ctx, recovery)
	if err != nil || recovered.State != auth.SignInStateChallengeRequired || recovered.Validate() != nil || recovered.Challenge.ID != result.Challenge.ID || recovered.Challenge.ExpiresAt != result.Challenge.ExpiresAt || recovered.Challenge.Proof != (capability.Proof{}) || recovered.SessionID != "" {
		t.Fatal("password-free challenge restart recovery failed", err)
	}
	foreign := recovery
	foreign.Cookie = bearerauth.NewBearerCredential(base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{94}, 32)))
	if denied, err := restarted.RecoverSignin(ctx, foreign); err == nil || denied.Challenge != (password.MFAChallengeResult{}) {
		t.Fatal("foreign browser acquired challenge history")
	}
	if disposePrimary {
		sibling := r
		siblingBinding := b
		siblingBinding.ID, err = identity.NewPreAuthTransactionID()
		if err != nil {
			t.Fatal(err)
		}
		sibling.PreAuthID = siblingBinding.ID
		siblingDigest, err := token.PreAuthDigest(c.FlowKeys[0], siblingBinding)
		if err != nil {
			t.Fatal(err)
		}
		siblingFlow, err := session.NewPreAuthTransaction(session.PreAuthTransactionSpec{Binding: siblingBinding, Cookie: siblingDigest, Version: 1})
		if err != nil || sessionpg.InsertPreAuth(ctx, signinTestTx{pool}, storage, siblingFlow) != nil {
			t.Fatal("cannot install the independent native browser flow", err)
		}
		other, err := service.Signin(ctx, sibling)
		if err != nil || other.State != auth.SignInStateChallengeRequired || other.Validate() != nil || other.Issuance.CommandID == result.Issuance.CommandID {
			t.Fatal("second original password MFA challenge did not commit", err)
		}
		testUserAnonymizeMFAPrimaryRecovery(t, ctx, pool, restarted, result, other.Issuance.CommandID, recovery, foreign, continuation, flow)
		return
	}
	fault := &signinCommitFault{marker: "identity_password.mfa_primary_records("}
	faultPool, err := database.Connect(ctx, database.Config{DSN: pool.Raw().Config().ConnConfig.ConnString(), MaxConns: 3, Configure: func(pc *database.PoolConfig) error { pc.ConnConfig.DialFunc = fault.dial; return nil }})
	if err != nil {
		t.Fatal(err)
	}
	if err := kernel.ResolveIssuancePrivacy(ctx, faultPool); err != nil {
		t.Fatal("resolve issuance privacy", err)
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if err := faultPool.Close(cleanup); err != nil {
			t.Error("fault pool cleanup failed")
		}
	}()
	faultService, err := NewMFASigninService(faultPool, c, mc)
	if err != nil {
		t.Fatal(err)
	}
	r.PreAuthID, _ = identity.NewPreAuthTransactionID()
	b.ID = r.PreAuthID
	b.IssuedAt = time.Now().UTC().Truncate(time.Microsecond)
	b.ExpiresAt = b.IssuedAt.Add(5 * time.Minute)
	digest, _ = token.PreAuthDigest(c.FlowKeys[0], b)
	flow, err = session.NewPreAuthTransaction(session.PreAuthTransactionSpec{Binding: b, Cookie: digest, Version: 1})
	if err != nil || sessionpg.InsertPreAuth(ctx, signinTestTx{pool}, storage, flow) != nil {
		t.Fatal(err)
	}
	ambiguous, ambiguousErr := faultService.Signin(ctx, r)
	if !fault.hit.Load() || ambiguousErr == nil || ambiguous.Issuance.CommitOutcome != identity.CommitOutcomeUnknown || ambiguous.Challenge.Proof != (capability.Proof{}) {
		t.Fatal("commit disconnect disclosed or lost ambiguity", ambiguousErr)
	}
	faultRecovery := password.SigninRecoveryRequest{Recovery: ambiguous.Recovery, Cookie: r.Cookie, Caller: r.Caller, Origin: r.Origin, Network: r.Network, Device: r.Device}
	settled, err := restarted.RecoverSignin(ctx, faultRecovery)
	if err != nil || settled.State != auth.SignInStateChallengeRequired || settled.Validate() != nil || settled.Challenge.Proof != (capability.Proof{}) || settled.Issuance.CommitOutcome != identity.CommitOutcomeCommitted {
		t.Fatal("ambiguous committed challenge cannot recover", err)
	}
	beforeFault := &signinCommitFault{before: true, marker: "identity_password.mfa_primary_records("}
	beforePool, err := database.Connect(ctx, database.Config{DSN: pool.Raw().Config().ConnConfig.ConnString(), MaxConns: 3, Configure: func(pc *database.PoolConfig) error { pc.ConnConfig.DialFunc = beforeFault.dial; return nil }})
	if err != nil {
		t.Fatal(err)
	}
	if err := kernel.ResolveIssuancePrivacy(ctx, beforePool); err != nil {
		t.Fatal("resolve issuance privacy", err)
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if err := beforePool.Close(cleanup); err != nil {
			t.Error("precommit fault pool cleanup failed")
		}
	}()
	beforeService, err := NewMFASigninService(beforePool, c, mc)
	if err != nil {
		t.Fatal(err)
	}
	r.PreAuthID, _ = identity.NewPreAuthTransactionID()
	b.ID = r.PreAuthID
	b.IssuedAt = time.Now().UTC().Truncate(time.Microsecond)
	b.ExpiresAt = b.IssuedAt.Add(5 * time.Minute)
	digest, _ = token.PreAuthDigest(c.FlowKeys[0], b)
	flow, err = session.NewPreAuthTransaction(session.PreAuthTransactionSpec{Binding: b, Cookie: digest, Version: 1})
	if err != nil || sessionpg.InsertPreAuth(ctx, signinTestTx{pool}, storage, flow) != nil {
		t.Fatal(err)
	}
	unsettled, unsettledErr := beforeService.Signin(ctx, r)
	if !beforeFault.hit.Load() || unsettledErr == nil || unsettled.Issuance.CommitOutcome != identity.CommitOutcomeUnknown || unsettled.Challenge.Proof != (capability.Proof{}) {
		t.Fatal("precommit disconnect lost ambiguity", unsettledErr)
	}
	unsettledRecovery := password.SigninRecoveryRequest{Recovery: unsettled.Recovery, Cookie: r.Cookie, Caller: r.Caller, Origin: r.Origin, Network: r.Network, Device: r.Device}
	waiting, err := restarted.RecoverSignin(ctx, unsettledRecovery)
	if err != nil || waiting.Issuance.CommitOutcome != identity.CommitOutcomeInProgress || waiting.Challenge != (password.MFAChallengeResult{}) || waiting.Validate() != nil {
		t.Fatal("live original lease was reexecuted or declared rollback", err)
	}
	// Simulate passage of the original lease in this disposable primary; do not
	// alter the outcome or any domain effect. Real recovery must reconcile owners.
	original, _ := base64.RawURLEncoding.DecodeString(string(unsettled.Issuance.CommandID))
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.commands SET lease_until=clock_timestamp()-interval '1 second' WHERE command_id=$1 AND state='pending'`, original); err != nil {
		t.Fatal(err)
	}
	aborted, abortErr := restarted.RecoverSignin(ctx, unsettledRecovery)
	if aborted.Issuance.CommitOutcome != identity.CommitOutcomeNotCommitted || aborted.Validate() != nil || aborted.Challenge != (password.MFAChallengeResult{}) {
		t.Fatal("expired uncommitted challenge did not reconcile", abortErr)
	}
	repeated, repeatedErr := restarted.RecoverSignin(ctx, unsettledRecovery)
	if repeated.Issuance.CommitOutcome != identity.CommitOutcomeNotCommitted || repeated.Validate() != nil || repeated.Challenge != (password.MFAChallengeResult{}) {
		t.Fatal("terminal failed challenge history lost on repeat", repeatedErr)
	}
	parameters := policy.Argon2idParameters()
	parameters.Time++
	strong, err := primitive.NewPolicy(primitive.PolicyConfig{Algorithm: primitive.Argon2id, Argon2id: parameters, Limits: policy.Limits()})
	if err != nil {
		t.Fatal(err)
	}
	strongCrypto, err := primitive.New(strong)
	if err != nil {
		t.Fatal(err)
	}
	dummy, err := strongCrypto.Hash(ctx, []byte("synthetic-dummy-only"))
	if err != nil {
		t.Fatal(err)
	}
	c.Repository.HashPolicy, c.Verifier.Primitive, c.Verifier.DummyHash = strong, strongCrypto, dummy
	upgrading, err := NewMFASigninService(pool, c, mc)
	if err != nil {
		t.Fatal(err)
	}
	r.PreAuthID, _ = identity.NewPreAuthTransactionID()
	b.ID = r.PreAuthID
	b.IssuedAt = time.Now().UTC().Truncate(time.Microsecond)
	b.ExpiresAt = b.IssuedAt.Add(5 * time.Minute)
	digest, _ = token.PreAuthDigest(c.FlowKeys[0], b)
	flow, err = session.NewPreAuthTransaction(session.PreAuthTransactionSpec{Binding: b, Cookie: digest, Version: 1})
	if err != nil || sessionpg.InsertPreAuth(ctx, signinTestTx{pool}, storage, flow) != nil {
		t.Fatal("upgrade flow rejected", err)
	}
	if _, err := pool.Raw().Exec(ctx, `ALTER TABLE public.outbox_messages ADD CONSTRAINT password_mfa_rollback_fixture CHECK(false) NOT VALID`); err != nil {
		t.Fatal(err)
	}
	denied, deniedErr := upgrading.Signin(ctx, r)
	// The rolled-back post-credential failure returns the wrong-password result.
	if !signinWrongPasswordResult(denied, deniedErr) || denied.Issuance.CommitOutcome != identity.CommitOutcomeNotCommitted || denied.Challenge.Proof != (capability.Proof{}) {
		t.Fatal("late failure did not withhold challenge", deniedErr)
	}
	var rolledBackVersion, rolledBackFlow string
	var retainedPrimaries int
	if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT version::text FROM identity_password.credentials WHERE tenant_id=$1 AND user_id=$2),(SELECT state FROM signin_sessions.preauth_transactions WHERE flow_id=$3),(SELECT count(*) FROM identity_password.mfa_primary_records)`, signinTestTenant, signinTestUser, string(r.PreAuthID)).Scan(&rolledBackVersion, &rolledBackFlow, &retainedPrimaries); err != nil {
		t.Fatal(err)
	}
	if rolledBackVersion != "7" || rolledBackFlow != "issued" || retainedPrimaries != 2 {
		t.Fatal("late failure split rehash, browser or primary persistence")
	}
	if _, err := pool.Raw().Exec(ctx, `ALTER TABLE public.outbox_messages DROP CONSTRAINT password_mfa_rollback_fixture`); err != nil {
		t.Fatal(err)
	}
	upgraded, err := upgrading.Signin(ctx, r)
	if err != nil || upgraded.State != auth.SignInStateChallengeRequired || upgraded.Validate() != nil {
		t.Fatal("hash upgrade lost MFA challenge", err)
	}
	var materialVersion, referenceVersion, primaryVersion string
	if err := pool.Raw().QueryRow(ctx, `SELECT p.version::text,r.version::text,(convert_from(m.record,'UTF8')::jsonb)->>'CredentialVersion' FROM identity_password.credentials p JOIN identity.credential_references r ON r.tenant_id=p.tenant_id AND r.user_id=p.user_id AND r.credential_id=p.credential_id JOIN identity_password.mfa_primary_records m ON m.tenant_id=p.tenant_id AND m.user_id=p.user_id WHERE p.tenant_id=$1 AND m.proof_id=$2`, signinTestTenant, string(upgraded.Issuance.CommandID)).Scan(&materialVersion, &referenceVersion, &primaryVersion); err != nil {
		t.Fatal(err)
	}
	if materialVersion != "8" || referenceVersion != "8" || primaryVersion != "8" {
		t.Fatal("challenge did not bind protected credential successor")
	}
	// Explicit OTP must not inherit the otherwise valid enrolled TOTP or a
	// verified email address. Missing selected-method storage fails closed.
	selected := mc
	selected.AllowedMethods = []string{"otp"}
	otpOnly, err := NewMFASigninService(pool, c, selected)
	if err != nil {
		t.Fatal("explicit OTP configuration unavailable", err)
	}
	otpRequest := r
	otpRequest.PreAuthID, _ = identity.NewPreAuthTransactionID()
	otpBinding := b
	otpBinding.ID = otpRequest.PreAuthID
	otpBinding.IssuedAt = time.Now().UTC().Truncate(time.Microsecond)
	otpBinding.ExpiresAt = otpBinding.IssuedAt.Add(5 * time.Minute)
	otpDigest, _ := token.PreAuthDigest(c.FlowKeys[0], otpBinding)
	otpFlow, err := session.NewPreAuthTransaction(session.PreAuthTransactionSpec{Binding: otpBinding, Cookie: otpDigest, Version: 1})
	if err != nil || sessionpg.InsertPreAuth(ctx, signinTestTx{pool}, storage, otpFlow) != nil {
		t.Fatal("selected-method browser fixture unavailable", err)
	}
	unsupported, _ := otpOnly.Signin(ctx, otpRequest)
	if unsupported.State == auth.SignInStateChallengeRequired || unsupported.State == auth.SignInStateAuthenticated || unsupported.Challenge.Proof != (capability.Proof{}) || unsupported.SessionID != "" {
		t.Fatal("selected OTP borrowed unrelated TOTP or verified-address authority")
	}
	if err := pool.Raw().QueryRow(ctx, `SELECT state FROM signin_sessions.preauth_transactions WHERE flow_id=$1`, string(otpRequest.PreAuthID)).Scan(&pending); err != nil || pending != "issued" {
		t.Fatal("unavailable OTP authority consumed original browser", err)
	}
	// An explicit known-empty successor may select ordinary password signin;
	// an absent row must never stand in for this authoritative transition.
	if _, err := pool.Raw().Exec(ctx, `WITH removed AS (UPDATE identity_mfa.factor_authorities SET version=2,active_factors=0 WHERE tenant_id=$1 AND user_id=$2 RETURNING tenant_id,user_id) UPDATE identity_mfa.totp_factors SET state=3,encrypted_secret=NULL,last_step=NULL WHERE (tenant_id,user_id) IN (SELECT tenant_id,user_id FROM removed)`, signinTestTenant, signinTestUser); err != nil {
		t.Fatal(err)
	}
	r.PreAuthID, _ = identity.NewPreAuthTransactionID()
	b.ID = r.PreAuthID
	b.IssuedAt = time.Now().UTC().Truncate(time.Microsecond)
	b.ExpiresAt = b.IssuedAt.Add(5 * time.Minute)
	digest, _ = token.PreAuthDigest(c.FlowKeys[0], b)
	flow, err = session.NewPreAuthTransaction(session.PreAuthTransactionSpec{Binding: b, Cookie: digest, Version: 1})
	if err != nil || sessionpg.InsertPreAuth(ctx, signinTestTx{pool}, storage, flow) != nil {
		t.Fatal(err)
	}
	ordinary, err := upgrading.Signin(ctx, r)
	if err != nil || ordinary.State != auth.SignInStateAuthenticated || ordinary.Challenge != (password.MFAChallengeResult{}) || ordinary.Validate() != nil {
		t.Fatal("known-empty native MFA selection lost SFA compatibility", err)
	}
	testPasswordOTPChallengeSelection(t, ctx, pool, c, mc, r, factors)
}

// Factor rows are deliberate authoritative storage fixtures, not a replacement
// OTP verifier. This proves public password challenge selection only; actual
// OTP delivery, comparison and session completion have separate journeys.
func testPasswordOTPChallengeSelection(t *testing.T, ctx context.Context, pool *database.Pool, c SigninConfig, mc MFAChallengeConfig, request password.SigninRequest, factors mfapg.TOTPFactorMigrationSource) {
	t.Helper()
	recovery := mfapg.RecoveryMigrationSource{Base: mfapg.PasswordContinuationMigrationSource{Base: factors, Version: 4}, Version: 5}
	references := mfapg.FactorReferenceMigrationSource{Base: recovery, Version: 6}
	history, err := (mfapg.OTPFactorMigrationSource{Base: references, Version: 7}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, migration := range history[len(history)-3:] {
		if _, err := pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
			t.Fatal("selected OTP history unavailable", err)
		}
	}
	seedCommand := func(purpose string) []byte {
		id, _ := identity.NewCommandID()
		raw, _ := base64.RawURLEncoding.DecodeString(string(id))
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES($1,$2,$3,$4,1,decode('01','hex'))`, raw, signinTestTenant, purpose, make([]byte, 32)); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES($1,$2,$3)`, raw, signinTestTenant, purpose); err != nil {
			t.Fatal(err)
		}
		return raw
	}
	factor, _ := identity.NewCommandID()
	created, activated := seedCommand("identity.mfa.enable"), seedCommand("identity.mfa.otp-verify")
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity_mfa.factor_authorities SET version=3,active_factors=1 WHERE tenant_id=$1 AND user_id=$2`, signinTestTenant, signinTestUser); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity_mfa.otp_factors(tenant_id,user_id,factor_id,state,enrollment_version,row_version,channel,identifier_id,identifier_version,verification_version,created_command_id,created_purpose,created_at,enrollment_expires_at,confirmed_at,activation_command_id,activation_before_version,activation_authority_before)
VALUES($1,$2,$3,2,1,2,'email','email',1,1,$4,'identity.mfa.enable',clock_timestamp(),clock_timestamp()+interval '5 minutes',clock_timestamp(),$5,1,2)`, signinTestTenant, signinTestUser, string(factor), created, activated); err != nil {
		t.Fatal("confirmed OTP storage fixture unavailable", err)
	}
	mc.AllowedMethods = []string{"otp"}
	service, err := NewMFASigninService(pool, c, mc)
	if err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []string{"confirmed", "stale-recipient", "unverified-recipient"} {
		if scenario == "stale-recipient" {
			_, err = pool.Raw().Exec(ctx, `UPDATE identity_mfa.otp_factors SET identifier_version=2 WHERE tenant_id=$1 AND factor_id=$2`, signinTestTenant, string(factor))
		} else if scenario == "unverified-recipient" {
			_, err = pool.Raw().Exec(ctx, `UPDATE identity_mfa.otp_factors SET identifier_version=1 WHERE tenant_id=$1 AND factor_id=$2;`, signinTestTenant, string(factor))
			if err == nil {
				_, err = pool.Raw().Exec(ctx, `UPDATE identity.identifiers SET verified=false,is_primary=false,verification_state=1,verified_at=NULL WHERE tenant_id=$1 AND identifier_id='email'`, signinTestTenant)
			}
		}
		if err != nil {
			t.Fatal(err)
		}
		r := request
		r.PreAuthID, _ = identity.NewPreAuthTransactionID()
		at := time.Now().UTC().Truncate(time.Microsecond)
		binding := session.PreAuthBinding{ID: r.PreAuthID, Intent: session.PreAuthIntent{TenantID: r.TenantID, Action: "identity.password.signin", Origin: r.Origin, CallbackURL: r.CallbackURL, Nonce: [32]byte{2}, Remember: r.Remember, PolicyID: c.PolicyID, PolicyVersion: 3}, IssuedAt: at, ExpiresAt: at.Add(5 * time.Minute)}
		token, _ := session.ParseToken(r.Cookie.Token())
		digest, _ := token.PreAuthDigest(c.FlowKeys[0], binding)
		flow, flowErr := session.NewPreAuthTransaction(session.PreAuthTransactionSpec{Binding: binding, Cookie: digest, Version: 1})
		if flowErr != nil || sessionpg.InsertPreAuth(ctx, signinTestTx{pool}, c.Session, flow) != nil {
			t.Fatal("OTP password browser fixture unavailable", flowErr)
		}
		out, callErr := service.Signin(ctx, r)
		var state string
		if err := pool.Raw().QueryRow(ctx, `SELECT state FROM signin_sessions.preauth_transactions WHERE flow_id=$1`, string(r.PreAuthID)).Scan(&state); err != nil {
			t.Fatal(err)
		}
		if scenario != "confirmed" {
			if out.State == auth.SignInStateAuthenticated || out.State == auth.SignInStateChallengeRequired || out.Challenge.Proof != (capability.Proof{}) || state != "issued" {
				t.Fatal("changed OTP recipient acquired primary continuation")
			}
			continue
		}
		if callErr != nil || out.State != auth.SignInStateChallengeRequired || out.Validate() != nil || state != "consumed" || out.SessionID != "" || out.Issuance.Token != (session.Token{}) {
			t.Fatal("confirmed selected OTP failed native password challenge", callErr)
		}
		verifier, _ := capability.NewService(mc.Issuer.Crypto)
		grant, err := verifier.Verify(ctx, out.Challenge.Proof, "identity.mfa.complete", c.Profile.Audience)
		if err != nil {
			t.Fatal(err)
		}
		reader, _ := mfapg.NewContinuationReader(pool, time.Second)
		continuation, err := reader.Read(ctx, grant, mc.IssuerURL)
		scope, scopeErr := continuation.Bindings()
		if err != nil || scopeErr != nil || len(scope.AllowedMethods) != 1 || scope.AllowedMethods[0] != "otp" || scope.SourcePreAuthID != r.PreAuthID || scope.FactorVersion != 3 {
			t.Fatal("signed OTP child changed explicit method/browser/authority", err)
		}
		otpReader, err := mfapg.NewOTPFactorReader(pool, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		snapshot, err := otpReader.Read(ctx, grant, mc.IssuerURL, string(factor))
		if err != nil {
			t.Fatal("actual OTP child cannot resolve confirmed factor recipient", err)
		}
		metadata, err := snapshot.Metadata()
		if err != nil || metadata.UserID != signinTestUser || metadata.FactorID != string(factor) || metadata.IdentifierID != "email" || metadata.IdentifierVersion != 1 || metadata.VerificationVersion != 1 || metadata.FactorAuthorityVersion != 3 || metadata.ContinuationID != scope.ID {
			t.Fatal("OTP factor reader changed original child/recipient fence", err)
		}
		foreign, _ := identity.NewCommandID()
		if _, err := otpReader.Read(ctx, grant, mc.IssuerURL, string(foreign)); err == nil {
			t.Fatal("actual child resolved an unowned OTP factor")
		}
	}
	testPasswordSecurityKeyChallengeSelection(t, ctx, pool, c, mc, request, mfapg.OTPFactorMigrationSource{Base: references, Version: 7})
}

// Security-key rows are storage fixtures, not an assertion verifier. This
// proves only which methods a password continuation offers: security-key
// exactly when the account holds a key confirmed at the locked generation.
func testPasswordSecurityKeyChallengeSelection(t *testing.T, ctx context.Context, pool *database.Pool, c SigninConfig, mc MFAChallengeConfig, request password.SigninRequest, otp mfapg.OTPFactorMigrationSource) {
	t.Helper()
	if _, err := mfapg.ReadPasswordSigninSecurityKey(ctx, pool, signinTestTenant, signinTestUser, 3, time.Second); err == nil {
		t.Fatal("absent security-key storage read as no key")
	}
	history, err := (mfapg.SecurityKeyFactorMigrationSource{Base: mfapg.SecurityKeyEnrollmentMigrationSource{Base: otp, Version: 8}, IndexVersion: 9, Version: 10}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, migration := range history[len(history)-3:] {
		if _, err := pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
			t.Fatal("selected security-key history unavailable", err)
		}
	}
	seedCommand := func(purpose string) []byte {
		id, _ := identity.NewCommandID()
		raw, _ := base64.RawURLEncoding.DecodeString(string(id))
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES($1,$2,$3,$4,1,decode('01','hex'))`, raw, signinTestTenant, purpose, make([]byte, 32)); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES($1,$2,$3)`, raw, signinTestTenant, purpose); err != nil {
			t.Fatal(err)
		}
		return raw
	}
	// The OTP selection left the email recipient unverified; restore it so
	// the confirmed OTP factor is the account's other method again.
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.identifiers SET verified=true,is_primary=true,verification_state=2,verified_at=clock_timestamp() WHERE tenant_id=$1 AND identifier_id='email'`, signinTestTenant); err != nil {
		t.Fatal(err)
	}
	mc.AllowedMethods = []string{"otp", "security-key"}
	service, err := NewMFASigninService(pool, c, mc)
	if err != nil {
		t.Fatal(err)
	}
	signin := func() (password.SigninResult, string, []string) {
		t.Helper()
		r := request
		r.PreAuthID, _ = identity.NewPreAuthTransactionID()
		at := time.Now().UTC().Truncate(time.Microsecond)
		binding := session.PreAuthBinding{ID: r.PreAuthID, Intent: session.PreAuthIntent{TenantID: r.TenantID, Action: "identity.password.signin", Origin: r.Origin, CallbackURL: r.CallbackURL, Nonce: [32]byte{3}, Remember: r.Remember, PolicyID: c.PolicyID, PolicyVersion: 3}, IssuedAt: at, ExpiresAt: at.Add(5 * time.Minute)}
		token, _ := session.ParseToken(r.Cookie.Token())
		digest, _ := token.PreAuthDigest(c.FlowKeys[0], binding)
		flow, flowErr := session.NewPreAuthTransaction(session.PreAuthTransactionSpec{Binding: binding, Cookie: digest, Version: 1})
		if flowErr != nil || sessionpg.InsertPreAuth(ctx, signinTestTx{pool}, c.Session, flow) != nil {
			t.Fatal("security-key password browser fixture unavailable", flowErr)
		}
		out, _ := service.Signin(ctx, r)
		var state string
		if err := pool.Raw().QueryRow(ctx, `SELECT state FROM signin_sessions.preauth_transactions WHERE flow_id=$1`, string(r.PreAuthID)).Scan(&state); err != nil {
			t.Fatal(err)
		}
		if out.State != auth.SignInStateChallengeRequired {
			return out, state, nil
		}
		verifier, _ := capability.NewService(mc.Issuer.Crypto)
		grant, err := verifier.Verify(ctx, out.Challenge.Proof, "identity.mfa.complete", c.Profile.Audience)
		if err != nil {
			t.Fatal(err)
		}
		reader, _ := mfapg.NewContinuationReader(pool, time.Second)
		continuation, err := reader.Read(ctx, grant, mc.IssuerURL)
		scope, scopeErr := continuation.Bindings()
		if err != nil || scopeErr != nil {
			t.Fatal("password continuation unreadable", err, scopeErr)
		}
		return out, state, scope.AllowedMethods
	}
	// No key: the continuation keeps OTP and never offers security-key.
	if present, err := mfapg.ReadPasswordSigninSecurityKey(ctx, pool, signinTestTenant, signinTestUser, 3, time.Second); err != nil || present {
		t.Fatal("an account without a key read as holding one", present, err)
	}
	if out, state, methods := signin(); out.State != auth.SignInStateChallengeRequired || state != "consumed" || len(methods) != 1 || methods[0] != "otp" {
		t.Fatal("an account without a key was offered security-key or lost OTP", out.State, state, methods)
	}
	factor, _ := identity.NewCommandID()
	created, activated := seedCommand("identity.mfa.security-key-register-options"), seedCommand("identity.mfa.security-key-register-verify")
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity_mfa.security_key_enrollments(tenant_id,user_id,factor_id,row_version,authority_version,rp_id,origin,rp_version,user_handle,created_command_id,created_purpose,created_at,expires_at)
VALUES($1,$2,$3,1,2,'example.com','https://login.example.com',1,decode(repeat('09',32),'hex'),$4,'identity.mfa.security-key-register-options',clock_timestamp()-interval '9 minutes',clock_timestamp()-interval '8 minutes')`, signinTestTenant, signinTestUser, string(factor), created); err != nil {
		t.Fatal("security-key enrollment fixture unavailable", err)
	}
	// A key confirmed at a later generation than the locked one never counts.
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity_mfa.security_key_factors(tenant_id,user_id,factor_id,row_version,credential_id,authority_before,activation_command_id,activation_purpose,confirmed_at)
VALUES($1,$2,$3,2,'\x6b6579',3,$4,'identity.mfa.security-key-register-verify',clock_timestamp()-interval '7 minutes')`, signinTestTenant, signinTestUser, string(factor), activated); err != nil {
		t.Fatal("security-key factor fixture unavailable", err)
	}
	if present, err := mfapg.ReadPasswordSigninSecurityKey(ctx, pool, signinTestTenant, signinTestUser, 3, time.Second); err != nil || present {
		t.Fatal("a key confirmed after the generation counted", present, err)
	}
	if _, _, methods := signin(); len(methods) != 1 || methods[0] != "otp" {
		t.Fatal("a later-generation key was offered", methods)
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity_mfa.security_key_factors SET authority_before=2 WHERE tenant_id=$1 AND factor_id=$2`, signinTestTenant, string(factor)); err != nil {
		t.Fatal(err)
	}
	if present, err := mfapg.ReadPasswordSigninSecurityKey(ctx, pool, signinTestTenant, signinTestUser, 3, time.Second); err != nil || !present {
		t.Fatal("a key confirmed at the generation was not read", present, err)
	}
	if present, err := mfapg.ReadPasswordSigninSecurityKey(ctx, pool, signinTestTenant, signinTestUser, 4, time.Second); err != nil || present {
		t.Fatal("a stale generation read a key", present, err)
	}
	if out, state, methods := signin(); out.State != auth.SignInStateChallengeRequired || state != "consumed" || len(methods) != 2 || methods[0] != "otp" || methods[1] != "security-key" {
		t.Fatal("an account with a confirmed key was not offered security-key", out.State, state, methods)
	}
	// The key is removed after the pre-read offered it, before the protected
	// Work: the fence under the locked generation refuses the continuation.
	if _, err := pool.Raw().Exec(ctx, `CREATE FUNCTION public.remove_security_key_fixture() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN DELETE FROM identity_mfa.security_key_factors WHERE tenant_id=NEW.tenant_id; RETURN NEW; END $$;
CREATE TRIGGER remove_security_key_fixture AFTER INSERT ON identity.commands FOR EACH ROW WHEN (NEW.purpose='identity.password.signin') EXECUTE FUNCTION public.remove_security_key_fixture()`); err != nil {
		t.Fatal(err)
	}
	if out, state, _ := signin(); out.State == auth.SignInStateChallengeRequired || out.State == auth.SignInStateAuthenticated || out.Challenge.Proof != (capability.Proof{}) || state != "issued" {
		t.Fatal("a continuation offered a key removed under the lock", out.State, state)
	}
	if _, err := pool.Raw().Exec(ctx, `DROP TRIGGER remove_security_key_fixture ON identity.commands; DROP FUNCTION public.remove_security_key_fixture()`); err != nil {
		t.Fatal(err)
	}
	// With the key gone, the next sign-in keeps OTP only.
	if _, _, methods := signin(); len(methods) != 1 || methods[0] != "otp" {
		t.Fatal("a removed key was still offered", methods)
	}
}
