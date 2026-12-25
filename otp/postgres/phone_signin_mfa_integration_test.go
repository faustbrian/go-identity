//go:build integration

package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io/fs"
	"net/http"
	"strings"
	"testing"
	"time"

	bearerauth "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	issuerpg "github.com/faustbrian/go-capability/postgres/identity"
	"github.com/faustbrian/go-capability/v2"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/phone"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/jackc/pgx/v5"
)

type phoneMFAScenario struct {
	mode string
	// crossAccount runs the continuation mode, then a second account's own
	// SMS sign-in in the same database, and mixes their artifacts.
	crossAccount bool
}

// Two accounts sign in by SMS up to the TOTP step in one database. A
// continuation for one account never rebuilds its SMS primary with the other
// account's browser, child proof or continuation, and nothing is written.
func TestNativePhoneMFASigninCrossAccountPostgres(t *testing.T) {
	testPublicSendPostgresScenario(t, false, false, &publicSigninScenario{anonymous: true, phoneMFA: &phoneMFAScenario{mode: "continuation", crossAccount: true}})
}

func TestNativePhoneMFASigninPostgres(t *testing.T) {
	for _, mode := range []string{"continuation", "wrong-code", "known-empty-wrong-code", "foreign-cookie", "stale-factor", "rollback", "known-empty", "ordinary-known-empty", "ordinary-enrolled", "enrolled-no-totp"} {
		t.Run(mode, func(t *testing.T) {
			testPublicSendPostgresScenario(t, false, false, &publicSigninScenario{anonymous: true, phoneMFA: &phoneMFAScenario{mode: mode}})
		})
	}
}

// Reuse actual public Send, encrypted captured SMS, native OTP/pre-auth,
// capability, MFA, audit and lifecycle owners. Only the pre-existing account,
// browser and independent enrolled TOTP state are native-schema fixtures; they
// are not proof that an SMS submission or second factor authenticated.
func testNativePhoneMFASignin(t *testing.T, ctx context.Context, db *pgx.Conn, pool *database.Pool, config SendConfig, crypto *envelope.Service, remember session.RememberPolicy, scenario phoneMFAScenario) {
	t.Helper()
	const tenant, user = "AAAAAAAAAAAAAAAAAAAAAQ", "AAAAAAAAAAAAAAAAAAAAAg"
	base := mfapg.TOTPFactorMigrationSource{Base: mfapg.ContinuationMigrationSource{Base: mfapg.MigrationSource{Version: 1}, Version: 2}, Version: 3}
	origins := mfapg.PhoneOTPContinuationMigrationSource{Base: base, Version: 4, ValidationVersion: 5}
	sessionIssue := sessionpg.IssueMigrationSource{Base: sessionpg.RevocationMigrationSource{Base: sessionpg.MigrationSource{Schema: "session_store", Version: 200}, Version: 202}, Version: 203}
	for _, source := range []migrations.Source{
		ConsumingMigrationSource{Schema: "otp_store", Version: 104},
		sessionIssue,
		sessionpg.PreAuthReleaseMigrationSource{Schema: "session_store", Version: 204},
		sessionpg.CSRFMigrationSource{Schema: "session_store", Version: 205},
		sessionpg.OTPMigrationSource{Schema: "session_store", Version: 206},
		sessionpg.OTPIssueMigrationSource{Schema: "session_store", Version: 207},
		// The selected phone session purpose follows the installed history.
		sessionpg.PasswordSigninMigrationSource{Schema: "session_store", Version: 208},
		sessionpg.PhoneOTPSigninMigrationSource{Schema: "session_store", Version: 209, Predecessor: sessionpg.UsernameSigninAfterPassword},
		mfapg.PhoneOTPMFAConfirmedTOTPIndexMigrationSource{Base: origins, Version: 6},
	} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, stage := range history {
			if stage.Version() == 200 {
				continue
			}
			if _, err := db.Exec(ctx, stage.UpSQL()); err != nil {
				t.Fatal("selected native phone-MFA migration", stage.Name(), err)
			}
		}
	}
	files, err := fs.ReadDir(issuerpg.Migrations(), ".")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range files {
		wire, err := fs.ReadFile(issuerpg.Migrations(), entry.Name())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(ctx, strings.Split(string(wire), "-- +migrations Down")[0]); err != nil {
			t.Fatal(err)
		}
	}
	normalization, err := (kernel.IdentifierNormalizationMigrationSource{Base: kernel.MigrationSource{}, Version: 1800}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, normalization[len(normalization)-1].UpSQL()); err != nil {
		t.Fatal(err)
	}
	policy, err := phone.NewNumberPolicy(phone.NumberPolicySpec{Profile: phone.CurrentNumberProfile(), MaximumInputBytes: 64})
	if err != nil {
		t.Fatal(err)
	}
	number, err := policy.Canonicalize(ctx, "+12025550123")
	if err != nil {
		t.Fatal(err)
	}
	profile := policy.Profile()
	if _, err := db.Exec(ctx, `UPDATE identity.identifiers SET kind='phone',canonical_value='+12025550123',normalization_profile=$1,normalization_version=$2`, profile.ID, int64(profile.Version)); err != nil {
		t.Fatal(err)
	}
	seedCommand := func(purpose string) []byte {
		t.Helper()
		id, _ := identity.NewCommandID()
		raw, _ := base64.RawURLEncoding.DecodeString(string(id))
		if _, err := db.Exec(ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES($1,$2,$3,decode(repeat('01',32),'hex'),1,decode('01','hex'))`, raw, tenant, purpose); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(ctx, `INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES($1,$2,$3)`, raw, tenant, purpose); err != nil {
			t.Fatal(err)
		}
		return raw
	}
	active := 1
	if scenario.mode == "known-empty" || scenario.mode == "ordinary-known-empty" || scenario.mode == "known-empty-wrong-code" {
		active = 0
	}
	if _, err := db.Exec(ctx, `INSERT INTO identity_mfa.factor_authorities VALUES($1,$2,7,$3,$4,'identity.password.signup')`, tenant, user, active, seedCommand("identity.password.signup")); err != nil {
		t.Fatal(err)
	}
	factor, _ := identity.NewCommandID()
	// A structurally valid sealed secret: the pre-admission reader rejects
	// corrupt rows, and this flow never decrypts or compares the factor.
	aad, _ := envelope.NewContext(map[string]string{"purpose": "phone-mfa-test-secret"})
	sealed, err := crypto.Encrypt(ctx, envelope.EncryptRequest{Plaintext: bytes.Repeat([]byte{7}, 20), KeyReference: "issue-envelope", Context: aad})
	if err != nil {
		t.Fatal(err)
	}
	storedSecret, err := sealed.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	// Enrolled factor authority without a confirmed TOTP row must deny rather
	// than fall back to single-factor or issue a TOTP-only continuation.
	if active != 0 && scenario.mode != "enrolled-no-totp" {
		if _, err := db.Exec(ctx, `INSERT INTO identity_mfa.totp_factors(tenant_id,user_id,factor_id,state,enrollment_version,row_version,algorithm,digits,period_seconds,skew_steps,issuer,encrypted_secret,created_command_id,created_purpose,created_at,enrollment_expires_at,confirmed_at)
 VALUES($1,$2,$3,2,1,1,'SHA1',6,30,1,'native-test',$5,$4,'identity.mfa.enable',clock_timestamp(),clock_timestamp()+interval '5 minutes',clock_timestamp())`, tenant, user, string(factor), seedCommand("identity.mfa.enable"), storedSecret); err != nil {
			t.Fatal(err)
		}
	}
	profileSpec, checks, err := config.Policy.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	codeProfile, err := otp.NewCodeProfile(profileSpec)
	if err != nil {
		t.Fatal(err)
	}
	// The phone profile admits only consuming submissions; metered checks are
	// not a phone-signin feature.
	if config.Policy, err = otp.NewAttemptPolicy(codeProfile, otp.CheckPolicySpec{LockoutAfter: checks.LockoutAfter}); err != nil {
		t.Fatal(err)
	}
	config.Session, config.PreAuthAction = nil, "identity.phone.signin"
	config.Templates = preparedSendTemplates("{{.code}}")
	config.Templates[0].Channel, config.Templates[0].Subject = delivery.ChannelSMS, ""
	cookie, _ := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-session", SameSite: http.SameSiteStrictMode})
	lookup, _ := session.NewDigestKey(11, bytes.Repeat([]byte{0x79}, 32))
	csrf, _ := session.NewCSRFKey(12, bytes.Repeat([]byte{0x7a}, 32))
	coordinator := config.Coordinator
	queryPolicy := config.RequestKeys.Policy
	admissionPolicy := queryPolicy
	admissionPolicy.Authorization = &phoneMFAStalePolicy{db: db, change: scenario.mode == "stale-factor"}
	coordinator.QueryPolicy, coordinator.AdmissionPolicy = &queryPolicy, &admissionPolicy
	c := PhoneSigninConfig{Policy: policy, Send: config, Signin: SigninConfig{Coordinator: coordinator, CurrentAttemptKeyVersion: 7, Session: sessionpg.Config{Schema: "session_store", MaximumDuration: time.Second}, Profile: sessionpg.OTPAdmissionConfig{GlobalAuthorityID: "deployment", PolicyNamespace: "users", Audience: "service-a"}, Issuer: session.IssuerConfig{Clock: clock.System{}, MaximumDuration: 3 * time.Second, LookupKey: lookup, TokenSize: 32, Cookie: cookie}, CSRFKey: csrf}}
	signing := bytes.Repeat([]byte{91}, 32)
	signer, _ := capability.NewHMACSHA256Signer("phone-mfa-signing", signing)
	verifier, _ := capability.NewHMACSHA256Verifier(signing)
	keys, _ := capability.NewKeySet([]capability.Key{{Issuer: "https://identity.test", ID: "phone-mfa-signing", Verifier: verifier}})
	m := PhoneMFAChallengeConfig{Lifetime: time.Minute, MaxAttempts: 3, IssuerURL: "https://identity.test", Issuer: issuerpg.IssuerConfig{Crypto: capability.ServiceConfig{Issuer: "https://identity.test", Signer: signer, Resolver: keys, Clock: time.Now, Limits: capability.DefaultLimits()}, Audience: c.Signin.Profile.Audience, CurrentReplayKeyVersion: 1, RetainedReplayKeys: map[uint32][32]byte{1: {92}}, PreparationTimeout: time.Second}}
	service, err := NewPhoneMFASigninService(pool, c, m, crypto)
	if scenario.mode == "ordinary-enrolled" || scenario.mode == "ordinary-known-empty" {
		service, err = NewPhoneSigninService(pool, c, crypto)
	}
	if err != nil || service.Initialize(ctx) != nil {
		t.Fatal("selected native phone-MFA factory", err)
	}
	id, _ := identity.NewPreAuthTransactionID()
	bearer := bearerauth.NewBearerCredential(strings.Repeat("A", 42) + "Q")
	commitment, _ := phone.OTPSigninIdentifierBinding(number, tenant, config.IdentifierKey[:])
	now := time.Now().UTC().Truncate(time.Microsecond)
	binding := session.PreAuthBinding{ID: id, Intent: session.PreAuthIntent{TenantID: tenant, Action: "identity.phone.signin", Origin: "https://identity.example.invalid", IdentifierBinding: commitment, Nonce: [32]byte{1}, Remember: remember, PolicyID: config.PolicyID, PolicyVersion: config.PolicyVersion}, IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute)}
	flowKey, _ := session.NewDigestKey(3, bytes.Repeat([]byte{0x57}, 32))
	token, _ := session.ParseToken(bearer.Token())
	digest, _ := token.PreAuthDigest(flowKey, binding)
	preauth, err := session.NewPreAuthTransaction(session.PreAuthTransactionSpec{Binding: binding, Cookie: digest, Version: 1})
	if err != nil {
		t.Fatal(err)
	}
	admissionInsert(t, ctx, db, service.signin.owner.preauth, preauth)
	flow, _ := otp.NewPreAuthSendFlow(id, bearer)
	caller := authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: "AAAAAAAAAAAAAAAAAAAAAw"}, Tenant: tenant, Action: "identity.phone.signin", Resource: authorization.Resource{Type: "identity.request-admission", ID: "identity.phone.signin"}}}
	idempotency, _ := identity.NewIdempotencyKey([]byte("native-phone-mfa"))
	send, err := phone.NewSigninSendRequest(phone.SigninSendRequestSpec{TenantID: tenant, Number: number, Caller: caller, Flow: flow, Network: "192.0.2.8", Device: "phone-mfa-test", IdempotencyKey: idempotency})
	if err != nil {
		t.Fatal(err)
	}
	if replay, err := service.KeyedSendSigninReplay(ctx, send); err != nil || replay {
		t.Fatal("an unused phone send key probed as a replay", err)
	}
	sent, err := service.SendSignin(ctx, send)
	if err != nil || sent.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("actual native phone SendSignin", err)
	}
	if replay, err := service.KeyedSendSigninReplay(ctx, send); err != nil || !replay {
		t.Fatal("a committed phone send did not probe as a replay", err)
	}
	raw, _ := base64.RawURLEncoding.DecodeString(string(sent.CommandID))
	message := persistedSendMessage(t, ctx, db, raw)
	code, err := auth.NewOneTimeCode(message.Body)
	if err != nil {
		t.Fatal(err)
	}
	request := otp.SigninRequest{TenantID: tenant, Caller: caller, Flow: flow, SendCommandID: sent.CommandID, Code: code}
	if scenario.mode == "wrong-code" || scenario.mode == "known-empty-wrong-code" {
		wrong := "000000"
		if message.Body == wrong {
			wrong = "000001"
		}
		request.Code, _ = auth.NewOneTimeCode(wrong)
	}
	if scenario.mode == "foreign-cookie" {
		request.Flow, _ = otp.NewPreAuthSendFlow(id, bearerauth.NewBearerCredential(strings.Repeat("Z", 42)+"A"))
	}
	if scenario.mode == "rollback" {
		if _, err := db.Exec(ctx, `CREATE SEQUENCE public.phone_mfa_child_fault;
CREATE FUNCTION public.reject_phone_mfa_child() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN
 IF NEW.purpose='identity.mfa.complete' THEN
  IF NOT EXISTS(SELECT 1 FROM identity_mfa.continuations WHERE continuation_id=NEW.capability_id) THEN RAISE EXCEPTION 'missing provisional continuation'; END IF;
  PERFORM nextval('public.phone_mfa_child_fault'); RAISE EXCEPTION 'owned phone MFA child rollback';
 END IF; RETURN NEW; END$$;
CREATE TRIGGER reject_phone_mfa_child BEFORE INSERT ON public.capability_identity_one_use FOR EACH ROW EXECUTE FUNCTION public.reject_phone_mfa_child()`); err != nil {
			t.Fatal(err)
		}
	}
	result, signinErr := service.Signin(ctx, request)
	var used, failed, children, continuations, issuances, finalized, consumed int
	if err := db.QueryRow(ctx, `SELECT used_attempts,failed_attempts,
 (SELECT count(*) FROM public.capability_identity_one_use WHERE purpose='identity.mfa.complete'),
 (SELECT count(*) FROM identity_mfa.continuations),
 (SELECT count(*) FROM session_store.session_issuances),
 (SELECT count(*) FROM otp_store.challenges WHERE state='finalized'),
 (SELECT count(*) FROM session_store.preauth_transactions WHERE state='consumed')
 FROM otp_store.challenges WHERE tenant_id=$1 AND challenge_id=$2`, tenant, string(sent.CommandID)).Scan(&used, &failed, &children, &continuations, &issuances, &finalized, &consumed); err != nil {
		t.Fatal(err)
	}
	if scenario.mode == "known-empty" || scenario.mode == "ordinary-known-empty" {
		if signinErr != nil || result.SessionID == "" || result.Continuation != nil || issuances != 1 || children != 0 || continuations != 0 {
			t.Fatal("selected service changed native known-empty session fallback", signinErr)
		}
		return
	}
	if result.SessionID != "" || result.Issuance.Session != (session.Session{}) || result.Issuance.Token != (session.Token{}) || result.CSRFToken != (session.CSRFToken{}) || issuances != 0 {
		t.Fatal("phone primary produced a usable session before MFA")
	}
	if scenario.mode != "continuation" {
		// A wrong code is one charged failure. A correct code whose protected
		// effects roll back stays a used, terminally released attempt: the SMS
		// can never be replayed, and no continuation, child or flow survives.
		var forbidden identity.ForbiddenError
		if (scenario.mode == "enrolled-no-totp" || scenario.mode == "stale-factor") && !errors.As(signinErr, &forbidden) {
			t.Fatal("factor denial before admission was not a definite forbidden", scenario.mode, signinErr)
		}
		wantUsed, wantFailed := 0, 0
		switch scenario.mode {
		case "wrong-code", "known-empty-wrong-code":
			wantUsed, wantFailed = 1, 1
		case "ordinary-enrolled":
			// Ordinary single-factor signin charges an enrolled recipient's
			// attempt exactly like a wrong code instead of refusing it early.
			wantUsed, wantFailed = 1, 1
			if !errors.As(signinErr, new(otp.SigninDeniedError)) {
				t.Fatal("an enrolled recipient's single-factor attempt was not the charged denial", signinErr)
			}
		case "rollback":
			wantUsed = 1
		}
		if signinErr == nil || result.Continuation != nil || children != 0 || continuations != 0 || used != wantUsed || failed != wantFailed || finalized != 0 || consumed != 0 {
			t.Fatal("native phone denial/rollback changed original state", signinErr, used, failed, children, continuations, finalized, consumed)
		}
		if scenario.mode == "wrong-code" || scenario.mode == "known-empty-wrong-code" {
			// The charged denial is retained history: recovery reports it as
			// not committed for the original command, with no continuation.
			recoverCaller := caller.Clone()
			recoverCaller.Request.Action = "identity.phone.signin.recover"
			recoverCaller.Request.Resource.ID = "identity.phone.signin"
			history, err := service.RecoverSignin(ctx, otp.SigninRecoveryRequest{TenantID: tenant, Caller: recoverCaller, Flow: flow, Recovery: result.Recovery})
			b, _ := result.Recovery.Bindings()
			if err == nil || history.Issuance.CommitOutcome != identity.CommitOutcomeNotCommitted || !history.Issuance.Replayed || history.Issuance.CommandID != b.Attempt.CommandID || history.Continuation != nil || history.SessionID != "" {
				t.Fatal("denied phone signin history was not recovered as not committed", scenario.mode, err, history.Issuance.CommitOutcome)
			}
			// Neither a caller whose query policy denies disclosure nor a
			// foreign browser may learn that same denial history.
			deniedQuery := queryPolicy
			deniedQuery.Authorization = phoneMFADenyPolicy{}
			deniedConfig := c
			deniedConfig.Signin.Coordinator.QueryPolicy = &deniedQuery
			deniedConfig.Signin.Coordinator.AdmissionPolicy = &admissionPolicy
			deniedService, err := NewPhoneMFASigninService(pool, deniedConfig, m, crypto)
			if err != nil {
				t.Fatal(err)
			}
			foreign, _ := otp.NewPreAuthSendFlow(id, bearerauth.NewBearerCredential(strings.Repeat("Z", 42)+"A"))
			for name, attempt := range map[string]struct {
				owner *PhoneSigninService
				flow  otp.SendFlow
			}{"denied-caller": {deniedService, flow}, "foreign-flow": {service, foreign}} {
				history, err := attempt.owner.RecoverSignin(ctx, otp.SigninRecoveryRequest{TenantID: tenant, Caller: recoverCaller, Flow: attempt.flow, Recovery: result.Recovery})
				if err == nil || history.Issuance.CommitOutcome == identity.CommitOutcomeNotCommitted || history.Issuance.CommitOutcome == identity.CommitOutcomeCommitted || history.Continuation != nil {
					t.Fatal("denial history disclosed to", name, scenario.mode, history.Issuance.CommitOutcome)
				}
			}
		}
		if scenario.mode == "rollback" {
			if _, err := db.Exec(ctx, `DROP TRIGGER reject_phone_mfa_child ON public.capability_identity_one_use`); err != nil {
				t.Fatal(err)
			}
		}
		// A stale factor generation is not charged; a fresh submission against
		// current state is a new decision, so only charged/released modes retry.
		if scenario.mode != "stale-factor" {
			if replay, err := service.Signin(ctx, request); err == nil || replay.Continuation != nil || replay.SessionID != "" {
				t.Fatal("denied or rolled-back SMS later produced a continuation or session", err)
			}
		}
		if scenario.mode == "rollback" {
			var reached bool
			if err := db.QueryRow(ctx, `SELECT is_called FROM public.phone_mfa_child_fault`).Scan(&reached); err != nil || !reached {
				t.Fatal("rollback failed before actual continuation and child write", err)
			}
		}
		return
	}
	if signinErr != nil || result.ValidateMFAContinuation() != nil || children != 1 || continuations != 1 || used != 1 || failed != 0 || finalized != 1 || consumed != 1 {
		t.Fatal("correct SMS did not commit exactly one nonfinal continuation", signinErr, used, failed, children, continuations, finalized, consumed)
	}
	next, ok := result.Continuation.(otp.MFASigninContinuation)
	if !ok {
		t.Fatal("native result lost typed MFA continuation")
	}
	original, proof, err := next.Bindings()
	if err != nil || original.Authorize(capability.Grant{}, m.IssuerURL, time.Now()) == nil {
		t.Fatal("metadata fabricated factor authority", err)
	}
	var childWire string
	if err := proof.Transfer(ctx, func(ctx context.Context, raw []byte) error {
		childWire = string(raw)
		grant, err := capability.Verify(ctx, string(raw), keys, capability.VerifyOptions{Issuer: m.IssuerURL, Now: time.Now(), Limits: capability.DefaultLimits()})
		if err != nil {
			return err
		}
		return original.Authorize(grant, m.IssuerURL, time.Now())
	}); err != nil {
		t.Fatal("original child custody cannot authorize its MFA scope", err)
	}
	// The completion owner rebuilds the original SMS first step from durable
	// history and the original browser; nothing is trusted from the caller.
	child := func() capability.Proof {
		t.Helper()
		p, err := capability.ParseProof(childWire, capability.DefaultLimits())
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	readCaller := caller.Clone()
	readCaller.Request.Action = "identity.mfa.totp-verify"
	primary, err := service.ReadMFAPhoneOTPPrimary(ctx, child(), original, bearer, readCaller)
	sb, _ := original.Bindings()
	if err != nil || string(primary.CommandID) != string(sb.PrimaryProofID) || primary.Authentication.ChallengeID != string(sent.CommandID) || primary.Authentication.IdentifierKind != identity.IdentifierPhone || !primary.Authentication.AuthenticatedAt.Equal(sb.IssuedAt) || !primary.Authentication.ValidUntil.Equal(sb.PrimaryProofExpiresAt) || primary.Recipient.User.ID != user {
		t.Fatal("original SMS primary was not rebuilt from durable history", err)
	}
	// A foreign browser does not possess the original flow: forbidden.
	if _, err := service.ReadMFAPhoneOTPPrimary(ctx, child(), original, bearerauth.NewBearerCredential(strings.Repeat("Z", 42)+"A"), readCaller); !errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("foreign browser was not refused as forbidden", err)
	}
	// A changed send policy is drift in the retained initiation, not a
	// possession mismatch: it stays a custody fault and is never forbidden.
	driftedConfig := c
	if driftedConfig.Send.Policy, err = otp.NewAttemptPolicy(codeProfile, otp.CheckPolicySpec{LockoutAfter: checks.LockoutAfter + time.Minute}); err != nil {
		t.Fatal(err)
	}
	drifted, err := NewPhoneMFASigninService(pool, driftedConfig, m, crypto)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := drifted.ReadMFAPhoneOTPPrimary(ctx, child(), original, bearer, readCaller); err == nil || errors.As(err, new(identity.ForbiddenError)) || !errors.Is(err, ErrInvalidCommand) {
		t.Fatal("send-policy drift was reported as a refusal or lost its fault class", err)
	}
	foreignTenant := readCaller.Clone()
	foreignTenant.Request.Tenant = "AAAAAAAAAAAAAAAAAAAAAw"
	if _, err := service.ReadMFAPhoneOTPPrimary(ctx, child(), original, bearer, foreignTenant); err == nil {
		t.Fatal("foreign tenant rebuilt the SMS primary")
	}
	denyPrimary := func(name string, svc *PhoneSigninService, cont mfa.PartialAuthContinuation, proof capability.Proof) {
		t.Helper()
		if _, err := svc.ReadMFAPhoneOTPPrimary(ctx, proof, cont, bearer, readCaller); err == nil {
			t.Fatal("SMS primary rebuilt despite", name)
		}
	}
	// An ordinary phone service has no MFA selection and must not rebuild it.
	ordinary, err := NewPhoneSigninService(pool, c, crypto)
	if err != nil {
		t.Fatal(err)
	}
	denyPrimary("unselected service", ordinary, original, child())
	// Any tampering with the continuation changes its signed scope.
	tampered := sb
	tampered.ExpiresAt = tampered.ExpiresAt.Add(-time.Second)
	changed, err := mfa.NewPartialAuthContinuation(tampered)
	if err != nil {
		t.Fatal(err)
	}
	denyPrimary("tampered continuation", service, changed, child())
	// A child prepared for another sign-in was never committed by this one.
	otherIssuer, err := issuerpg.NewIssuer(m.Issuer)
	if err != nil {
		t.Fatal(err)
	}
	otherID, _ := identity.NewCommandID()
	other := sb
	other.ID = mfa.ContinuationID(otherID)
	otherContinuation, err := mfa.NewPartialAuthContinuation(other)
	if err != nil {
		t.Fatal(err)
	}
	otherPayload, _ := otherContinuation.CapabilityPayload(m.IssuerURL)
	otherBinding := identity.CommandBinding{TenantID: tenant, AnonymousFlowID: string(id), CommandID: otherID, CorrelationID: string(otherID), ActorID: identity.ActorID(caller.Request.Subject.ID), ActorKind: caller.Request.Subject.Kind, OperationID: "identity.phone.signin", SchemaID: "identity.phone.signin.native-v1", SchemaVersion: 1, PolicyID: config.PolicyID, PolicyVersion: sb.PolicyVersion}
	prepared, err := otherIssuer.PrepareMFAContinuation(ctx, otherBinding, otherPayload)
	if err != nil {
		t.Fatal("other sign-in child preparation", err)
	}
	var otherWire string
	if err := prepared.TransferForDelivery(ctx, 0, func(_ context.Context, raw []byte) error { otherWire = string(raw); return nil }); err != nil {
		t.Fatal(err)
	}
	otherProof, err := capability.ParseProof(otherWire, capability.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	denyPrimary("child from another sign-in", service, otherContinuation, otherProof)
	// Recipient drift: the current phone no longer matches the original.
	if _, err := db.Exec(ctx, `UPDATE identity.identifiers SET version=version+1 WHERE tenant_id=$1 AND user_id=$2 AND kind='phone'`, tenant, user); err != nil {
		t.Fatal(err)
	}
	denyPrimary("recipient version drift", service, original, child())
	if _, err := db.Exec(ctx, `UPDATE identity.identifiers SET version=version-1 WHERE tenant_id=$1 AND user_id=$2 AND kind='phone'`, tenant, user); err != nil {
		t.Fatal(err)
	}
	// Only the finalized phone-signin consumption counts as the primary. The
	// challenge guard trigger is bypassed only in this test-owned database.
	setState := func(state string) {
		t.Helper()
		if _, err := db.Exec(ctx, `ALTER TABLE otp_store.challenges DISABLE TRIGGER USER`); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if _, err := db.Exec(ctx, `ALTER TABLE otp_store.challenges ENABLE TRIGGER USER`); err != nil {
				t.Fatal(err)
			}
		}()
		if _, err := db.Exec(ctx, `UPDATE otp_store.challenges SET state=$3 WHERE tenant_id=$1 AND challenge_id=$2`, tenant, string(sent.CommandID), state); err != nil {
			t.Fatal("set challenge state", state, err)
		}
	}
	setState("released")
	denyPrimary("released (unfinalized) SMS challenge", service, original, child())
	setState("finalized")
	if _, err := service.ReadMFAPhoneOTPPrimary(ctx, child(), original, bearer, readCaller); err != nil {
		t.Fatal("restored fixture no longer rebuilds the SMS primary", err)
	}
	restarted, err := NewPhoneMFASigninService(pool, c, m, crypto)
	if err != nil {
		t.Fatal(err)
	}
	caller.Request.Action = "identity.phone.signin.recover"
	for range 2 {
		history, err := restarted.RecoverSignin(ctx, otp.SigninRecoveryRequest{TenantID: tenant, Caller: caller, Flow: flow, Recovery: result.Recovery})
		if err != nil || history.ValidateMFAContinuation() != nil || !history.Issuance.Replayed {
			t.Fatal("original native continuation did not recover without credential retry", err)
		}
		retained, held, err := history.Continuation.(otp.MFASigninContinuation).Bindings()
		want, _ := original.ScopeDigest()
		got, _ := retained.ScopeDigest()
		if err != nil || held != (capability.Proof{}) || got != want {
			t.Fatal("recovery renewed scope or redelivered child proof", err)
		}
	}
	// A caller whose current query policy denies disclosure must not fall
	// through to single-factor recovery of the same history.
	deniedQuery := queryPolicy
	deniedQuery.Authorization = phoneMFADenyPolicy{}
	deniedConfig := c
	deniedConfig.Signin.Coordinator.QueryPolicy = &deniedQuery
	deniedConfig.Signin.Coordinator.AdmissionPolicy = &admissionPolicy
	denied, err := NewPhoneMFASigninService(pool, deniedConfig, m, crypto)
	if err != nil {
		t.Fatal(err)
	}
	history, err := denied.RecoverSignin(ctx, otp.SigninRecoveryRequest{TenantID: tenant, Caller: caller, Flow: flow, Recovery: result.Recovery})
	if err == nil || history.Continuation != nil || history.SessionID != "" || history.Issuance.CommitOutcome == identity.CommitOutcomeCommitted {
		t.Fatal("denied recovery classification fell through or disclosed history", err)
	}
	replay, err := restarted.Signin(ctx, request)
	if err == nil || replay.Continuation != nil || replay.SessionID != "" {
		t.Fatal("finalized SMS became a second primary/child")
	}
	if !scenario.crossAccount {
		return
	}

	// Account B: its own verified phone, enrolled TOTP, browser and SMS
	// sign-in through the same service, seeded like account A's fixture.
	const userB = "AAAAAAAAAAAAAAAAAAAABA"
	numberB, err := policy.Canonicalize(ctx, "+12025550124")
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		`INSERT INTO identity.users(tenant_id,user_id,status,version,authority_version,identifier_version,credential_version) VALUES($1,$2,'active',7,4,5,6)`,
		`INSERT INTO identity.credential_references(tenant_id,user_id,credential_id,kind,owner,version,enabled) VALUES($1,$2,'credential',1,'identity/password',14,true)`,
		`INSERT INTO authorization_subject_authorities VALUES($1,'users',$2,9)`,
	} {
		if _, err := db.Exec(ctx, statement, tenant, userB); err != nil {
			t.Fatal("account B fixture", err)
		}
	}
	if _, err := db.Exec(ctx, `INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,verified,is_primary,version,verification_state,verification_version,verified_at,normalization_profile,normalization_version) VALUES($1,$2,'phone-b','phone','+12025550124',true,true,9,2,3,clock_timestamp(),$3,$4)`, tenant, userB, profile.ID, int64(profile.Version)); err != nil {
		t.Fatal("account B phone", err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO identity_mfa.factor_authorities VALUES($1,$2,7,1,$3,'identity.password.signup')`, tenant, userB, seedCommand("identity.password.signup")); err != nil {
		t.Fatal(err)
	}
	factorB, _ := identity.NewCommandID()
	if _, err := db.Exec(ctx, `INSERT INTO identity_mfa.totp_factors(tenant_id,user_id,factor_id,state,enrollment_version,row_version,algorithm,digits,period_seconds,skew_steps,issuer,encrypted_secret,created_command_id,created_purpose,created_at,enrollment_expires_at,confirmed_at)
 VALUES($1,$2,$3,2,1,1,'SHA1',6,30,1,'native-test',$5,$4,'identity.mfa.enable',clock_timestamp(),clock_timestamp()+interval '5 minutes',clock_timestamp())`, tenant, userB, string(factorB), seedCommand("identity.mfa.enable"), storedSecret); err != nil {
		t.Fatal(err)
	}
	idB, _ := identity.NewPreAuthTransactionID()
	bearerB := bearerauth.NewBearerCredential(strings.Repeat("B", 42) + "Q")
	commitmentB, _ := phone.OTPSigninIdentifierBinding(numberB, tenant, config.IdentifierKey[:])
	nowB := time.Now().UTC().Truncate(time.Microsecond)
	bindingB := session.PreAuthBinding{ID: idB, Intent: session.PreAuthIntent{TenantID: tenant, Action: "identity.phone.signin", Origin: "https://identity.example.invalid", IdentifierBinding: commitmentB, Nonce: [32]byte{2}, Remember: remember, PolicyID: config.PolicyID, PolicyVersion: config.PolicyVersion}, IssuedAt: nowB, ExpiresAt: nowB.Add(5 * time.Minute)}
	tokenB, _ := session.ParseToken(bearerB.Token())
	digestB, _ := tokenB.PreAuthDigest(flowKey, bindingB)
	preauthB, err := session.NewPreAuthTransaction(session.PreAuthTransactionSpec{Binding: bindingB, Cookie: digestB, Version: 1})
	if err != nil {
		t.Fatal(err)
	}
	admissionInsert(t, ctx, db, service.signin.owner.preauth, preauthB)
	flowB, _ := otp.NewPreAuthSendFlow(idB, bearerB)
	caller.Request.Action = "identity.phone.signin"
	idempotencyB, _ := identity.NewIdempotencyKey([]byte("native-phone-mfa-b"))
	sendB, err := phone.NewSigninSendRequest(phone.SigninSendRequestSpec{TenantID: tenant, Number: numberB, Caller: caller, Flow: flowB, Network: "192.0.2.9", Device: "phone-mfa-test-b", IdempotencyKey: idempotencyB})
	if err != nil {
		t.Fatal(err)
	}
	sentB, err := service.SendSignin(ctx, sendB)
	if err != nil || sentB.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("account B SendSignin", err)
	}
	rawB, _ := base64.RawURLEncoding.DecodeString(string(sentB.CommandID))
	codeB, err := auth.NewOneTimeCode(persistedSendMessage(t, ctx, db, rawB).Body)
	if err != nil {
		t.Fatal(err)
	}
	resultB, err := service.Signin(ctx, otp.SigninRequest{TenantID: tenant, Caller: caller, Flow: flowB, SendCommandID: sentB.CommandID, Code: codeB})
	if err != nil || resultB.ValidateMFAContinuation() != nil || resultB.SessionID != "" {
		t.Fatal("account B did not reach its own MFA continuation", err)
	}
	continuationB, proofB, err := resultB.Continuation.(otp.MFASigninContinuation).Bindings()
	if err != nil {
		t.Fatal(err)
	}
	var childBWire string
	if err := proofB.Transfer(ctx, func(_ context.Context, raw []byte) error { childBWire = string(raw); return nil }); err != nil {
		t.Fatal(err)
	}
	childB := func() capability.Proof {
		t.Helper()
		p, err := capability.ParseProof(childBWire, capability.DefaultLimits())
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	sbB, _ := continuationB.Bindings()
	if sbB.SubjectID != identity.SubjectID(userB) || sb.SubjectID != identity.SubjectID(user) {
		t.Fatal("continuations are not bound to their own accounts")
	}
	// B's own artifacts rebuild B's primary: the fixture is genuinely usable.
	primaryB, err := service.ReadMFAPhoneOTPPrimary(ctx, childB(), continuationB, bearerB, readCaller)
	if err != nil || primaryB.Recipient.User.ID != userB {
		t.Fatal("account B's own SMS primary was not rebuilt", err)
	}

	snapshot := func() [6]int {
		t.Helper()
		var counts [6]int
		if err := db.QueryRow(ctx, `SELECT (SELECT count(*) FROM session_store.sessions),(SELECT count(*) FROM session_store.session_issuances),
 (SELECT count(*) FROM identity_mfa.continuations),(SELECT count(*) FROM identity_mfa.continuations WHERE state<>1),
 (SELECT count(*) FROM otp_store.challenges WHERE state='finalized'),(SELECT count(*) FROM public.capability_identity_one_use WHERE purpose='identity.mfa.complete')`).Scan(&counts[0], &counts[1], &counts[2], &counts[3], &counts[4], &counts[5]); err != nil {
			t.Fatal(err)
		}
		return counts
	}
	before := snapshot()
	// Every mix of one account's continuation with the other account's child
	// proof or browser is a definite ForbiddenError.
	for name, attempt := range map[string]struct {
		proof        capability.Proof
		continuation mfa.PartialAuthContinuation
		browser      bearerauth.BearerCredential
	}{
		"A continuation and proof with B's browser": {child(), original, bearerB},
		"A continuation with B's proof":             {childB(), original, bearer},
		"A continuation with B's proof and browser": {childB(), original, bearerB},
		"B continuation and proof with A's browser": {childB(), continuationB, bearer},
		"B continuation with A's proof":             {child(), continuationB, bearerB},
		"B continuation with A's proof and browser": {child(), continuationB, bearer},
	} {
		primary, err := service.ReadMFAPhoneOTPPrimary(ctx, attempt.proof, attempt.continuation, attempt.browser, readCaller)
		var forbidden identity.ForbiddenError
		if !errors.As(err, &forbidden) || primary.Recipient.User.ID != "" || primary.CommandID != "" || primary.Authentication != (session.OTPAuthenticationSpec{}) {
			t.Fatal("cross-account SMS primary was not a definite forbidden refusal:", name, err)
		}
	}
	// A's own continuation, proof and browser with a caller naming account B
	// are refused too. The caller is a fence here only indirectly: the
	// original sign-in history is recovered under its original actor, so a
	// caller naming another principal cannot disclose it. Account binding
	// itself comes from the signed continuation, history and browser.
	callerB := readCaller.Clone()
	callerB.Request.Subject = authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(userB)}
	primary, err = service.ReadMFAPhoneOTPPrimary(ctx, child(), original, bearer, callerB)
	var forbidden identity.ForbiddenError
	if !errors.As(err, &forbidden) || primary.Recipient.User.ID != "" {
		t.Fatal("A's own artifacts with caller B were not refused as forbidden", err)
	}
	if after := snapshot(); after != before {
		t.Fatal("cross-account attempts wrote state", before, after)
	}
	// Each account's own read still succeeds afterwards.
	if primary, err := service.ReadMFAPhoneOTPPrimary(ctx, child(), original, bearer, readCaller); err != nil || primary.Recipient.User.ID != user {
		t.Fatal("account A's own primary stopped rebuilding", err)
	}
	if primary, err := service.ReadMFAPhoneOTPPrimary(ctx, childB(), continuationB, bearerB, readCaller); err != nil || primary.Recipient.User.ID != userB {
		t.Fatal("account B's own primary stopped rebuilding", err)
	}
}

type phoneMFADenyPolicy struct{}

func (phoneMFADenyPolicy) Decide(_ context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	return authorization.Decision{Outcome: authorization.Deny, Revision: c.PolicyRevision}, nil
}

type phoneMFAStalePolicy struct {
	db     *pgx.Conn
	change bool
}

func (p *phoneMFAStalePolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	profile, _ := c.Request.Attributes["identity.authentication.profile"].String()
	if p.change && c.Request.Action == "identity.phone.signin" && profile == "mfa-continuation" {
		p.change = false
		if _, err := p.db.Exec(ctx, `UPDATE identity_mfa.factor_authorities SET version=version+1`); err != nil {
			return authorization.Decision{}, err
		}
	}
	return authorization.Decision{Outcome: authorization.Allow, Revision: c.PolicyRevision}, nil
}
