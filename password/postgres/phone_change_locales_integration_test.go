//go:build integration

package passwordpostgres

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	bearerauth "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/i18n"
	i18npg "github.com/faustbrian/go-identity/i18n/postgres"
	"github.com/faustbrian/go-identity/otp"
	otppg "github.com/faustbrian/go-identity/otp/postgres"
	password "github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/phone"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	database "github.com/faustbrian/go-postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

func TestNativePhoneChangeStoredLocale(t *testing.T) {
	for _, outcome := range []string{"stored-locale", "absent-locale", "unavailable-locale"} {
		t.Run(outcome, func(t *testing.T) {
			testNativeSigninPhaseIntegration(t, "phone change locale", func(t *testing.T, ctx context.Context, pool *database.Pool, signup *SignupService, config SignupConfig, keys *keyring.Provider, fresh func(string, byte) password.SignupRequest) {
				testNativePhoneEnrollment(t, ctx, pool, signup, config, keys, fresh, session.CredentialBearer, "normal", func(signin SigninConfig, numbers *phone.NumberPolicy, registration password.SignupRequest, user identity.UserID) {
					testNativePhoneChangeLocale(t, ctx, pool, config, keys, signin, numbers, registration, user, outcome)
				})
			})
		})
	}
}

func testNativePhoneChangeLocale(t *testing.T, ctx context.Context, pool *database.Pool, signup SignupConfig, keys *keyring.Provider, signinConfig SigninConfig, numbers *phone.NumberPolicy, registration password.SignupRequest, user identity.UserID, outcome string) {
	t.Helper()
	testPhoneMFAForward(t, ctx, pool, kernel.PhoneChangeCascadeMigrationSource{Base: kernel.PhoneRemovalCascadeMigrationSource{Base: kernel.IdentifierRemovalCascadeMigrationSource{Base: kernel.StatusMigrationSource{Base: kernel.MigrationSource{}, Version: 10}, Version: 51}, Version: 52}, Version: 53}, 51)
	testPhoneMFAForward(t, ctx, pool, PhoneChangeReauthenticationMigrationSource{Base: PhoneReauthenticationMigrationSource{Base: ActionReauthenticationMigrationSource{Base: EmailReauthenticationMigrationSource{}, Version: 70}, Version: 71}, Version: 72}, 72)
	testPhoneMFAForward(t, ctx, pool, i18npg.PreferenceMigrationSource{Version: 180}, 180)
	signinConfig.Coordinator.LeaseDuration = signinConfig.Coordinator.MaximumDuration
	signin, err := NewSigninService(pool, signinConfig)
	if err != nil {
		t.Fatal(err)
	}
	request, _, _, _ := nativeSigninFlow(t)
	request.TenantID, request.Caller.Request.Tenant = registration.TenantID, registration.Caller.Request.Tenant
	request.Identifier, request.Password, request.Device = "phone-owner@example.test", registration.Password, "phone-change-locale"
	request.PreAuthID, err = identity.NewPreAuthTransactionID()
	if err != nil {
		t.Fatal(err)
	}
	testPhoneMFASigninBrowser(t, ctx, pool, signinConfig, request, [32]byte{})
	authenticated, err := signin.Signin(ctx, request)
	if err != nil || authenticated.State != auth.SignInStateAuthenticated {
		t.Fatal("phone change locale current genuine session", err)
	}
	wire, err := authenticated.Issuance.Token.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	bearer := bearerauth.NewBearerCredential(wire)

	signing, err := NewReauthenticationSigningKey("phone-change-locale", ed25519.NewKeyFromSeed(bytes.Repeat([]byte{127}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	id, public := signing.public()
	sendTarget := ReauthenticationTarget{Purpose: "identity.password.verify", Action: "identity.phone.send-verification", Audience: "phone-change-locale-send"}
	updateTarget := ReauthenticationTarget{Purpose: "identity.password.verify", Action: "identity.phone.update", Audience: "phone-change-locale-update"}
	proofOwner, err := NewReauthenticationService(pool, ReauthenticationConfig{Repository: signinConfig.Repository, Verifier: signinConfig.Verifier, Session: signinConfig.Session, Profile: signinConfig.Profile, LookupKeys: []session.DigestKey{signinConfig.Issuance.LookupKey}, Risk: signinConfig.Risk, Coordinator: signinConfig.Coordinator, SigningKey: signing, VerificationKeys: map[string]ed25519.PublicKey{id: public}, Issuer: signinConfig.Issuer, Environment: signinConfig.Environment, Targets: []ReauthenticationTarget{sendTarget, updateTarget}, TTL: time.Minute, IdentifierKey: bytes.Repeat([]byte{128}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	caller := authorization.DecisionContext{PolicyRevision: 3, Request: authorization.Request{Tenant: authorization.TenantID(registration.TenantID), Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(user)}, Action: "identity.phone.send-verification", Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(user)}}}
	proof, err := proofOwner.Verify(ctx, ReauthenticationRequest{TenantID: registration.TenantID, Session: bearer, Password: registration.Password, Target: sendTarget, Caller: caller, Network: "192.0.2.10", Device: "phone-change-locale"})
	if err != nil || proof.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("phone change locale fresh action proof", err)
	}
	sendPrimary, err := NewActionPrimarySource(proofOwner, ActionPrimaryConfig{Action: sendTarget.Action, Audience: sendTarget.Audience, MaximumAge: 2 * time.Minute, Transport: session.CredentialBearer})
	if err != nil {
		t.Fatal(err)
	}
	updatePrimary, err := NewActionPrimarySource(proofOwner, ActionPrimaryConfig{Action: updateTarget.Action, Audience: updateTarget.Audience, MaximumAge: 2 * time.Minute, Transport: session.CredentialBearer})
	if err != nil {
		t.Fatal(err)
	}
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		t.Fatal(err)
	}
	lifecycle, err := lifecyclepg.NewContributor()
	if err != nil {
		t.Fatal(err)
	}
	preferences, err := i18npg.NewPreferenceStoreFactory(pool, i18npg.PreferenceStoreConfig{
		Supported: []i18n.Locale{"en", "fi"}, CurrentNoticeVersion: 7, PolicyID: "phone-change-locale", PolicyVersion: 3, AuditRetentionVersion: 1,
		Authorization: signinConfig.Coordinator.QueryPolicy.Authorization, Clock: signinConfig.Issuance.Clock, CSRFKey: signinConfig.CSRFKey, Coordinator: signinConfig.Coordinator, Audit: audits, Lifecycle: lifecycle,
		Session: sessionpg.SessionServiceConfig{Repository: signinConfig.Session, Profile: signinConfig.Profile, Validation: session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: signinConfig.Profile.Audience, Clock: signinConfig.Issuance.Clock, MaximumDuration: 2 * time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{signinConfig.Issuance.LookupKey}}},
	})
	if err != nil {
		t.Fatal("phone change locale preference owner", err)
	}
	writer, err := preferences.ForSession(i18npg.PreferenceCredentials{Bearer: bearer, CSRF: authenticated.CSRFToken})
	if err != nil {
		t.Fatal(err)
	}
	preferenceKey := i18n.PreferenceKey{TenantID: registration.TenantID, SubjectID: user}
	var preferenceVersion uint64
	setPreference := func(locale string) {
		t.Helper()
		command, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		saved, err := writer.SetPreference(ctx, i18n.PreferenceCommand{Key: preferenceKey, ExpectedVersion: preferenceVersion, Locale: locale, ConsentNoticeVersion: 7, CommandID: command})
		if err != nil || saved.Locale != locale || saved.Version != preferenceVersion+1 {
			t.Fatal("phone change locale authenticated preference mutation", err)
		}
		preferenceVersion = saved.Version
	}
	if outcome != "absent-locale" {
		setPreference("fi")
	}
	codec, err := otppg.NewAttemptCodec(otppg.AttemptCodecConfig{WrappingKeys: map[string][]byte{"phone-wrap": bytes.Repeat([]byte{129}, 32)}, CurrentWrappingKey: "phone-wrap", AttemptKeys: map[uint32][32]byte{1: {130}}, CodeKeys: map[uint32][32]byte{1: {131}}, CurrentCodeKeyVersion: 1, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	templates := []delivery.Template{{ID: "phone-code", Version: 1, Channel: delivery.ChannelSMS, Locale: "en", Body: "Code: {{.code}}", ContentType: "text/plain", RequiredVariables: []string{"code"}, VariableSchema: []delivery.VariableSchema{{Name: "code", Kind: "code", Sensitive: true}}, MaxRenderedBytes: 4096}}
	finnish := templates[0]
	finnish.Locale, finnish.Body = "fi", "Vahvistuskoodi: {{.code}}"
	templates = append(templates, finnish)
	custody := deliverypg.ContributorConfig{Deployment: "phone-test", CurrentDigestKeyVersion: 1, RetainedDigestKeys: map[uint32][32]byte{1: {132}}, ActiveEnvelopeKeyID: signup.ActiveEnvelopeKeyID, PreparationTimeout: time.Second, ProviderProfiles: map[uint64]deliverypg.ProviderProfile{2: {Provider: "sms", PolicyVersion: 1}}}
	crypto, err := envelope.NewService(keys)
	if err != nil {
		t.Fatal(err)
	}
	deliveryOwner, err := deliverypg.NewContributor(custody, crypto)
	if err != nil {
		t.Fatal(err)
	}
	profile, err := otp.NewCodeProfile(otp.CodeProfileSpec{Purpose: otp.PurposePhoneVerification, Alphabet: "0123456789", Length: 6, TTL: 5 * time.Minute, ResendInterval: 30 * time.Second, MaximumSends: 5, Attempts: 5, Replacement: otp.ReplacePrevious})
	if err != nil {
		t.Fatal(err)
	}
	codePolicy, err := otp.NewAttemptPolicy(profile, otp.CheckPolicySpec{LockoutAfter: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	localeReads := 0
	issuer, err := otppg.NewPhoneChangeIssuer(otppg.PhoneEnrollmentIssuerConfig{
		Store:    otppg.ContributorConfig{Schema: "phone_codes", GlobalAuthorityID: signinConfig.Profile.GlobalAuthorityID, UserPolicyNamespace: signinConfig.Profile.PolicyNamespace, Codec: codec, LockoutKey: [32]byte{133}},
		Session:  otppg.SessionAdmissionConfig{Store: signinConfig.Session, Profile: signinConfig.Profile, RetainedTokenKeys: map[uint32][]byte{1: bytes.Repeat([]byte{82}, 32)}, FreshnessLimit: 10 * time.Minute},
		Delivery: deliveryOwner, Policy: codePolicy, TemplateID: "phone-code", TemplateVersion: 1, ProviderVersion: 2, LocaleChain: []string{"en", "fi"}, Templates: templates,
		PreferredLocale: func(call context.Context, tenant identity.TenantID, subject identity.UserID, credential bearerauth.BearerCredential) (string, error) {
			localeReads++
			if tenant != registration.TenantID || subject != user || credential.Token() != wire {
				t.Fatal("phone change locale replaced the authenticated original actor")
			}
			var admittedBeforeGeneration int
			if err := pool.Raw().QueryRow(call, `SELECT count(*) FROM identity.commands c JOIN audit.records a ON a.tenant_id=c.tenant_id AND a.correlation_id=translate(rtrim(encode(c.command_id,'base64'),'='),'+/','-_') WHERE c.tenant_id=$1 AND c.purpose='identity.phone.send-verification' AND c.preparation_started_generation IS NULL AND a.action='identity.risk.decide'`, string(tenant)).Scan(&admittedBeforeGeneration); err != nil || admittedBeforeGeneration != 1 {
				t.Fatal("phone change locale did not follow native risk before generation", admittedBeforeGeneration, err)
			}
			if outcome == "unavailable-locale" {
				return "", errors.New("private preference failure")
			}
			reader, err := preferences.ForSession(i18npg.PreferenceCredentials{Bearer: credential})
			if err != nil {
				return "", err
			}
			preference, err := reader.GetPreference(call, preferenceKey)
			if errors.As(err, new(i18n.PreferenceNotFoundError)) {
				return "", nil
			}
			return preference.Locale, err
		},
	})
	if err != nil {
		t.Fatal("phone change locale issuer composition", err)
	}
	counters, protected := phoneChangeCounterConfig(t, ctx, pool, signinConfig.Risk, time.Second, func(context.Context) error { return nil })
	cascade := kernel.IdentifierChangeCascadeConfig{PolicyVersion: 1, Reasons: []string{"user-requested"}, MaximumDuration: time.Hour, ConsumerContracts: map[string]kernel.StatusConsumerContract{}}
	for _, consumer := range identity.IdentifierChangeConsumers() {
		cascade.ConsumerContracts[consumer] = kernel.StatusConsumerContract{Version: 1, Fingerprint: sha256.Sum256([]byte("synthetic-phone-change-contract-v1:" + consumer))}
	}
	requestKeys, err := kernel.NewRequestKeyConfig("phone-change-locale", [32]byte{161}, *signinConfig.Coordinator.QueryPolicy)
	if err != nil {
		t.Fatal(err)
	}
	signup.Risk = signinConfig.Risk
	reset := phoneChangeResetOwner(t, pool, signup, signinConfig, keys)
	config := PhoneChangeConfig{PolicyID: "phone-change-locale", ConfigurationID: "phone-change-locale-v1", Reason: "user-requested", MaximumDuration: 5 * time.Second,
		Domain:      kernel.PhoneChangeDomainConfig{Directory: kernel.PhoneEnrollmentDomainConfig{NormalizationProfile: numbers.Profile().ID, NormalizationVersion: numbers.Profile().Version, CurrentIdentifierKeyVersion: 1, RetainedIdentifierKeys: map[uint32][32]byte{1: {135}}, ReuseCooldown: 30 * 24 * time.Hour}, Cascade: cascade},
		RequestKeys: requestKeys, IntentKey: [32]byte{162}, IdentifierKey: [32]byte{163}, AuthenticationRisk: signinConfig.Risk, UpdateRisk: protected, Counters: counters, ActiveEnvelopeKeyID: signup.ActiveEnvelopeKeyID, Issuer: issuer, CurrentAttemptKeyVersion: 1,
		Notice: PhoneRemovalNoticeConfig{Delivery: custody, Templates: []delivery.Template{{ID: "phone-changed", Version: 1, Channel: delivery.ChannelSMS, Locale: "en", Body: "Your phone number was changed.", ContentType: "text/plain", MaxRenderedBytes: 4096}}, TemplateID: "phone-changed", TemplateVersion: 1, ProviderVersion: 2, LocaleChain: []string{"en"}, TTL: time.Hour},
	}
	service, err := NewPhoneChangeService(sendPrimary, updatePrimary, signin, reset, numbers, config, keys)
	if err != nil || service.Initialize(ctx) != nil {
		t.Fatal("phone change locale native service", err)
	}
	old, err := numbers.Canonicalize(ctx, "+12025550123")
	if err != nil {
		t.Fatal(err)
	}
	next, err := numbers.Canonicalize(ctx, "+12025550125")
	if err != nil {
		t.Fatal(err)
	}
	var identifier identity.IdentifierID
	var version, verification, userVersion, authority uint64
	if err := pool.Raw().QueryRow(ctx, `SELECT i.identifier_id,i.version,i.verification_version,u.version,u.identifier_version FROM identity.identifiers i JOIN identity.users u USING(tenant_id,user_id) WHERE i.tenant_id=$1 AND i.user_id=$2 AND i.kind='phone'`, string(registration.TenantID), string(user)).Scan(&identifier, &version, &verification, &userVersion, &authority); err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewIdempotencyKey([]byte("phone-change-locale-original"))
	if err != nil {
		t.Fatal(err)
	}
	spec := phone.ChangeRequestSpec{Enrollment: phone.EnrollmentRequestSpec{TenantID: registration.TenantID, UserID: user, Number: next, Session: bearer, Proof: proof.Proof, Caller: caller, IdempotencyKey: key, Network: "192.0.2.10", Device: "phone-change-locale"}, PreviousNumber: old, IdentifierID: identifier, ExpectedIdentifierVersion: version, ExpectedVerificationVersion: verification}
	for _, denial := range []string{"foreign-session", "stale-old-number"} {
		bad := spec
		bad.Enrollment.IdempotencyKey, err = identity.NewIdempotencyKey([]byte("phone-change-locale-" + denial))
		if err != nil {
			t.Fatal(err)
		}
		if denial == "foreign-session" {
			unissued, err := session.NewToken(32)
			if err != nil {
				t.Fatal(err)
			}
			unissuedWire, err := unissued.Reveal()
			if err != nil {
				t.Fatal(err)
			}
			bad.Enrollment.Session = bearerauth.NewBearerCredential(unissuedWire)
		} else {
			bad.ExpectedIdentifierVersion++
		}
		denied, err := phone.NewChangeRequest(bad)
		if err != nil {
			t.Fatal("phone change locale negative request", err)
		}
		result, err := service.SendChange(ctx, denied)
		if err == nil || result.Outcome == identity.CommitOutcomeCommitted || localeReads != 0 {
			t.Fatal("phone change locale ran before original session/old-number admission", denial)
		}
	}
	original, err := phone.NewChangeRequest(spec)
	if err != nil {
		t.Fatal(err)
	}
	sent, sendError := service.SendChange(ctx, original)
	if localeReads != 1 {
		t.Fatal("phone change locale did not read once for original preparation", localeReads)
	}
	if outcome == "unavailable-locale" {
		if sendError == nil || strings.Contains(sendError.Error(), "private preference failure") || sent.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal("phone change locale failure was accepted or disclosed")
		}
		var generated, challenges, deliveries int
		if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity.commands WHERE purpose='identity.phone.send-verification' AND preparation_started_generation IS NOT NULL),(SELECT count(*) FROM phone_codes.challenges),(SELECT count(*) FROM identity.delivery_intents WHERE purpose='otp-phone-verification')`).Scan(&generated, &challenges, &deliveries); err != nil || generated != 1 || challenges != 1 || deliveries != 1 {
			t.Fatal("phone change locale failure generated or persisted replacement output", err)
		}
	} else {
		if sendError != nil || sent.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("phone change localized new-number send", sendError)
		}
		command, err := base64.RawURLEncoding.DecodeString(string(sent.Binding.CommandID))
		if err != nil {
			t.Fatal(err)
		}
		var retained []byte
		if err := pool.Raw().QueryRow(ctx, `SELECT preparation_ciphertext FROM identity.commands WHERE command_id=$1`, command).Scan(&retained); err != nil {
			t.Fatal(err)
		}
		defer clear(retained)
		setPreference("en")
		again, err := service.SendChange(ctx, original)
		if err != nil || again.Binding != sent.Binding || again.Outcome != sent.Outcome || localeReads != 1 {
			t.Fatal("phone change replay reread locale or replaced original result", err)
		}
		var retainedAgain []byte
		var challenges, deliveries int
		if err := pool.Raw().QueryRow(ctx, `SELECT preparation_ciphertext,(SELECT count(*) FROM phone_codes.challenges WHERE challenge_id=$2),(SELECT count(*) FROM identity.delivery_intents WHERE command_id=$1) FROM identity.commands WHERE command_id=$1`, command, string(sent.Binding.CommandID)).Scan(&retainedAgain, &challenges, &deliveries); err != nil || !bytes.Equal(retained, retainedAgain) || challenges != 1 || deliveries != 1 {
			clear(retainedAgain)
			t.Fatal("phone change replay regenerated retained output or duplicated SMS", err)
		}
		clear(retainedAgain)
		body := capturePhoneChangeMessage(t, ctx, pool, signup, keys, custody, templates, registration.TenantID, "+12025550125", "otp-phone-verification")
		prefix := "Code: "
		if outcome == "stored-locale" {
			prefix = "Vahvistuskoodi: "
		}
		if !strings.HasPrefix(body, prefix) || len(strings.TrimPrefix(body, prefix)) != 6 || localeReads != 1 {
			t.Fatal("phone change SMS did not retain the original selected locale")
		}
	}
	var unchanged bool
	if err := pool.Raw().QueryRow(ctx, `SELECT i.canonical_value=$4 AND i.verified AND i.version=$5::numeric AND i.verification_version=$6::numeric AND u.version=$7::numeric AND u.identifier_version=$8::numeric FROM identity.identifiers i JOIN identity.users u USING(tenant_id,user_id) WHERE i.tenant_id=$1 AND i.user_id=$2 AND i.identifier_id=$3`, string(registration.TenantID), string(user), string(identifier), "+12025550123", version, verification, userVersion, authority).Scan(&unchanged); err != nil || !unchanged {
		t.Fatal("phone change localized send altered the original verified phone", err)
	}
}
