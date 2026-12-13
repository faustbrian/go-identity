//go:build integration

package passwordpostgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	issuerpg "github.com/faustbrian/go-capability/postgres/identity"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/otp"
	otppg "github.com/faustbrian/go-identity/otp/postgres"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/phone"
	"github.com/faustbrian/go-identity/risk"
	database "github.com/faustbrian/go-postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

const (
	phoneResetFinnishLocalesProfile nativePhoneResetProfile = phoneResetAnonymizationInputPendingProfile + 1
	phoneResetEnglishLocalesProfile nativePhoneResetProfile = phoneResetFinnishLocalesProfile + 1
)

func TestNativePhonePasswordRecoveryLocalizedDelivery(t *testing.T) {
	for _, test := range []struct {
		locale  string
		profile nativePhoneResetProfile
	}{
		{"fi", phoneResetFinnishLocalesProfile},
		{"en", phoneResetEnglishLocalesProfile},
	} {
		t.Run(test.locale, func(t *testing.T) {
			testNativePhonePasswordRecoveryRequest(t, false, test.profile)
		})
	}
}

// Reuse the genuine phone/password, original risk and independent TOTP fixture.
// Only the documented external SMS sender is captured; no real messages leave.
func testPhonePasswordRecoveryLocalized(t *testing.T, ctx context.Context, pool *database.Pool, config SigninConfig, selected phonePasswordRecoverySelection, input phone.PasswordResetRequestRequestSpec, signup SignupConfig, keys *keyring.Provider, numbers *phone.NumberPolicy, riskConfig phonePasswordRecoveryRiskConfig, profile nativePhoneResetProfile, totpSecret []byte) bool {
	t.Helper()
	locale, otherLocale := "fi", "en"
	switch profile {
	case phoneResetFinnishLocalesProfile:
	case phoneResetEnglishLocalesProfile:
		locale, otherLocale = "en", "fi"
	default:
		return false
	}
	crypto, err := envelope.NewService(keys)
	if err != nil {
		t.Fatal(err)
	}
	deliveryCustody := deliverypg.ContributorConfig{Deployment: "phone-reset-request", CurrentDigestKeyVersion: 1, RetainedDigestKeys: map[uint32][32]byte{1: {218}}, ActiveEnvelopeKeyID: signup.ActiveEnvelopeKeyID, PreparationTimeout: time.Second, ProviderProfiles: map[uint64]deliverypg.ProviderProfile{2: {Provider: "sms", PolicyVersion: 1}}}
	owner, err := deliverypg.NewContributor(deliveryCustody, crypto)
	if err != nil {
		t.Fatal(err)
	}
	codec, err := otppg.NewAttemptCodec(otppg.AttemptCodecConfig{WrappingKeys: map[string][]byte{"reset-wrap": bytes.Repeat([]byte{219}, 32)}, CurrentWrappingKey: "reset-wrap", AttemptKeys: map[uint32][32]byte{1: {220}}, CodeKeys: map[uint32][32]byte{1: {221}}, CurrentCodeKeyVersion: 1, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	codeProfile, err := otp.NewCodeProfile(otp.CodeProfileSpec{Purpose: otp.PurposePasswordReset, Alphabet: "0123456789", Length: 6, TTL: time.Minute, ResendInterval: 30 * time.Second, MaximumSends: 5, Attempts: 5, Replacement: otp.ReplacePrevious})
	if err != nil {
		t.Fatal(err)
	}
	policy, err := otp.NewAttemptPolicy(codeProfile, otp.CheckPolicySpec{LockoutAfter: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	templates := []delivery.Template{
		{ID: "reset-code", Version: 1, Channel: delivery.ChannelSMS, Locale: "en", Body: "Reset code: {{.code}}", ContentType: "text/plain", RequiredVariables: []string{"code"}, VariableSchema: []delivery.VariableSchema{{Name: "code", Kind: "code", Sensitive: true}}, MaxRenderedBytes: 4096},
		{ID: "reset-code", Version: 1, Channel: delivery.ChannelSMS, Locale: "fi", Body: "Palautuskoodi: {{.code}}", ContentType: "text/plain", RequiredVariables: []string{"code"}, VariableSchema: []delivery.VariableSchema{{Name: "code", Kind: "code", Sensitive: true}}, MaxRenderedBytes: 4096},
		{ID: "reset-link", Version: 1, Channel: delivery.ChannelSMS, Locale: "en", Body: "Reset: {{.link}}", ContentType: "text/plain", RequiredVariables: []string{"link"}, VariableSchema: []delivery.VariableSchema{{Name: "link", Kind: "url", Sensitive: true}}, AllowedOrigins: []string{"https://identity.test"}, MaxRenderedBytes: 4096},
		{ID: "reset-link", Version: 1, Channel: delivery.ChannelSMS, Locale: "fi", Body: "Palauta: {{.link}}", ContentType: "text/plain", RequiredVariables: []string{"link"}, VariableSchema: []delivery.VariableSchema{{Name: "link", Kind: "url", Sensitive: true}}, AllowedOrigins: []string{"https://identity.test"}, MaxRenderedBytes: 4096},
	}
	sms, err := otppg.NewPhonePasswordResetIssuer(otppg.PhonePasswordResetIssuerConfig{Store: otppg.ContributorConfig{Schema: "phone_codes", GlobalAuthorityID: config.Profile.GlobalAuthorityID, UserPolicyNamespace: config.Profile.PolicyNamespace, Codec: codec, LockoutKey: [32]byte{133}, PreAuth: config.Session, PreAuthCookieKeys: map[uint32][]byte{1: bytes.Repeat([]byte{43}, 32)}}, Delivery: owner, Policy: policy, TemplateID: "reset-code", TemplateVersion: 1, ProviderVersion: 2, LocaleChain: []string{"en", "fi"}, RequestLocales: true, Templates: templates})
	if err != nil {
		t.Fatal("localized native SMS startup", err)
	}
	if err = sms.Initialize(ctx, pool); err != nil {
		t.Fatal(err)
	}
	child := testPhoneMFAChallengeConfig(t, config)
	issuer, err := issuerpg.NewIssuer(child.Issuer)
	if err != nil {
		t.Fatal(err)
	}
	renderer, err := delivery.NewTemplateRenderer(templates)
	if err != nil {
		t.Fatal(err)
	}
	flow, err := selected.flow.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	resetConfig := password.ResetProfileConfig{Issuer: "https://identity.test", Audience: config.Profile.Audience, MaximumLifetime: time.Minute, Callbacks: []string{flow.Binding.Intent.CallbackURL}, CurrentBindingKeyVersion: 1, RetainedBindingKeys: map[uint32][32]byte{1: {222}}}
	resetProfile, err := password.NewPhoneResetProfile(resetConfig)
	if err != nil {
		t.Fatal(err)
	}
	primary, err := NewSigninService(pool, config)
	if err != nil {
		t.Fatal(err)
	}
	c := PhonePasswordResetRequestConfig{Enabled: true, AcceptCarrierRisk: true, ConfigurationID: "native-phone-reset-locales-v1", RequestKeys: signup.RequestKeys, IntentKey: [32]byte{224}, ActiveEnvelopeKeyID: signup.ActiveEnvelopeKeyID, NumberBindingKeyVersion: 1, Risk: riskConfig, SMS: sms, Profile: resetConfig, Issuer: child.Issuer, IssuanceCustody: child.Custody, Delivery: SignupDeliveryConfig{Owner: owner, Renderer: renderer, Resolver: child.Issuer.Crypto.Resolver.(*capability.KeySet), Endpoint: flow.Binding.Intent.CallbackURL, TemplateID: "reset-link", TemplateVersion: 1, ProviderVersion: 2, Locales: []string{"en", "fi"}, RequestLocales: true, ScopeKey: [32]byte{223}, Timeout: time.Second}}
	for _, change := range []func(*PhonePasswordResetRequestConfig){
		func(c *PhonePasswordResetRequestConfig) { c.Delivery.RequestLocales = false },
		func(c *PhonePasswordResetRequestConfig) { c.Delivery.Locales = []string{"fi", "en"} },
		func(c *PhonePasswordResetRequestConfig) { c.Delivery.Locales = []string{"en", "sv"} },
		func(c *PhonePasswordResetRequestConfig) { c.Delivery.Locales = []string{"en", "FI"} },
	} {
		mismatched := c
		change(&mismatched)
		if _, err := NewPhonePasswordResetRequestService(primary, numbers, mismatched, keys); err == nil {
			t.Fatal("native phone reset admitted divergent code/link locale policy")
		}
	}
	fresh := func() *PhonePasswordResetRequestService {
		t.Helper()
		s, err := NewPhonePasswordResetRequestService(primary, numbers, c, keys)
		if err != nil {
			t.Fatal("localized native request restart", err)
		}
		return s
	}
	input.CommandID, _ = identity.NewCommandID()
	input.RiskIssuanceCommandID, _ = identity.NewCommandID()
	input.DeliveryLocales = []string{locale}
	if locale == "en" {
		input.DeliveryLocales = nil
	}
	riskRequest, err := phone.NewPasswordResetInitiationRiskRequest(phone.PasswordResetInitiationRiskRequestSpec{TenantID: input.TenantID, CommandID: input.CommandID, IssuanceCommandID: input.RiskIssuanceCommandID, Number: input.Number, Flow: input.Flow, Caller: input.Caller, Origin: input.Origin, Network: input.Network, Device: input.Device})
	if err != nil {
		t.Fatal(err)
	}
	evidence, err := fresh().EvaluatePasswordResetRequestRisk(ctx, riskRequest)
	if err != nil || evidence.Outcome != risk.EvidenceCommitted {
		t.Fatal("localized request lost actual initiation risk", err)
	}
	input.RiskEvidence = evidence.Evidence.Reference
	request, err := phone.NewPasswordResetRequestRequest(input)
	if err != nil {
		t.Fatal(err)
	}
	service := fresh()
	result, err := service.RequestPasswordReset(ctx, request)
	if err != nil || result.CommandID == "" || result.CommandID == input.CommandID || result != (phone.PasswordResetRequestResult{CommandID: result.CommandID, Outcome: identity.CommitOutcomeCommitted}) {
		t.Fatal("localized request did not retain the enumeration-safe receipt", err)
	}
	raw, err := base64.RawURLEncoding.DecodeString(string(result.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	// Compare opaque original custody, never print generated codes or bearers.
	snapshot := func() []byte {
		t.Helper()
		var digest []byte
		var messages, challenges, grants int
		err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM identity.delivery_intents WHERE command_id=$1),
 (SELECT count(*) FROM phone_codes.challenges WHERE issue_command_id=$1),
 (SELECT count(*) FROM public.capability_identity_one_use WHERE origin_command_id=$2),
 sha256(convert_to(jsonb_build_object(
 'command',(SELECT to_jsonb(j) FROM identity.commands j WHERE j.command_id=$1 AND j.purpose='identity.phone.password-reset-request'),
 'delivery',(SELECT jsonb_agg(to_jsonb(d) ORDER BY to_jsonb(d)::text) FROM identity.delivery_intents d WHERE d.command_id=$1),
 'challenge',(SELECT to_jsonb(o) FROM phone_codes.challenges o WHERE o.issue_command_id=$1),
 'grant',(SELECT to_jsonb(g) FROM public.capability_identity_one_use g WHERE g.origin_command_id=$2),
 'risk',(SELECT to_jsonb(e) FROM phone_reset_risk.issued_evidence e WHERE e.record_id=$3)
 )::text,'UTF8'))`, raw, string(result.CommandID), string(input.RiskIssuanceCommandID)).Scan(&messages, &challenges, &grants, &digest)
		if err != nil || messages != 2 || challenges != 1 || grants != 1 || len(digest) != 32 {
			t.Fatal("localized request lost original code/link/generation custody", err)
		}
		return digest
	}
	originalCustody := snapshot()
	for _, restarted := range []*PhonePasswordResetRequestService{service, fresh()} {
		if replay, err := restarted.RequestPasswordReset(ctx, request); err != nil || replay != result || !bytes.Equal(snapshot(), originalCustody) {
			t.Fatal("exact localized retry regenerated original artifacts or changed receipt", err)
		}
	}
	if locale == "en" {
		explicitDefault := input
		explicitDefault.DeliveryLocales = []string{"en", "fi"}
		explicitRequest, err := phone.NewPasswordResetRequestRequest(explicitDefault)
		if err != nil {
			t.Fatal(err)
		}
		if replay, err := fresh().RequestPasswordReset(ctx, explicitRequest); err != nil || replay != result || !bytes.Equal(snapshot(), originalCustody) {
			t.Fatal("explicit effective default changed omitted-default original custody", err)
		}
	}
	changed := input
	changed.DeliveryLocales = []string{otherLocale}
	other, err := phone.NewPasswordResetRequestRequest(changed)
	if err != nil {
		t.Fatal(err)
	}
	var conflict identity.ConflictError
	if _, err = fresh().RequestPasswordReset(ctx, other); !errors.As(err, &conflict) || !bytes.Equal(snapshot(), originalCustody) {
		t.Fatal("changed effective language reused original key or regenerated artifacts", err)
	}
	workerPolicy := delivery.DefaultConfig()
	workerPolicy.Production, workerPolicy.DedupeTTL = true, 25*time.Hour
	authorize, err := authorization.NewDecisionService(signupVerificationWorkerPolicy{3})
	if err != nil {
		t.Fatal(err)
	}
	codePrefix, linkPrefix := "Palautuskoodi: ", "Palauta: "
	if locale == "en" {
		codePrefix, linkPrefix = "Reset code: ", "Reset: "
	}
	var code, linkWire string
	calls := 0
	sender := signupVerificationSender(func(_ context.Context, attempt delivery.Attempt) (delivery.DeliveryResult, error) {
		if attempt.Recipient != "+12025550123" {
			t.Error("localized worker changed original recipient")
		}
		switch {
		case strings.HasPrefix(attempt.Body, codePrefix) && code == "":
			code = strings.TrimPrefix(attempt.Body, codePrefix)
		case strings.HasPrefix(attempt.Body, linkPrefix) && linkWire == "":
			linkWire = strings.TrimPrefix(attempt.Body, linkPrefix)
		default:
			t.Error("worker delivered duplicate artifacts or a different effective language")
		}
		calls++
		return delivery.DeliveryResult{State: delivery.StateDelivered, ObservedAt: time.Now().UTC()}, nil
	})
	processOne := func(want bool) {
		t.Helper()
		queue, err := deliverypg.NewEnqueueService(ctx, pool, deliverypg.EnqueueConfig{Custody: deliveryCustody, Coordinator: config.Coordinator, PolicyID: "phone-reset-worker", PolicyVersion: 3, AuditRetentionVersion: 1, Timeout: 3 * time.Second, NamespaceKey: [32]byte{228}, Policies: map[uint64]delivery.Config{1: workerPolicy}, StateTracking: true}, crypto, authorize, templates)
		if err != nil {
			t.Fatal(err)
		}
		worker, err := queue.NewWorker(deliverypg.WorkerConfig{Scope: authorization.DecisionContext{PolicyRevision: 3, CorrelationID: "phone-reset-worker", Request: authorization.Request{Tenant: authorization.TenantID(input.TenantID), Action: "identity.delivery.process", Subject: authorization.Subject{ID: "phone-reset-worker", Kind: authorization.SubjectServiceAccount}, Resource: authorization.Resource{Type: "identity.delivery-worker", ID: "phone-reset-worker"}}}, ProviderConfigVersion: 2}, sender)
		if err != nil {
			t.Fatal(err)
		}
		if processed, err := worker.ProcessOne(ctx); err != nil || processed.Claimed != want {
			t.Fatal("restarted localized worker lost or duplicated original delivery", err)
		}
	}
	processOne(true)
	processOne(true)
	linkURL, err := url.Parse(linkWire)
	if err != nil || calls != 2 || len(code) != 6 || linkURL.Scheme != "https" || linkURL.Host != "identity.test" || linkURL.Path != "/reset" || linkURL.Query().Get("token") == "" {
		t.Fatal("selected language did not deliver both actual SMS code and canonical link")
	}
	if replay, err := fresh().RequestPasswordReset(ctx, request); err != nil || replay != result {
		t.Fatal("localized delivered-request retry changed safe receipt", err)
	}
	processOne(false)
	if calls != 2 {
		t.Fatal("localized retry sent another SMS")
	}
	proof, err := capability.ParseProof(linkURL.Query().Get("token"), capability.DefaultLimits())
	if err != nil {
		t.Fatal("localized delivery lost canonical reset capability")
	}
	defer proof.Transfer(context.Background(), func(context.Context, []byte) error { return nil })
	grant, sourceID, _, err := issuer.ReadIssuanceOrigin(ctx, pool, proof, "identity.phone.password-reset-complete")
	if err != nil {
		t.Fatal(err)
	}
	origin, err := resetProfile.ResolveOriginal(grant, time.Now().UTC())
	if err != nil || sourceID != result.CommandID || origin.OriginCommandID != result.CommandID {
		t.Fatal("localized link lost original reset provenance", err)
	}
	caller := input.Caller.Clone()
	caller.Request.Action = "identity.phone.password-reset-complete"
	command, _ := identity.NewCommandID()
	issuance, _ := identity.NewCommandID()
	completionRisk, err := phone.NewPasswordResetCompletionRiskRequest(phone.PasswordResetCompletionRiskRequestSpec{TenantID: input.TenantID, CommandID: command, IssuanceCommandID: issuance, Flow: input.Flow, ResetCapability: proof, Caller: caller, Origin: input.Origin, Network: input.Network, Device: input.Device})
	if err != nil {
		t.Fatal(err)
	}
	completionEvidence, err := fresh().EvaluatePasswordResetCompletionRisk(ctx, completionRisk)
	if err != nil || completionEvidence.Outcome != risk.EvidenceCommitted || completionEvidence.Evidence.Reference == input.RiskEvidence {
		t.Fatal("localized reset lost distinct actual completion evidence", err)
	}
	testNativePhoneResetCompletion(t, ctx, pool, config, selected, fresh, crypto, input, caller, command, issuance, proof, code, totpSecret, completionEvidence.Evidence.Reference, phoneResetCompleteProfile, origin, nil)
	return true
}
