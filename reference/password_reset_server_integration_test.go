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
	"net/url"
	"strings"
	"testing"
	"time"

	audit "github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	issuerpg "github.com/faustbrian/go-capability/postgres/identity"
	"github.com/faustbrian/go-capability/v2"
	"github.com/faustbrian/go-clock"
	"github.com/faustbrian/go-identifier/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	email "github.com/faustbrian/go-identity/email"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/i18n"
	"github.com/faustbrian/go-identity/password"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	primitive "github.com/faustbrian/go-password/v2"
	database "github.com/faustbrian/go-postgres"
)

type referenceResetPolicy struct{}

type referenceResetDeliveryProfile struct {
	name, language, subject, bodyStart string
	postgresOnly                       bool
	localizeCompletion                 bool
	requestPublicLocale                *referenceResetRequestPublicLocaleFixture
}

func referenceResetReadinessFacts(t *testing.T, ctx context.Context, f liveStores, postgresOnly bool) string {
	t.Helper()
	if !postgresOnly {
		return nativeAttemptFacts(t, ctx, f)
	}
	var facts string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT jsonb_build_object(
'scopes',(SELECT jsonb_agg(to_jsonb(s) ORDER BY to_jsonb(s)::text) FROM risk_store.durable_counter_scopes s),
'keys',(SELECT jsonb_agg(to_jsonb(k) ORDER BY to_jsonb(k)::text) FROM risk_store.durable_counter_keys k),
'windows',(SELECT jsonb_agg(to_jsonb(w) ORDER BY to_jsonb(w)::text) FROM risk_store.durable_counter_windows w),
'aliases',(SELECT jsonb_agg(to_jsonb(a) ORDER BY to_jsonb(a)::text) FROM risk_store.durable_counter_aliases a),
'attempts',(SELECT jsonb_agg(to_jsonb(a) ORDER BY to_jsonb(a)::text) FROM risk_store.durable_counter_attempts a))::text`).Scan(&facts); err != nil {
		t.Fatal("durable reset readiness observation", err)
	}
	return facts
}

func referenceResetCompletionCatalogs(t *testing.T) *passwordhttp.ResetCompleteLocalizationConfig {
	t.Helper()
	config := &passwordhttp.ResetCompleteLocalizationConfig{DefaultLocale: "en"}
	for _, locale := range []string{"en", "fi"} {
		var messages []i18n.Message
		for _, code := range []string{"invalid_request", "origin_denied", "https_required", "not_found", "method_not_allowed", "misdirected_request", "rate_limited", "rate_limiter_unavailable", "denied", "unavailable", "conflict", "in_progress"} {
			messages = append(messages, i18n.Message{ID: i18n.MessageID("identity.password.reset-complete." + code), Template: locale + ": " + code})
		}
		catalog, err := i18n.NewCatalog(locale, messages)
		if err != nil {
			t.Fatal(err)
		}
		config.Catalogs = append(config.Catalogs, catalog)
	}
	return config
}

type referenceResetDeliveryMessage struct {
	subject, body, recipient, contentType string
}

type referenceResetDeliverySender struct {
	messages chan<- referenceResetDeliveryMessage
}

func (s referenceResetDeliverySender) Send(ctx context.Context, attempt delivery.Attempt) (delivery.DeliveryResult, error) {
	message := referenceResetDeliveryMessage{subject: attempt.Subject, body: attempt.Body, recipient: attempt.Recipient, contentType: attempt.ContentType}
	select {
	case s.messages <- message:
		return delivery.DeliveryResult{State: delivery.StateAccepted, ObservedAt: time.Now().UTC()}, nil
	case <-ctx.Done():
		return delivery.DeliveryResult{}, ctx.Err()
	}
}

func configureReferenceResetDeliveryLocales(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	c.PasswordReset.Native.Request.Delivery.RequestLocales = true
	c.PasswordReset.Native.Request.Delivery.Locales = []string{"en", "fi"}
	for i := range c.Delivery.Templates {
		if c.Delivery.Templates[i].ID != "password-reset" {
			continue
		}
		english := &c.Delivery.Templates[i]
		english.Subject = "Reset your password"
		english.Body = "Reset your password: {{.link}}\n"
		finnish := *english
		finnish.Locale = "fi"
		finnish.Subject = "Vaihda salasanasi"
		finnish.Body = "Vaihda salasana: {{.link}}\n"
		c.Delivery.Templates = append(c.Delivery.Templates, finnish)
		return
	}
	t.Fatal("reference reset delivery template missing")
}

func (referenceResetPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	if string(c.Request.Tenant) == otpTenant && c.PolicyRevision == 9 && c.Request.Action == "identity.session.preauth-issue" && c.Request.Subject.Kind == authorization.SubjectServiceAccount && c.Request.Subject.ID == "AAAAAAAAAAAAAAAAAAAAAw" {
		return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
	}
	if string(c.Request.Tenant) == otpTenant && c.PolicyRevision == 9 && (c.Request.Action == "identity.password.reset-request" || c.Request.Action == "identity.password.reset-complete" || c.Request.Action == "identity.password.signin" || c.Request.Action == "identity.password.signin.recover" || c.Request.Action == "identity.password.mark-compromised" && c.Request.Subject.Kind == authorization.SubjectServiceAccount && c.Request.Subject.ID == "AAAAAAAAAAAAAAAAAAAAAw") {
		return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
	}
	return (otpReferenceSigninPolicy{}).Decide(ctx, c)
}

func configureReferencePasswordReset(t *testing.T, c *reference.StoreConfiguration, origin string, pool *database.Pool, signupOnly ...bool) {
	configureReferencePasswordResetPolicy(t, c, origin, pool, 3, signupOnly...)
}

func configureReferencePasswordResetPolicy(t *testing.T, c *reference.StoreConfiguration, origin string, pool *database.Pool, riskVersion uint64, signupOnly ...bool) {
	t.Helper()
	query := kernel.CommandQueryPolicy{Authorization: referenceResetPolicy{}, Clock: clock.System{}, PolicyVersion: 9}
	c.OTP.RequestKeys.Policy = query
	c.OTP.Signin.Coordinator.QueryPolicy = &query
	coordinator := c.OTP.Coordinator
	coordinator.QueryPolicy, coordinator.AdmissionPolicy = &query, &query
	policy, err := primitive.NewPolicy(primitive.PolicyConfig{Algorithm: primitive.Argon2id, Argon2id: primitive.Argon2idParameters{Version: 19, Time: 1, MemoryKiB: 8, Parallelism: 1, SaltLength: 8, OutputLength: 16}, Limits: primitive.Limits{PasswordBytes: 128, EncodedHashBytes: 256, Argon2Time: 2, MemoryKiB: 16, Parallelism: 1, SaltBytes: 16, OutputBytes: 32, BcryptCost: 4, Concurrent: 2, Queue: 2}})
	if err != nil {
		t.Fatal(err)
	}
	crypto, err := primitive.New(policy)
	if err != nil {
		t.Fatal(err)
	}
	dummy, err := crypto.Hash(t.Context(), []byte("synthetic-reference-reset-dummy"))
	if err != nil {
		t.Fatal(err)
	}
	// Only provider IO is substituted; the owned HIBP client derives exact-byte
	// prefixes, parses responses and supplies caller-bound neutral evidence.
	riskConfig := risk.PolicyConfig{Version: riskVersion, HIBP: risk.HIBPPolicy{CacheTTL: time.Hour, Operations: []risk.Action{"identity.password.reset-complete"}}, Limits: risk.VelocityLimits{MaxDimensions: 4, MaxCounters: 16, MaxWindow: time.Hour, MaxLimit: 120, KeyBytes: 64, RetryAfterMax: time.Hour}, Profiles: []risk.Profile{
		{Class: risk.Authentication, Phase: risk.BeforeCredential, Dimensions: []risk.Dimension{risk.TenantDimension, risk.NetworkDimension, risk.DeviceDimension, risk.IdentifierDimension}, Window: 5 * time.Minute, Limit: 10, ThresholdAction: risk.Throttle, EvidenceTTL: 5 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"velocity"}},
		{Class: risk.CredentialMutation, Phase: risk.ReserveWithCommand, Dimensions: []risk.Dimension{risk.TenantDimension, risk.SubjectDimension, risk.SessionDimension, risk.NetworkDimension}, Window: 15 * time.Minute, Limit: 5, ThresholdAction: risk.Deny, EvidenceTTL: 15 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"velocity"}},
		{Class: risk.Privileged, Phase: risk.ReserveWithCommand, Dimensions: []risk.Dimension{risk.TenantDimension, risk.ActorDimension, risk.ResourceDimension, risk.NetworkDimension}, Window: time.Hour, Limit: 20, ThresholdAction: risk.Deny, EvidenceTTL: 15 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"velocity"}},
		{Class: risk.StateNeutralRead, Phase: risk.BeforeReturn, Dimensions: []risk.Dimension{risk.TenantDimension, risk.SubjectOrNetworkDimension}, Window: time.Minute, Limit: 120, ThresholdAction: risk.Throttle, EvidenceTTL: time.Minute, Unknown: risk.StepUpWithIndependentFactor, MaxCounters: 2, RequiredSignals: []string{"velocity"}},
	}}
	screeningPolicy, err := risk.NewPolicy(riskConfig)
	if err != nil {
		t.Fatal(err)
	}
	riskConfig.HIBP = risk.HIBPPolicy{}
	c.Velocity.Native.Policy, err = risk.NewPolicy(riskConfig)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := capability.NewHMACSHA256Signer("reference-reset", bytes.Repeat([]byte{93}, 32))
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := capability.NewHMACSHA256Verifier(bytes.Repeat([]byte{93}, 32))
	if err != nil {
		t.Fatal(err)
	}
	resolver, err := capability.NewKeySet([]capability.Key{{Issuer: origin, ID: "reference-reset", Verifier: verifier}})
	if err != nil {
		t.Fatal(err)
	}
	normalization, err := identifier.NewNormalizationProfile(identifier.NormalizationProfileSpec{ID: "reference-reset-email", Version: 1, Unicode: identifier.UnicodeNormalizationNFC, MaximumBytes: 512})
	if err != nil {
		t.Fatal(err)
	}
	address, err := email.NewAddressParser(email.AddressPolicy{MaximumBytes: 512, Canonicalization: normalization})
	if err != nil {
		t.Fatal(err)
	}
	requestKeys, err := kernel.NewRequestKeyConfig("reference-reset", [32]byte{108}, query)
	if err != nil {
		t.Fatal(err)
	}
	callback := origin + "/reset"
	var collector passwordpg.ResetScreeningCollector
	if len(signupOnly) > 1 && signupOnly[1] {
		expected := int32(0)
		if len(signupOnly) > 2 && signupOnly[2] {
			expected = 1
		}
		collector = referenceHIBPScreening(t, screeningPolicy, pool, expected)
	} else if len(signupOnly) == 0 || !signupOnly[0] {
		collector = referenceHIBPScreening(t, screeningPolicy, pool)
	}
	c.Delivery.Templates = append(c.Delivery.Templates, delivery.Template{ID: "password-reset", Version: 1, Channel: delivery.ChannelEmail, Locale: "en", Body: "{{.link}}", ContentType: "text/plain", RequiredVariables: []string{"link"}, VariableSchema: []delivery.VariableSchema{{Name: "link", Kind: "url", Sensitive: true}}, AllowedOrigins: []string{origin}, MaxRenderedBytes: 4096})
	c.PasswordReset = &reference.PasswordResetConfiguration{Native: passwordpg.ResetConfig{
		Repository: passwordpg.Config{MaximumDuration: 3 * time.Second, HashPolicy: policy}, ConfigurationID: "reference-reset-observed-v1", PolicyID: "AAAAAAAAAAAAAAAAAAAACQ", GlobalAuthorityID: "deployment", AuthorizationNamespace: "users", Origins: []string{origin}, ActiveEnvelopeKeyID: "issue-envelope", IdentifierKey: [32]byte{97}, Session: c.OTP.Signin.Session, Coordinator: coordinator,
		Profile:      password.ResetProfileConfig{Issuer: origin, Audience: "reset", MaximumLifetime: 2 * time.Minute, Callbacks: []string{callback}, CurrentBindingKeyVersion: 1, RetainedBindingKeys: map[uint32][32]byte{1: {95}}},
		Issuer:       issuerpg.IssuerConfig{Crypto: capability.ServiceConfig{Issuer: origin, Signer: signer, Resolver: resolver, Clock: time.Now, Limits: capability.DefaultLimits()}, Audience: "reset", CurrentReplayKeyVersion: 1, RetainedReplayKeys: map[uint32][32]byte{1: {94}}, PreparationTimeout: time.Second},
		Screening:    password.HashPreparationConfig{Primitive: crypto, MinimumBytes: 8, MaximumBytes: 128, Timeout: time.Second, DummyHash: dummy, Policy: screeningPolicy, Now: time.Now},
		CollectReset: collector,
		Risk:         risk.AuthenticationAdmissionCustodyConfig{ConfigurationID: "reference-reset-v1", Keys: c.OTP.RiskKeys},
		Request:      &passwordpg.ResetRequestConfig{Address: address, RequestKeys: requestKeys, Lifetime: time.Minute, IssuanceCustody: issuerpg.IssuancePreparationConfig{Deployment: "deployment", ActiveEnvelopeKey: "reset-issuer", EnvelopeKeys: map[string][]byte{"reset-issuer": bytes.Repeat([]byte{104}, 32)}, VerificationKeys: []issuerpg.PreparationVerificationKey{{ID: "reference-reset", HMAC: bytes.Repeat([]byte{93}, 32)}}, Clock: time.Now}, Delivery: passwordpg.SignupDeliveryConfig{Resolver: resolver, Endpoint: origin + "/password/reset", TemplateID: "password-reset", TemplateVersion: 1, ProviderVersion: 1, Locales: []string{"en"}, ScopeKey: [32]byte{105}, Timeout: time.Second}},
	}}
	c.HTTPPasswordReset = &reference.HTTPPasswordResetConfiguration{ActorID: "AAAAAAAAAAAAAAAAAAAAAw", PolicyRevision: 9, CallbackURL: callback, VerificationNamespace: "reference-reset", VerificationKey: [32]byte{112}}
	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{113}, 32))
	loginSigner, err := passwordpg.NewSigninSigningKey("reference-password", private)
	if err != nil {
		t.Fatal(err)
	}
	flowKey, err := session.NewDigestKey(c.OTP.PreAuth.LookupKeyVersion, c.OTP.Store.PreAuthCookieKeys[c.OTP.PreAuth.LookupKeyVersion])
	if err != nil {
		t.Fatal(err)
	}
	c.PasswordSignin = &reference.PasswordSigninConfiguration{Native: passwordpg.SigninConfig{
		Repository: c.PasswordReset.Native.Repository,
		Verifier:   password.VerifierConfig{Primitive: crypto, MaximumBytes: 128, Timeout: time.Second, DummyHash: dummy, Now: time.Now},
		Session:    c.OTP.Signin.Session,
		Profile:    sessionpg.IdentifierAdmissionConfig{GlobalAuthorityID: "deployment", PolicyNamespace: "users", Audience: "service-a", AuthenticationMethod: "password", CredentialKind: identity.CredentialPassword, CredentialOwner: "identity/password"},
		Address:    email.AddressPolicy{MaximumBytes: 512, Canonicalization: normalization},
		FlowKeys:   []session.DigestKey{flowKey}, Issuance: c.OTP.Signin.Issuer, CSRFKey: c.OTP.Signin.CSRFKey,
		Risk:        risk.AuthenticationAdmissionCustodyConfig{ConfigurationID: "reference-password-v1", Keys: c.OTP.RiskKeys},
		Coordinator: coordinator, SigningKey: loginSigner, VerificationKeys: map[string]ed25519.PublicKey{"reference-password": private.Public().(ed25519.PublicKey)},
		Issuer: origin, Environment: "test", PolicyID: "password-login", ProofTTL: time.Minute, IdentifierKey: bytes.Repeat([]byte{114}, 32), Origins: []string{origin}, CallbackURLs: []string{callback},
	}}
	c.PasswordSignin.PreAuth = &reference.PasswordPreAuthConfiguration{ActorID: "AAAAAAAAAAAAAAAAAAAAAw", Origin: origin, CallbackURL: callback, FlowKeyIndex: 0, AuditRetentionVersion: 1, FlowTTL: 5 * time.Minute, TokenSize: 32, Cookie: c.OTP.PreAuth.Cookie}
	c.HTTPPasswordSignin = &reference.HTTPPasswordSigninConfiguration{ActorID: "AAAAAAAAAAAAAAAAAAAAAw", PolicyRevision: 9}
}

func proveNativeServerPasswordReset(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, client *http.Client, baseURL, origin string, otpFlow sessionhttp.PreAuthResponse, cookies []*http.Cookie, messages <-chan referenceResetDeliveryMessage, native passwordpg.ResetConfig, signin passwordpg.SigninConfig, selectedDelivery *referenceResetDeliveryProfile) {
	t.Helper()
	// The preexisting account has no password/factor authority yet: enumeration
	// suppression must still produce a committed, replay-stable public response
	// through the actual graph, without generating or delivering a grant.
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]string{"commandID": string(command), "identifier": "recipient@example.invalid", "callbackURL": origin + "/reset"})
	if err != nil {
		t.Fatal(err)
	}
	key := "reference-reset-001"
	invoke := func(path, key string, body []byte) ([]byte, int) {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Origin", origin)
		completion := path == "/v1/password/reset-complete"
		localize := completion && selectedDelivery != nil && selectedDelivery.localizeCompletion
		if selectedDelivery != nil && (path == "/v1/password/reset-request" || localize) {
			request.Header.Set("Accept-Language", selectedDelivery.language)
		}
		if key != "" {
			request.Header.Set("Idempotency-Key", key)
		}
		for _, cookie := range cookies {
			request.AddCookie(cookie)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		wire, err := io.ReadAll(io.LimitReader(response.Body, 16385))
		if err != nil || len(wire) > 16384 || len(response.Cookies()) != 0 {
			t.Fatal("reference reset response custody", response.StatusCode)
		}
		if completion {
			var display struct {
				Code    string `json:"error"`
				Message string `json:"message"`
			}
			if json.Unmarshal(wire, &display) != nil {
				t.Fatal("reference reset completion did not return JSON", response.StatusCode)
			}
			language := response.Header.Get("Content-Language")
			if localize && response.StatusCode != http.StatusOK {
				if display.Code == "" || display.Message != "fi: "+display.Code || language != "fi" || !strings.Contains(strings.Join(response.Header.Values("Vary"), ","), "Accept-Language") {
					t.Fatal("selected completion did not preserve the error code with Finnish display text", response.StatusCode, display.Code)
				}
			} else if display.Message != "" || language != "" {
				t.Fatal("completion localization escaped a selected error", response.StatusCode)
			}
		}
		return wire, response.StatusCode
	}
	call := func() ([]byte, passwordhttp.ResetRequestResponse) {
		t.Helper()
		wire, status := invoke("/v1/password/reset-request", key, body)
		var out passwordhttp.ResetRequestResponse
		if status != http.StatusOK || json.Unmarshal(wire, &out) != nil || !out.Accepted || out.CommitOutcome != "committed" {
			t.Fatal("reference native reset request", status, out.Error)
		}
		return wire, out
	}
	first, acknowledgement := call()
	repeated, replay := call()
	if !bytes.Equal(first, repeated) || acknowledgement.CommandID != replay.CommandID {
		t.Fatal("reference reset replay changed original response")
	}
	var grants, intents int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM capability_identity_one_use),(SELECT count(*) FROM identity.delivery_intents)`).Scan(&grants, &intents); err != nil || grants != 0 || intents != 0 {
		t.Fatal("suppressed reference reset issued delivery", err)
	}
	if _, err := workers.ProcessDeliveryOne(ctx, 0); err != nil {
		t.Fatal(err)
	}
	select {
	case <-messages:
		t.Fatal("suppressed reset sent a message")
	default:
	}
	// Explicit preexisting-account fixture: authoritative known-empty factor
	// state and password material are installed together. This is not proof of
	// signup; it must never be inferred from the preceding missing authority.
	seed, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	seedBytes, err := base64.RawURLEncoding.DecodeString(string(seed))
	if err != nil {
		t.Fatal(err)
	}
	hash, err := native.Screening.Primitive.Hash(ctx, []byte("synthetic-reference-old-password"))
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES($1,$2,'identity.password.signup',$3,1,$4)`, []any{seedBytes, otpTenant, bytes.Repeat([]byte{1}, 32), []byte{1}}},
		{`INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES($1,$2,'identity.password.signup')`, []any{seedBytes, otpTenant}},
		{`INSERT INTO identity.credential_references(tenant_id,user_id,credential_id,kind,owner,version,enabled) VALUES($1,'AAAAAAAAAAAAAAAAAAAAAg','password',1,'identity/password',1,true)`, []any{otpTenant}},
		{`INSERT INTO identity_password.credentials(tenant_id,user_id,credential_id,version,algorithm,encoded_hash) VALUES($1,'AAAAAAAAAAAAAAAAAAAAAg','password',1,'argon2id',$2)`, []any{otpTenant, hash.String()}},
		{`INSERT INTO identity_mfa.factor_authorities(tenant_id,user_id,version,active_factors,initialized_command_id,initialized_purpose) VALUES($1,'AAAAAAAAAAAAAAAAAAAAAg',1,0,$2,'identity.password.signup')`, []any{otpTenant, seedBytes}},
	} {
		if _, err := f.pool.Raw().Exec(ctx, row.sql, row.args...); err != nil {
			t.Fatal("preexisting password/factor fixture", err)
		}
	}
	foreignMethod, err := json.Marshal(map[string]string{"flowID": string(otpFlow.FlowID), "identifier": "recipient@example.invalid", "password": "synthetic-reference-old-password", "callbackURL": signin.CallbackURLs[0]})
	if err != nil {
		t.Fatal(err)
	}
	denied, deniedStatus := invoke("/v1/password/signin", "", foreignMethod)
	var methodDenial passwordhttp.SigninResponse
	// The password transport deliberately maps original-custody authentication
	// failure to unavailable, without exposing the failed native predicate.
	if deniedStatus != http.StatusServiceUnavailable || json.Unmarshal(denied, &methodDenial) != nil || methodDenial.Error != "unavailable" || methodDenial.SignedIn || methodDenial.SessionID != "" {
		t.Fatal("OTP original flow authenticated as password", deniedStatus)
	}
	var unchanged int
	if err := f.pool.Raw().QueryRow(ctx, "SELECT count(*) FROM session_store.preauth_transactions WHERE tenant_id=$1 AND flow_id=$2 AND state='issued'", otpTenant, string(otpFlow.FlowID)).Scan(&unchanged); err != nil || unchanged != 1 {
		t.Fatal("wrong-method denial changed original OTP custody", err)
	}
	before, beforeToken := referencePasswordLogin(t, ctx, f, client, baseURL, origin, cookies, signin, "synthetic-reference-old-password")
	if !before.SignedIn || before.CommitOutcome != "committed" || before.SessionID == "" {
		t.Fatal("predecessor reference password login did not commit")
	}
	credential, err := session.NewCredential(session.CredentialBearer, beforeToken)
	if err != nil {
		t.Fatal(err)
	}
	validation, err := sessionpg.NewSessionService(f.pool, sessionpg.SessionServiceConfig{
		Repository: signin.Session, Profile: signin.Profile,
		Validation: session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: signin.Profile.Audience, Clock: clock.System{}, MaximumDuration: 2 * time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{signin.Issuance.LookupKey}},
	})
	if err != nil {
		t.Fatal(err)
	}
	get := session.GetRequest{TenantID: otpTenant, Credential: credential}
	if current, err := validation.Get(ctx, get); err != nil || !current.Authenticated {
		t.Fatal("predecessor reference session not usable", err)
	}
	command, err = identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	body, err = json.Marshal(map[string]string{"commandID": string(command), "identifier": "recipient@example.invalid", "callbackURL": origin + "/reset"})
	if err != nil {
		t.Fatal(err)
	}
	key = "reference-reset-eligible-001"
	first, _ = call()
	repeated, _ = call()
	if !bytes.Equal(first, repeated) {
		t.Fatal("eligible reference reset replay changed bytes")
	}
	if _, err := workers.ProcessDeliveryOne(ctx, 0); err != nil {
		t.Fatal("reference reset delivery", err)
	}
	var link string
	select {
	case message := <-messages:
		link = message.body
		if selectedDelivery != nil {
			link = strings.TrimSuffix(strings.TrimPrefix(message.body, selectedDelivery.bodyStart), "\n")
			if message.subject != selectedDelivery.subject || message.body != selectedDelivery.bodyStart+link+"\n" || message.recipient != "recipient@example.invalid" || message.contentType != "text/plain" {
				t.Fatal("reference reset sender received different selected-locale text or recipient")
			}
		}
	case <-ctx.Done():
		t.Fatal("reference reset delivery missing")
	}
	parsed, err := url.Parse(link)
	if err != nil || parsed.Scheme != "https" || parsed.Host != mustResetHost(t, origin) || parsed.Path != "/password/reset" || parsed.Query().Get("token") == "" {
		t.Fatal("reference reset delivery lost original link")
	}
	if _, err := workers.ProcessDeliveryOne(ctx, 0); err != nil {
		t.Fatal("reference reset replay delivery", err)
	}
	select {
	case <-messages:
		t.Fatal("reference reset replay sent a second message")
	default:
	}
	completion, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	// The original grant must survive provider denial, and neither credential
	// replacement nor predecessor-session revocation may precede screening.
	for _, candidate := range []string{"synthetic-reference-breached-password", "synthetic-reference-malformed-password", "synthetic-reference-outage-password", "synthetic-reference-redirect-password", "synthetic-reference-audit-unknown-password"} {
		denied, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		deniedBody, err := json.Marshal(map[string]string{"commandID": string(denied), "token": parsed.Query().Get("token"), "newPassword": candidate})
		if err != nil {
			t.Fatal(err)
		}
		wire, status := invoke("/v1/password/reset-complete", "", deniedBody)
		clear(deniedBody)
		var result passwordhttp.ResetCompleteResponse
		if json.Unmarshal(wire, &result) != nil || status == http.StatusOK || result.Completed || result.SessionsRevoked || result.CredentialVersion != 0 {
			t.Fatal("provider-denied password mutated reference account", status)
		}
		var version, resets, consumed int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT (SELECT version FROM identity_password.credentials WHERE tenant_id=$1 AND user_id='AAAAAAAAAAAAAAAAAAAAAg'),(SELECT count(*) FROM session_store.password_resets),(SELECT COALESCE(sum(uses),0) FROM capability_identity_one_use)`, otpTenant).Scan(&version, &resets, &consumed); err != nil || version != 1 || resets != 0 || consumed != 0 {
			t.Fatal("provider denial escaped protected mutation", err)
		}
		if current, err := validation.Get(ctx, get); err != nil || !current.Authenticated {
			t.Fatal("provider denial revoked predecessor session", err)
		}
		proveResetHIBPEvents(t, ctx, f, denied, native.PolicyID, candidate)
	}
	body, err = json.Marshal(map[string]string{"commandID": string(completion), "token": parsed.Query().Get("token"), "newPassword": "synthetic-reference-new-password"})
	if err != nil {
		t.Fatal(err)
	}
	defer clear(body)
	first, status := invoke("/v1/password/reset-complete", "", body)
	var complete passwordhttp.ResetCompleteResponse
	if status != http.StatusOK || json.Unmarshal(first, &complete) != nil || !complete.Completed || complete.CommitOutcome != "committed" || !complete.SessionsRevoked || complete.CredentialVersion != 2 {
		t.Fatal("reference reset completion", status, complete.Error)
	}
	repeated, status = invoke("/v1/password/reset-complete", "", body)
	if status != http.StatusOK || !bytes.Equal(first, repeated) {
		t.Fatal("reference reset completion replay changed original result")
	}
	proveResetHIBPEvents(t, ctx, f, completion, native.PolicyID, "synthetic-reference-new-password")
	var effects int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM capability_identity_one_use),(SELECT count(*) FROM identity.delivery_intents),(SELECT count(*) FROM session_store.password_resets)`).Scan(&grants, &intents, &effects); err != nil || grants != 1 || intents != 1 || effects != 1 {
		t.Fatal("reference reset retry duplicated issuance, delivery or effects", err)
	}
	repository, err := passwordpg.NewRepository(f.pool, native.Repository)
	if err != nil {
		t.Fatal(err)
	}
	material, err := repository.ReadPasswordCredential(ctx, password.CredentialKey{TenantID: otpTenant, SubjectID: "AAAAAAAAAAAAAAAAAAAAAg"})
	if err != nil {
		t.Fatal("reference reset material", err)
	}
	old, err := native.Screening.Primitive.Verify(ctx, []byte("synthetic-reference-old-password"), material.EncodedHash().String())
	if !errors.Is(err, primitive.ErrMismatch) || old.Match() {
		t.Fatal("old password accepted after reference reset", err)
	}
	current, err := native.Screening.Primitive.Verify(ctx, []byte("synthetic-reference-new-password"), material.EncodedHash().String())
	if err != nil || !current.Match() {
		t.Fatal("new password rejected after reference reset", err)
	}
	if current, err := validation.Get(ctx, get); err != nil || current.Authenticated {
		t.Fatal("reset retained usable predecessor credential", err)
	}
	sessionRepository, err := sessionpg.NewRepository(f.pool, signin.Session)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := sessionRepository.Get(ctx, otpTenant, before.SessionID)
	if err != nil || !stored.Revoked {
		t.Fatal("reset did not persist predecessor session revocation", err)
	}
	var revoked int
	if err := f.pool.Raw().QueryRow(ctx, "SELECT revoked_count FROM session_store.password_resets").Scan(&revoked); err != nil || revoked != 1 {
		t.Fatal("reset receipt omitted original live session", err)
	}
	rejected, _ := referencePasswordLogin(t, ctx, f, client, baseURL, origin, cookies, signin, "synthetic-reference-old-password")
	if rejected.SignedIn || rejected.CommitOutcome != "not_committed" || rejected.SessionID != "" {
		t.Fatal("old password obtained a reference session after reset")
	}
	accepted, acceptedToken := referencePasswordLogin(t, ctx, f, client, baseURL, origin, cookies, signin, "synthetic-reference-new-password")
	if !accepted.SignedIn || accepted.CommitOutcome != "committed" || accepted.SessionID == "" || accepted.SessionID == before.SessionID {
		t.Fatal("replacement password failed reference login")
	}
	newCredential, err := session.NewCredential(session.CredentialBearer, acceptedToken)
	if err != nil {
		t.Fatal(err)
	}
	if current, err := validation.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: newCredential}); err != nil || !current.Authenticated {
		t.Fatal("replacement-password session not usable", err)
	}
	// The plain reset graph selects password compromise; its restore proof is
	// required there, never skipped.
	if selectedDelivery == nil {
		compromise, err := features.PasswordCompromise()
		if err != nil {
			t.Fatal("the selected password compromise owner is unavailable", err)
		}
		proveReferencePasswordCompromiseRestore(t, ctx, f, compromise, workers, client, baseURL, origin, cookies, messages, signin, validation, newCredential, invoke)
	}
}

// proveReferencePasswordCompromiseRestore marks the user's password
// compromised through the selected native owner, then restores the account
// over HTTPS with the real link reset: ResetRequest, the delivered link and
// ResetComplete. The compromised password and its sessions stop working, and
// only the reset password signs in.
func proveReferencePasswordCompromiseRestore(t *testing.T, ctx context.Context, f liveStores, compromise *reference.PasswordCompromiseService, workers reference.WorkerSet, client *http.Client, baseURL, origin string, cookies []*http.Cookie, messages <-chan referenceResetDeliveryMessage, signin passwordpg.SigninConfig, validation *session.SessionService, prior session.Credential, invoke func(string, string, []byte) ([]byte, int)) {
	t.Helper()
	repository, err := passwordpg.NewRepository(f.pool, signin.Repository)
	if err != nil {
		t.Fatal(err)
	}
	user := identity.UserID("AAAAAAAAAAAAAAAAAAAAAg")
	material, err := repository.ReadPasswordCredential(ctx, password.CredentialKey{TenantID: otpTenant, SubjectID: user})
	if err != nil {
		t.Fatal(err)
	}
	a := material.Authority()
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	operator := authorization.DecisionContext{PolicyRevision: 9, CorrelationID: string(command), Request: authorization.Request{Tenant: otpTenant, Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: "AAAAAAAAAAAAAAAAAAAAAw"}, Action: "identity.password.mark-compromised", Resource: authorization.Resource{Type: "identity.user"}, Environment: authorization.Environment{Time: time.Now().UTC()}}}
	marked, err := compromise.MarkCompromised(ctx, passwordpg.PasswordCompromiseRequest{TenantID: otpTenant, UserID: user, CommandID: command, ExpectedUserVersion: a.User.Version, ExpectedCredentialVersion: a.Credential.Version, ExpectedAuthorityVersion: a.AuthorityVersion, Reason: "credential found in a breach corpus", Caller: operator})
	if err != nil || marked.Outcome != identity.CommitOutcomeCommitted || marked.CredentialVersion != a.Credential.Version+1 || marked.AuthorityVersion != a.AuthorityVersion+1 || marked.CascadeID == "" {
		t.Fatal("the reference password compromise did not commit", marked.Outcome, err)
	}
	// The operator reason is audited only as erasable free text about the
	// credential owner: the record carries the reference, and the text sits
	// beside it keyed by the user.
	var reasonRecords int
	var exactReason bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*),coalesce(bool_and(convert_from(r.canonical_record,'UTF8')::jsonb #>> '{attributes,admin.reason}'='free-text:v1'
 AND position($3 in convert_from(r.canonical_record,'UTF8'))=0 AND t.free_text=$3 AND t.subject_id=$4 AND t.tenant_id=r.tenant_id),false)
 FROM audit.records r JOIN audit.record_free_text t ON t.record_id=r.record_id AND t.attribute_key='admin.reason'
 WHERE r.tenant_id=$1 AND r.correlation_id=$2 AND r.action='identity.password.mark_compromised'`, otpTenant, string(command), "credential found in a breach corpus", string(user)).Scan(&reasonRecords, &exactReason); err != nil || reasonRecords != 1 || !exactReason {
		t.Fatal("the compromise reason was not audited as free text beside its reference record", reasonRecords, err)
	}
	t.Logf("compromise reason audited as free text: %d record(s)", reasonRecords)
	// The command itself keeps no readable copy: the kernel stores a command
	// only as its keyed claim fingerprint and binding-scope safe fields
	// (identity.identity_command_id_claims), the compromise row holds versions
	// only, and lifecycle events carry no feature fields. Scan every
	// identity-owned table, as text and as hex bytes, for the reason; only
	// the erasable audit free text may hold it.
	if found := referenceTablesHoldingText(t, ctx, f, "credential found in a breach corpus", true); len(found) != 0 {
		t.Fatal("the compromise reason is readable outside the erasable audit free text", found)
	}
	var pending int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.status_consumers c JOIN identity.status_cascades s USING(tenant_id,cascade_id) WHERE s.cascade_id=$1 AND s.cascade_kind='lifecycle.cascade.password_compromise' AND s.state='pending' AND c.state='pending'`, string(marked.CascadeID)).Scan(&pending); err != nil || pending != len(identity.PasswordCompromiseConsumers()) {
		t.Fatal("the reference compromise did not start its cascade with every consumer pending", pending, err)
	}
	if current, err := validation.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: prior}); err == nil && current.Authenticated {
		t.Fatal("a session of the compromised password stayed usable")
	}
	if denied, _ := referencePasswordLogin(t, ctx, f, client, baseURL, origin, cookies, signin, "synthetic-reference-new-password"); denied.SignedIn {
		t.Fatal("the compromised password signed in over HTTPS")
	}

	request, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]string{"commandID": string(request), "identifier": "recipient@example.invalid", "callbackURL": origin + "/reset"})
	if err != nil {
		t.Fatal(err)
	}
	wire, status := invoke("/v1/password/reset-request", "reference-reset-compromised-001", body)
	var accepted passwordhttp.ResetRequestResponse
	if status != http.StatusOK || json.Unmarshal(wire, &accepted) != nil || !accepted.Accepted || accepted.CommitOutcome != "committed" {
		t.Fatal("the reset link was not requested for the compromised password", status, accepted.Error)
	}
	if _, err := workers.ProcessDeliveryOne(ctx, 0); err != nil {
		t.Fatal("deliver the compromised account's reset link", err)
	}
	var link string
	select {
	case message := <-messages:
		link = message.body
	case <-ctx.Done():
		t.Fatal("the compromised account's reset link was not delivered")
	}
	parsed, err := url.Parse(link)
	if err != nil || parsed.Query().Get("token") == "" {
		t.Fatal("the compromised account's reset link lost its token")
	}
	completion, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	body, err = json.Marshal(map[string]string{"commandID": string(completion), "token": parsed.Query().Get("token"), "newPassword": "synthetic-reference-restored-password"})
	if err != nil {
		t.Fatal(err)
	}
	defer clear(body)
	wire, status = invoke("/v1/password/reset-complete", "", body)
	var complete passwordhttp.ResetCompleteResponse
	if status != http.StatusOK || json.Unmarshal(wire, &complete) != nil || !complete.Completed || complete.CommitOutcome != "committed" || complete.CredentialVersion != marked.CredentialVersion+1 {
		t.Fatal("the link reset did not restore the compromised password", status, complete.Error)
	}
	if denied, _ := referencePasswordLogin(t, ctx, f, client, baseURL, origin, cookies, signin, "synthetic-reference-new-password"); denied.SignedIn {
		t.Fatal("the compromised password signed in after the restore")
	}
	if restored, _ := referencePasswordLogin(t, ctx, f, client, baseURL, origin, cookies, signin, "synthetic-reference-restored-password"); !restored.SignedIn || restored.CommitOutcome != "committed" {
		t.Fatal("the restored password did not sign in over HTTPS")
	}
}

func proveResetHIBPEvents(t *testing.T, ctx context.Context, f liveStores, command identity.CommandID, policy, candidate string) {
	t.Helper()
	rows, err := f.pool.Raw().Query(ctx, `SELECT canonical_record FROM audit.records WHERE action LIKE 'identity.hibp.%' AND correlation_id=$1 ORDER BY recorded_at,record_id`, string(command))
	if err != nil {
		t.Fatal("native HIBP audit query failed", err)
	}
	defer rows.Close()
	var records []audit.Record
	for rows.Next() {
		var wire []byte
		if err := rows.Scan(&wire); err != nil {
			t.Fatal(err)
		}
		record, err := audit.ParseCanonicalJSON(wire, audit.DefaultLimits())
		if err != nil || bytes.Contains(wire, []byte(candidate)) || bytes.Contains(wire, []byte("recipient@example.invalid")) {
			t.Fatal("native HIBP audit disclosed secret or invalid canonical bytes")
		}
		if record.Context().TenantID() != otpTenant || record.Attributes()["command.id"] != string(command) || record.Policy().PolicyID != policy || record.Policy().Version != "9" || record.Subject().Type() != "authentication_attempt" || record.Actor().ID() != "AAAAAAAAAAAAAAAAAAAAAw" || record.Actor().Kind() != audit.ActorSystem || record.Attributes()["provider.profile"] != "hibp.range.padded.v1" {
			t.Fatal("native HIBP audit lost original workflow attribution")
		}
		var challenge bool
		if err := f.pool.Raw().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM capability_identity_one_use WHERE capability_id=$1 AND tenant_id=$2 AND origin_command_id IS NOT NULL)`, record.Subject().ID(), otpTenant).Scan(&challenge); err != nil || !challenge {
			t.Fatal("native HIBP audit invented its challenge subject", err)
		}
		records = append(records, record)
	}
	if rows.Err() != nil {
		t.Fatal(rows.Err())
	}
	want := 2
	if candidate == "synthetic-reference-new-password" || candidate == "synthetic-reference-audit-unknown-password" {
		want = 1
	}
	if len(records) != want || records[0].Action() != "identity.hibp.query_range" {
		t.Fatal("native reset did not persist exactly its required HIBP records", len(records))
	}
	queryOutcome, queryReason, providerResult := audit.OutcomeSucceeded, "completed", "accepted"
	switch candidate {
	case "synthetic-reference-malformed-password":
		queryOutcome, queryReason, providerResult = audit.OutcomeFailed, "provider_unavailable", "malformed"
	case "synthetic-reference-outage-password", "synthetic-reference-redirect-password":
		queryOutcome, queryReason, providerResult = audit.OutcomeFailed, "provider_unavailable", "unavailable"
	}
	if records[0].Outcome() != queryOutcome || records[0].ReasonCode() != queryReason || records[0].Attributes()["provider.result"] != providerResult {
		t.Fatal("native HIBP query rewrote provider outcome or failure classification")
	}
	if want == 2 {
		action := "identity.hibp.reject_range"
		if candidate == "synthetic-reference-breached-password" {
			action = "identity.hibp.detect_match"
		}
		if records[1].Action() != action || records[1].Context().CausationID() != records[0].ID() || records[1].Outcome() != audit.OutcomeSucceeded {
			t.Fatal("native HIBP secondary event lost query causation or detection semantics")
		}
	}
}

func mustResetHost(t *testing.T, origin string) string {
	t.Helper()
	u, err := url.Parse(origin)
	if err != nil {
		t.Fatal(err)
	}
	return u.Host
}
