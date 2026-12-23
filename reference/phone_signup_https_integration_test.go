//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	identityhttp "github.com/faustbrian/go-identity/http"
	otphttp "github.com/faustbrian/go-identity/http/otp"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/phone"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

type referencePhoneSignupPolicy struct{}

func (referencePhoneSignupPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	if string(c.Request.Tenant) == otpTenant && c.PolicyRevision == 9 && c.Request.Subject.Kind == authorization.SubjectServiceAccount && c.Request.Subject.ID == "AAAAAAAAAAAAAAAAAAAAAw" {
		switch c.Request.Action {
		case "identity.phone.send-verification", "identity.phone.verify", "identity.phone.verify.recover":
			return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
		}
	}
	return (referenceRegistrationPolicy{}).Decide(ctx, c)
}

type referencePhoneSignupHTTPSFixture struct {
	stores  liveStores
	workers reference.WorkerSet
	client  *http.Client
	base    string
	ctx     context.Context
	sms     <-chan referenceSignupDeliveryMessage
}

type referencePhoneSignupVerifyResponse struct {
	Verified      bool               `json:"verified"`
	CommandID     identity.CommandID `json:"commandID"`
	CommitOutcome string             `json:"commitOutcome"`
	SessionID     string             `json:"sessionID"`
	Recovery      *json.RawMessage   `json:"recovery"`
	Error         string             `json:"error"`
}

func newReferencePhoneSignupHTTPSFixture(t *testing.T, ctx context.Context) referencePhoneSignupHTTPSFixture {
	t.Helper()
	f := newLiveStoresProfile(t, ctx, false, true)
	c, deps, worker := otpGraphConfiguration(t, f.config)
	deps.PostgreSQL = f.pool
	configureReferencePreAuth(t, &c)
	configureReferenceSignin(t, &c)
	network := httptest.NewUnstartedServer(nil)
	t.Cleanup(network.Close)
	origin := "https://" + network.Listener.Addr().String()
	c.OTP.PreAuth.Origin = origin
	c.Velocity.LeaseDuration, c.Velocity.PrimaryTimeout = 10*time.Second, referenceFixtureSetupTimeout(t)
	c.HTTPRate = &reference.HTTPRateConfiguration{Namespace: "reference-phone-signup", IdentifierKey: [32]byte{1}, MaximumDuration: time.Second, Timeout: 500 * time.Millisecond, LockTimeout: 250 * time.Millisecond, RollbackTimeout: 250 * time.Millisecond}
	deviceKey, err := session.NewBrowserDeviceKey(1, bytes.Repeat([]byte{107}, 32))
	if err != nil {
		t.Fatal(err)
	}
	deviceCookie, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_device", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	c.HTTPPreAuth = &reference.HTTPPreAuthConfiguration{Lifetime: session.LifetimeConfig{Default: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute, RefreshAfter: time.Minute, FreshFor: 15 * time.Minute}, Device: &session.BrowserDeviceConfig{Namespace: "reference-phone-signup", Keys: []session.BrowserDeviceKey{deviceKey}, ActiveVersion: 1, Lifetime: 24 * time.Hour, Cookie: deviceCookie}}
	configureReferencePasswordReset(t, &c, origin, f.pool, true)
	configureReferenceRegistration(t, &c, origin, referencePhoneSignupPolicy{})
	// Retain the native baseline owners but do not let an unrelated HTTP
	// feature install the atomic rate history needed by signup Verify.
	c.HTTPPasswordReset, c.HTTPPasswordSignin, c.HTTPPasswordSignup = nil, nil, nil
	c.HTTPRegistrationVerification, c.HTTPPasswordVerification, c.HTTPEmailSignin = nil, nil, nil
	c.HTTPRate.AtomicAdmission = false
	signin := c.PasswordSignin.Native
	c.Session = &reference.SessionConfiguration{Native: sessionpg.SignOutServiceConfig{Execution: sessionpg.IssueExecutorConfig{Repository: signin.Session, Profile: sessionpg.IssueAdmissionConfig(signin.Profile), Coordinator: signin.Coordinator, Authorization: c.OTP.RequestKeys.Policy.Authorization, Clock: clock.System{}, PolicyID: "session-signout", PolicyVersion: 9, AuditRetentionVersion: 1}, Validation: session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: signin.Profile.Audience, MaximumDuration: 2 * time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{signin.Issuance.LookupKey}}, Cookie: signin.Issuance.Cookie, MaximumDuration: 3 * time.Second}, CSRFKeys: []session.CSRFKey{signin.CSRFKey}}
	c.HTTPSession = &reference.HTTPSessionConfiguration{Transport: session.CredentialCookie, TrustedOrigins: []identityhttp.Origin{identityhttp.Origin(origin)}, RateNamespace: "reference-phone-signup-session", EmergencyMaximumKeys: 128, Degraded: func(context.Context, identityhttp.SafeRateEvent) error {
		t.Error("phone signup unexpectedly used degraded rate admission")
		return nil
	}}
	numbers, err := phone.NewNumberPolicy(phone.NumberPolicySpec{Profile: phone.CurrentNumberProfile(), MaximumInputBytes: 64})
	if err != nil {
		t.Fatal(err)
	}
	// A two-minute resend interval holds through the whole journey, so the
	// taken-number resend at its end is still inside it on a slow runner.
	profile, err := otp.NewCodeProfile(otp.CodeProfileSpec{Purpose: otp.PurposePhoneVerification, Alphabet: "0123456789", Length: 6, TTL: 5 * time.Minute, ResendInterval: 2 * time.Minute, MaximumSends: 3, Attempts: 3, Replacement: otp.ReplacePrevious})
	if err != nil {
		t.Fatal(err)
	}
	codes, err := otp.NewAttemptPolicy(profile, otp.CheckPolicySpec{LockoutAfter: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	keys, err := kernel.NewRequestKeyConfig("reference-phone-signup", [32]byte{235}, c.OTP.RequestKeys.Policy)
	if err != nil {
		t.Fatal(err)
	}
	c.PhoneSignup = &reference.PhoneSignupConfiguration{Policy: numbers, CodePolicy: codes, RequestKeys: keys, TemplateID: "phone-signup-code", TemplateVersion: 1, ProviderVersion: 2, LocaleChain: []string{"en"}, Domain: kernel.PhoneEnrollmentDomainConfig{NormalizationProfile: numbers.Profile().ID, NormalizationVersion: numbers.Profile().Version, CurrentIdentifierKeyVersion: 1, RetainedIdentifierKeys: map[uint32][32]byte{1: {232}}, ReuseCooldown: 30 * 24 * time.Hour}}
	c.HTTPPhoneSignup = &reference.HTTPPhoneSignupConfiguration{ActorID: "AAAAAAAAAAAAAAAAAAAAAw", PolicyRevision: 9}
	c.Delivery.Enqueue.Custody.ProviderProfiles[2] = deliverypg.ProviderProfile{Provider: "phone-signup-capture", PolicyVersion: 1}
	c.Delivery.Templates = append(c.Delivery.Templates, delivery.Template{ID: "phone-signup-code", Version: 1, Channel: delivery.ChannelSMS, Locale: "en", Body: "{{.code}}", ContentType: "text/plain", RequiredVariables: []string{"code"}, VariableSchema: []delivery.VariableSchema{{Name: "code", Kind: "code", Sensitive: true}}, MaxRenderedBytes: 128})
	selectDurableReferenceAdmission(&c)
	messages := make(chan referenceSignupDeliveryMessage, 1)
	deps.DeliverySender = referenceSignupDeliverySender{messages: messages}
	stores, err := reference.ComposeStores(c, deps)
	if err != nil {
		t.Fatal("phone signup reference composition", err)
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if err := stores.Close(cleanup); err != nil {
			t.Error("phone signup stores cleanup", err)
		}
		if _, err := f.pool.Raw().Exec(cleanup, `DO $$
DECLARE owned_role text;
BEGIN
  FOREACH owned_role IN ARRAY ARRAY['audit_writer','audit_reader','audit_retention'] LOOP
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = owned_role) THEN
      EXECUTE format('DROP OWNED BY %I', owned_role);
      EXECUTE format('DROP ROLE %I', owned_role);
    END IF;
  END LOOP;
END $$`); err != nil {
			t.Error("phone signup fixture audit cleanup", err)
		}
	})
	providers, err := reference.ComposeProviders(stores)
	if err != nil {
		t.Fatal(err)
	}
	smsWorker := worker
	smsWorker.ProviderConfigVersion = 2
	workers, err := reference.ComposeWorkers(stores, providers, worker, smsWorker)
	if err != nil {
		t.Fatal(err)
	}
	features, err := reference.ComposeFeatures(stores, providers, workers)
	if err != nil {
		t.Fatal(err)
	}
	modules := []reference.ModuleID{"identity/postgres", "identity/risk/postgres", "identity/otp/postgres", "identity/session/postgres", "identity/delivery/postgres", "authorization/postgres", "audit/postgres", "outbox/postgres", "outbox/postgres/identity", "rate-limit/postgres", "identity/password/postgres", "identity/mfa/postgres", "capability/postgres/identity"}
	migration := applyRequest(t, ctx, stores, modules)
	if out, err := stores.ReferenceMigrationApply(ctx, migration); err != nil || out.Result.State() != reference.MigrationApplied {
		t.Fatal("phone signup reference migrations", err, out.Result.State())
	}
	policies := identity.PolicySet{
		Authorize:  c.OTP.RequestKeys.Policy.Authorization,
		AssessRisk: func(context.Context, identity.RiskPolicyInput) (identity.RiskPolicyDecision, error) { panic("unused") },
		MapClaims: func(context.Context, identity.ClaimsPolicyInput) (identity.ClaimsPolicyDecision, error) {
			panic("unused")
		},
		DecideRetention: func(context.Context, identity.RetentionPolicyInput) (identity.RetentionPolicyDecision, error) {
			panic("unused")
		},
		Redact: func(context.Context, identity.RedactionPolicyInput) (identity.RedactionPolicyDecision, error) {
			panic("unused")
		},
	}
	config := reference.ReferenceConfig{Profile: reference.PostgresOnly, Policies: policies, HTTP: identityhttp.TransportPolicy{Network: identityhttp.NetworkConfig{Limits: identityhttp.Limits{MaximumHeaderBytes: 32768, MaximumURLBytes: 4096, MaximumBodyBytes: 16384, MaximumDecodedBytes: 16384, MaximumFields: 64, MaximumDepth: 8}, MaximumForwardedHops: 1, TenantHosts: []identityhttp.TenantHost{{Host: "127.0.0.1", TenantID: otpTenant}}, PublicHosts: []string{"localhost"}}, HandlerTimeout: 4 * time.Second, Document: identityhttp.DocumentConfig{Title: "Phone signup reference", Version: "1"}}, Migration: reference.MigrationPolicy{LockTimeout: time.Second, CommandRetention: time.Hour}, Workers: reference.WorkerPolicy{MaxConcurrency: 1, LeaseDuration: time.Minute, DrainTimeout: time.Second}, Tenant: reference.TenantPolicy{Resolver: &nativeServerTenant{}}}
	server, err := reference.NewServer(config, deps, features)
	if err != nil {
		t.Fatal("phone signup HTTPS server", err)
	}
	network.Config.Handler = server.Handler()
	network.StartTLS()
	client := network.Client()
	client.Timeout = 5 * time.Second
	if err := features.Initialize(ctx); err != nil {
		t.Fatal("phone signup reference initialization", err)
	}
	return referencePhoneSignupHTTPSFixture{stores: f, workers: workers, client: client, base: network.URL, ctx: ctx, sms: messages}
}

func (f referencePhoneSignupHTTPSFixture) call(t *testing.T, method, path string, body any, key string, cookies []*http.Cookie) (*http.Response, []byte) {
	t.Helper()
	var data []byte
	if body != nil {
		var err error
		data, err = json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
	}
	r, err := http.NewRequestWithContext(f.ctx, method, f.base+path, bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Origin", f.base)
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	if key != "" {
		r.Header.Set("Idempotency-Key", key)
	}
	for _, cookie := range cookies {
		r.AddCookie(cookie)
	}
	response, err := f.client.Do(r)
	if err != nil {
		t.Fatal("phone signup HTTPS request", err)
	}
	wire, err := io.ReadAll(io.LimitReader(response.Body, 16385))
	closed := response.Body.Close()
	if err != nil || closed != nil || len(wire) > 16384 || response.Header.Get("Cache-Control") != "no-store" || response.TLS == nil || !response.TLS.HandshakeComplete || len(response.TLS.VerifiedChains) == 0 {
		t.Fatal("phone signup HTTPS response violated bounds, cleanup or TLS custody")
	}
	return response, wire
}

func TestReferencePostgresPhoneSignupHTTPS(t *testing.T) {
	for _, remember := range []bool{false, true} {
		t.Run(map[bool]string{false: "browser", true: "persistent"}[remember], func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second+referenceFixtureSetupTimeout(t))
			defer cancel()
			f := newReferencePhoneSignupHTTPSFixture(t, ctx)
			const number = "+12025550123"
			r, wire := f.call(t, http.MethodPost, "/v1/session/preauth-issue", map[string]any{"method": "phone-signup", "identifier": number, "remember": remember}, "", nil)
			var flow sessionhttp.PreAuthResponse
			if r.StatusCode != http.StatusOK || json.Unmarshal(wire, &flow) != nil || !flow.Issued || flow.FlowID == "" || len(r.Cookies()) != 2 {
				t.Fatal("explicit original phone signup initiation failed", r.StatusCode)
			}
			browser := r.Cookies()
			r, wire = f.call(t, http.MethodPost, "/v1/phone/send-verification", map[string]any{"flowID": flow.FlowID, "number": number}, "reference-phone-signup-original", browser)
			var sent otphttp.SendResponse
			if r.StatusCode != http.StatusAccepted || json.Unmarshal(wire, &sent) != nil || !sent.Accepted || sent.CommandID == "" || sent.CommitOutcome != "committed" || len(r.Cookies()) != 0 || r.Header.Get("X-CSRF-Token") != "" || bytes.Contains(wire, []byte(number)) {
				t.Fatal("canonical phone signup Send did not commit neutral acceptance", r.StatusCode, sent.Error, sent.CommitOutcome)
			}
			if out, err := f.workers.ProcessDeliveryOne(ctx, 1); err != nil || !out.Claimed {
				t.Fatal("native encrypted signup SMS delivery failed", err)
			}
			var message referenceSignupDeliveryMessage
			select {
			case message = <-f.sms:
			case <-ctx.Done():
				t.Fatal("phone signup SMS was not delivered")
			}
			code := message.body
			// resend sends again from a fresh flow and key, then retries that
			// same key: the retry must be the identical answer.
			resend := func(key string) (int, []byte) {
				t.Helper()
				r, wire := f.call(t, http.MethodPost, "/v1/session/preauth-issue", map[string]any{"method": "phone-signup", "identifier": number, "remember": remember}, "", nil)
				var fresh sessionhttp.PreAuthResponse
				if r.StatusCode != http.StatusOK || json.Unmarshal(wire, &fresh) != nil || !fresh.Issued {
					t.Fatal("fresh phone signup flow failed", r.StatusCode)
				}
				body, cookies := map[string]any{"flowID": fresh.FlowID, "number": number}, r.Cookies()
				r, first := f.call(t, http.MethodPost, "/v1/phone/send-verification", body, key, cookies)
				retry, err := strconv.Atoi(r.Header.Get("Retry-After"))
				if r.StatusCode == http.StatusTooManyRequests && (err != nil || retry < 1 || retry > 120) {
					t.Fatal("phone signup 429 without a bounded Retry-After", r.Header.Get("Retry-After"))
				}
				if again, replay := f.call(t, http.MethodPost, "/v1/phone/send-verification", body, key, cookies); again.StatusCode != r.StatusCode || !bytes.Equal(replay, first) {
					t.Fatal("same-key phone signup retry changed its answer", r.StatusCode, again.StatusCode)
				}
				return r.StatusCode, first
			}
			withoutCommand := func(body []byte) []byte {
				t.Helper()
				var out map[string]any
				if json.Unmarshal(body, &out) != nil {
					t.Fatal("phone signup body is not JSON", string(body))
				}
				delete(out, "commandID")
				wire, _ := json.Marshal(out)
				return wire
			}
			effects := func() [2]int {
				t.Helper()
				var out [2]int
				if err := f.stores.pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity.delivery_intents),(SELECT count(*) FROM otp_store.challenges)`).Scan(&out[0], &out[1]); err != nil {
					t.Fatal(err)
				}
				return out
			}
			// A fresh send for the still-available number inside the resend
			// interval is a definite 429: no delivery is queued, no challenge
			// is stored and the worker finds nothing to send.
			before := effects()
			availableStatus, availableBody := resend("reference-phone-signup-resend-available")
			if availableStatus != http.StatusTooManyRequests {
				t.Fatal("phone signup resend inside the interval not a 429", availableStatus, string(availableBody))
			}
			if out, err := f.workers.ProcessDeliveryOne(ctx, 1); err != nil || out.Claimed || effects() != before {
				t.Fatal("a limited phone signup resend queued, stored or sent something", err, out.Claimed, before, effects())
			}
			if message.recipient != number || message.contentType != "text/plain" || len(code) != 6 || strings.Trim(code, "0123456789") != "" {
				t.Fatal("phone signup sender did not receive the original bounded SMS")
			}
			wrong := "000000"
			if wrong == code {
				wrong = "111111"
			}
			r, wire = f.call(t, http.MethodPost, "/v1/phone/verify", map[string]any{"flowID": flow.FlowID, "sendCommandID": sent.CommandID, "code": wrong}, "", browser)
			var denied referencePhoneSignupVerifyResponse
			if r.StatusCode != http.StatusServiceUnavailable || json.Unmarshal(wire, &denied) != nil || denied.Verified || denied.SessionID != "" || denied.CommandID == "" || denied.CommitOutcome != "not_committed" || denied.Recovery == nil || len(r.Cookies()) != 0 || r.Header.Get("X-CSRF-Token") != "" {
				t.Fatal("wrong signup code did not preserve credential-free original correlation", r.StatusCode, denied.Error, denied.CommitOutcome)
			}
			var accountExists bool
			if err := f.stores.pool.Raw().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM identity.users WHERE tenant_id=$1)`, otpTenant).Scan(&accountExists); err != nil || accountExists {
				t.Fatal("wrong signup code created an account", err)
			}
			f.requireOriginalRecovery(t, flow.FlowID, denied, browser)
			r, wire = f.call(t, http.MethodPost, "/v1/phone/verify", map[string]any{"flowID": flow.FlowID, "sendCommandID": sent.CommandID, "code": code}, "", browser)
			var verified referencePhoneSignupVerifyResponse
			if r.StatusCode != http.StatusOK || json.Unmarshal(wire, &verified) != nil || !verified.Verified || verified.CommitOutcome != "committed" || verified.CommandID == "" || verified.SessionID == "" || verified.Recovery == nil || len(r.Cookies()) != 1 || r.Header.Get("X-CSRF-Token") == "" {
				t.Fatal("canonical signup Verify did not deliver the original authenticated session", r.StatusCode, verified.Error, verified.CommitOutcome)
			}
			cookies, csrf := r.Cookies(), r.Header.Get("X-CSRF-Token")
			cookie := cookies[0]
			if cookie.Name != "__Host-session" || !cookie.Secure || !cookie.HttpOnly || cookie.Path != "/" || cookie.Domain != "" || (cookie.MaxAge > 0) != remember || cookie.Expires.IsZero() != !remember || bytes.Contains(wire, []byte(cookie.Value)) || bytes.Contains(wire, []byte(code)) || bytes.Contains(wire, []byte(csrf)) || bytes.Contains(wire, []byte(number)) {
				t.Fatal("phone signup weakened remember policy or disclosed credentials")
			}
			// The issued session may be ambient, but cannot replace the original custody.
			f.requireOriginalRecovery(t, flow.FlowID, verified, append(append([]*http.Cookie(nil), browser...), cookie))
			r, _ = f.call(t, http.MethodPost, "/v1/phone/verify/recover", map[string]any{"method": "phone-signup", "flowID": flow.FlowID, "recovery": verified.Recovery}, "", cookies)
			if r.StatusCode != http.StatusBadRequest || len(r.Cookies()) != 0 || r.Header.Get("X-CSRF-Token") != "" {
				t.Fatal("current session substituted for original phone signup recovery custody", r.StatusCode)
			}
			r, wire = f.call(t, http.MethodGet, "/v1/session/get", nil, "", cookies)
			var current sessionhttp.GetResponse
			if r.StatusCode != http.StatusOK || json.Unmarshal(wire, &current) != nil || !current.Authenticated || current.Principal == nil || current.Principal.TenantID != otpTenant || current.Principal.UserID == "" || current.Session == nil || current.Session.ID != verified.SessionID {
				t.Fatal("new phone signup session failed its real authenticated HTTPS read", r.StatusCode)
			}
			var users, phones, verifiedPhones, passwords int
			if err := f.stores.pool.Raw().QueryRow(ctx, `SELECT
  (SELECT count(*) FROM identity.users WHERE tenant_id=$1),
  (SELECT count(*) FROM identity.identifiers WHERE tenant_id=$1 AND user_id=$2 AND kind='phone' AND canonical_value=$3),
  (SELECT count(*) FROM identity.identifiers WHERE tenant_id=$1 AND user_id=$2 AND kind='phone' AND canonical_value=$3 AND verified),
  (SELECT count(*) FROM identity_password.credentials WHERE tenant_id=$1 AND user_id=$2)`, otpTenant, string(current.Principal.UserID), number).Scan(&users, &phones, &verifiedPhones, &passwords); err != nil || users != 1 || phones != 1 || verifiedPhones != 1 || passwords != 0 {
				t.Fatal("public SMS signup did not create exactly its verified phone account without a password", err)
			}
			// The number is now taken. A send for it inside the interval is
			// the same refusal as for an available number, so the route does
			// not tell whether the number has an account.
			takenStatus, takenBody := resend("reference-phone-signup-resend-taken")
			if takenStatus != http.StatusTooManyRequests || !bytes.Equal(withoutCommand(takenBody), withoutCommand(availableBody)) || len(takenBody) != len(availableBody) {
				t.Fatal("phone signup resend depends on whether the number is taken", takenStatus, string(takenBody), string(availableBody))
			}
		})
	}
}

func (f referencePhoneSignupHTTPSFixture) requireOriginalRecovery(t *testing.T, flowID identity.PreAuthTransactionID, original referencePhoneSignupVerifyResponse, cookies []*http.Cookie) {
	t.Helper()
	r, wire := f.call(t, http.MethodPost, "/v1/phone/verify/recover", map[string]any{"method": "phone-signup", "flowID": flowID, "recovery": original.Recovery}, "", cookies)
	var recovered referencePhoneSignupVerifyResponse
	decodeErr := json.Unmarshal(wire, &recovered)
	matchedCommand := decodeErr == nil && recovered.CommandID == original.CommandID
	matchedRecovery := decodeErr == nil && recovered.Recovery != nil && bytes.Equal(*recovered.Recovery, *original.Recovery)
	if r.StatusCode != http.StatusOK || decodeErr != nil || recovered.Verified || !matchedCommand || recovered.CommitOutcome != original.CommitOutcome || recovered.SessionID != original.SessionID || !matchedRecovery || len(r.Cookies()) != 0 || r.Header.Get("X-CSRF-Token") != "" {
		t.Fatalf("phone signup history did not retain the original result without credentials: status=%d decoded=%t notCommitted=%t committed=%t matchingCommand=%t matchingRecovery=%t", r.StatusCode, decodeErr == nil, recovered.CommitOutcome == "not_committed", recovered.CommitOutcome == "committed", matchedCommand, matchedRecovery)
	}
}
