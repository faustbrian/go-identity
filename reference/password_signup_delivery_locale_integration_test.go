//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	identityhttp "github.com/faustbrian/go-identity/http"
	emailhttp "github.com/faustbrian/go-identity/http/email"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

type referenceSignupDeliveryMessage struct {
	subject, body, recipient, contentType string
}

type referenceSignupDeliverySender struct {
	messages chan<- referenceSignupDeliveryMessage
}

func (s referenceSignupDeliverySender) Send(ctx context.Context, attempt delivery.Attempt) (delivery.DeliveryResult, error) {
	message := referenceSignupDeliveryMessage{
		subject: attempt.Subject, body: attempt.Body,
		recipient: attempt.Recipient, contentType: attempt.ContentType,
	}
	select {
	case s.messages <- message:
		return delivery.DeliveryResult{State: delivery.StateAccepted, ObservedAt: time.Now().UTC()}, nil
	case <-ctx.Done():
		return delivery.DeliveryResult{}, ctx.Err()
	}
}

func TestReferencePasswordSignupConfiguredDeliveryLocale(t *testing.T) {
	for _, profile := range []struct {
		name              string
		finnishAvailable  bool
		requestLocales    bool
		captcha           string
		withdrawCaptcha   bool
		expectedSubject   string
		expectedBodyStart string
	}{
		{name: "configured-finnish-priority", finnishAvailable: true, expectedSubject: "Vahvista sähköpostiosoitteesi", expectedBodyStart: "Vahvista osoitteesi: "},
		{name: "missing-finnish-falls-back-to-english", expectedSubject: "Verify your email address", expectedBodyStart: "Verify your address: "},
		{name: "request-selected-finnish-and-english", finnishAvailable: true, requestLocales: true},
		{name: "turnstile-signup-and-delivery", captcha: "turnstile", expectedSubject: "Verify your email address", expectedBodyStart: "Verify your address: "},
		{name: "recaptcha-v3-signup-and-delivery", captcha: "recaptcha", expectedSubject: "Verify your email address", expectedBodyStart: "Verify your address: "},
		{name: "hcaptcha-publisher-pro-signup-and-delivery", captcha: "hcaptcha", expectedSubject: "Verify your email address", expectedBodyStart: "Verify your address: "},
		{name: "captchafox-free-signup-and-delivery", captcha: "captchafox", expectedSubject: "Verify your email address", expectedBodyStart: "Verify your address: "},
		{name: "hcaptcha-withdrawn-issuance", captcha: "hcaptcha", withdrawCaptcha: true, expectedSubject: "Verify your email address", expectedBodyStart: "Verify your address: "},
		{name: "captchafox-withdrawn-issuance", captcha: "captchafox", withdrawCaptcha: true, expectedSubject: "Verify your email address", expectedBodyStart: "Verify your address: "},
	} {
		t.Run(profile.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second+referenceFixtureSetupTimeout(t))
			defer cancel()
			f := newLiveStoresProfile(t, ctx, false, true)
			c, deps, worker := otpGraphConfiguration(t, f.config)
			deps.PostgreSQL = f.pool
			configureReferencePreAuth(t, &c)
			configureReferenceSignin(t, &c)
			network := httptest.NewUnstartedServer(nil)
			t.Cleanup(network.Close)
			origin := "https://" + network.Listener.Addr().String()
			c.OTP.PreAuth.Origin = origin
			c.Velocity.LeaseDuration = 10 * time.Second
			c.Velocity.PrimaryTimeout = referenceFixtureSetupTimeout(t)
			c.HTTPRate = &reference.HTTPRateConfiguration{Namespace: "reference-signup-delivery-locale", IdentifierKey: [32]byte{1}, MaximumDuration: time.Second, Timeout: 500 * time.Millisecond, LockTimeout: 250 * time.Millisecond, RollbackTimeout: 250 * time.Millisecond}
			deviceKey, err := session.NewBrowserDeviceKey(1, bytes.Repeat([]byte{107}, 32))
			if err != nil {
				t.Fatal(err)
			}
			deviceCookie, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_device", SameSite: http.SameSiteLaxMode})
			if err != nil {
				t.Fatal(err)
			}
			c.HTTPPreAuth = &reference.HTTPPreAuthConfiguration{Lifetime: session.LifetimeConfig{Default: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute, RefreshAfter: time.Minute, FreshFor: 15 * time.Minute}, Device: &session.BrowserDeviceConfig{Namespace: "reference-signup-delivery-locale", Keys: []session.BrowserDeviceKey{deviceKey}, ActiveVersion: 1, Lifetime: 24 * time.Hour, Cookie: deviceCookie}}
			configureReferencePasswordReset(t, &c, origin, f.pool, true)
			var screens *atomic.Int32
			var captchaChecks, captchaAllowed, captchaVerifies atomic.Int32
			var captchaWithdrawn atomic.Bool
			captchaSelected := profile.captcha != ""
			if captchaSelected {
				screens = configureReferenceRegistration(t, &c, origin, referenceCaptchaRegistrationPolicy{checks: &captchaChecks, allowed: &captchaAllowed, withdrawn: &captchaWithdrawn})
			} else {
				screens = configureReferenceRegistration(t, &c, origin)
			}
			c.PasswordSignup.Native.Delivery.Locales = []string{"fi", "en"}
			c.PasswordSignup.Native.Delivery.RequestLocales = profile.requestLocales
			for i := range c.Delivery.Templates {
				if c.Delivery.Templates[i].ID != "registration" {
					continue
				}
				english := &c.Delivery.Templates[i]
				english.Subject = "Verify your email address"
				english.Body = "Verify your address: {{.link}}\n"
				if profile.finnishAvailable {
					finnish := *english
					finnish.Locale = "fi"
					finnish.Subject = "Vahvista sähköpostiosoitteesi"
					finnish.Body = "Vahvista osoitteesi: {{.link}}\n"
					c.Delivery.Templates = append(c.Delivery.Templates, finnish)
				}
				break
			}
			selectDurableReferenceAdmission(&c)
			var providerCalls func() int32
			if captchaSelected {
				providerCalls = selectReferenceSignupCaptcha(t, &c, &captchaVerifies, profile.captcha)
			}
			messages := make(chan referenceSignupDeliveryMessage, 2)
			deps.DeliverySender = referenceSignupDeliverySender{messages: messages}
			if profile.requestLocales {
				assertReferenceSignupDeliveryLocaleTemplates(t, ctx, c, deps)
			}
			stores, err := reference.ComposeStores(c, deps)
			if err != nil {
				t.Fatal("configured delivery composition", err)
			}
			t.Cleanup(func() {
				bounded, stop := context.WithTimeout(context.Background(), 5*time.Second)
				defer stop()
				if err := stores.Close(bounded); err != nil {
					t.Error("configured delivery graph cleanup", err)
				}
				if _, err := f.pool.Raw().Exec(bounded, `DO $$
DECLARE owned_role text;
BEGIN
  FOREACH owned_role IN ARRAY ARRAY['audit_writer','audit_reader','audit_retention'] LOOP
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = owned_role) THEN
      EXECUTE format('DROP OWNED BY %I', owned_role);
      EXECUTE format('DROP ROLE %I', owned_role);
    END IF;
  END LOOP;
END $$`); err != nil {
					t.Error("owned fixture audit cleanup", err)
				}
			})
			providers, err := reference.ComposeProviders(stores)
			if err != nil {
				t.Fatal(err)
			}
			workers, err := reference.ComposeWorkers(stores, providers, worker)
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
				t.Fatal("configured delivery migration", err, out.Result.State())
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
			config := reference.ReferenceConfig{
				Profile:   reference.PostgresOnly,
				Policies:  policies,
				HTTP:      identityhttp.TransportPolicy{Network: identityhttp.NetworkConfig{Limits: identityhttp.Limits{MaximumHeaderBytes: 32768, MaximumURLBytes: 4096, MaximumBodyBytes: 16384, MaximumDecodedBytes: 16384, MaximumFields: 64, MaximumDepth: 8}, MaximumForwardedHops: 1, TenantHosts: []identityhttp.TenantHost{{Host: "127.0.0.1", TenantID: otpTenant}}, PublicHosts: []string{"localhost"}}, HandlerTimeout: 4 * time.Second, Document: identityhttp.DocumentConfig{Title: "Configured signup delivery locale", Version: "1"}},
				Migration: reference.MigrationPolicy{LockTimeout: time.Second, CommandRetention: time.Hour},
				Workers:   reference.WorkerPolicy{MaxConcurrency: 1, LeaseDuration: time.Minute, DrainTimeout: time.Second},
				Tenant:    reference.TenantPolicy{Resolver: &nativeServerTenant{}},
			}
			server, err := reference.NewServer(config, deps, features)
			if err != nil {
				t.Fatal("configured delivery HTTPS server", err)
			}
			network.Config.Handler = server.Handler()
			network.StartTLS()
			client := network.Client()
			client.Timeout = 5 * time.Second
			if err := features.Initialize(ctx); err != nil {
				t.Fatal(err)
			}
			invoke := func(path string, body any, key string, cookies []*http.Cookie, language string) (*http.Response, []byte) {
				t.Helper()
				encoded, err := json.Marshal(body)
				if err != nil {
					t.Fatal(err)
				}
				request, err := http.NewRequestWithContext(ctx, http.MethodPost, network.URL+path, bytes.NewReader(encoded))
				if err != nil {
					t.Fatal(err)
				}
				request.Header.Set("Content-Type", "application/json")
				request.Header.Set("Origin", origin)
				if language != "" {
					request.Header.Set("Accept-Language", language)
				}
				if key != "" {
					request.Header.Set("Idempotency-Key", key)
				}
				for _, cookie := range cookies {
					request.AddCookie(cookie)
				}
				response, err := client.Do(request)
				if err != nil {
					t.Fatal("configured delivery HTTPS request", err)
				}
				payload, err := io.ReadAll(io.LimitReader(response.Body, 16385))
				closed := response.Body.Close()
				if err != nil || closed != nil || len(payload) > 16384 || response.Header.Get("Cache-Control") != "no-store" || bytes.Contains(payload, []byte("synthetic-registration-password")) {
					t.Fatal("configured delivery response bounds, cleanup or custody")
				}
				return response, payload
			}
			assertEffects := func(accounts, verified, consumed int) {
				t.Helper()
				var users, credentials, intents, grants, verifiedRows, uses int
				err := f.pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity.users),(SELECT count(*) FROM identity_password.credentials),(SELECT count(*) FROM identity.delivery_intents),(SELECT count(*) FROM capability_identity_one_use),(SELECT count(*) FROM identity.identifiers WHERE verified),(SELECT COALESCE(sum(uses),0) FROM capability_identity_one_use)`).Scan(&users, &credentials, &intents, &grants, &verifiedRows, &uses)
				if err != nil || users != accounts || credentials != accounts || intents != accounts || grants != accounts || verifiedRows != verified || uses != consumed {
					t.Fatal("configured delivery durable account, queue or confirmation effects", err)
				}
			}
			type deliveryAttempt struct {
				name, language, equivalentLanguage, changedLanguage string
				expectedSubject, expectedBodyStart                  string
			}
			attempts := []deliveryAttempt{
				{name: "static", language: "en", equivalentLanguage: "fi", expectedSubject: profile.expectedSubject, expectedBodyStart: profile.expectedBodyStart},
			}
			if profile.requestLocales {
				attempts = []deliveryAttempt{
					{name: "finnish", language: "fi-FI, en;q=0.5", equivalentLanguage: "fi, en;q=0.2", changedLanguage: "en, fi;q=0.5", expectedSubject: "Vahvista sähköpostiosoitteesi", expectedBodyStart: "Vahvista osoitteesi: "},
					{name: "english", language: "en-US, fi;q=0.5", equivalentLanguage: "en, fi;q=0.2", expectedSubject: "Verify your email address", expectedBodyStart: "Verify your address: "},
				}
			}
			for index, attempt := range attempts {
				response, payload := invoke("/v1/session/preauth-issue", map[string]string{"method": "signup"}, "", nil, "")
				var flow sessionhttp.PreAuthResponse
				if response.StatusCode != http.StatusOK || json.Unmarshal(payload, &flow) != nil || !flow.Issued {
					t.Fatal("configured delivery original signup flow", response.StatusCode)
				}
				cookies := response.Cookies()
				address := "registered-" + attempt.name + "@example.invalid"
				body := map[string]string{"flowID": string(flow.FlowID), "email": address, "password": "synthetic-registration-password", "callbackURL": origin + "/confirm"}
				key := "configured-locale-original-key-" + attempt.name
				if captchaSelected {
					missing, _ := invoke("/v1/password/signup", body, key, cookies, "")
					if missing.StatusCode != http.StatusBadRequest || providerCalls() != 0 || screens.Load() != 0 {
						t.Fatal("missing CAPTCHA reached native signup or provider", missing.StatusCode)
					}
					assertEffects(0, 0, 0)
					body["captchaToken"] = referenceSignupCaptchaToken
				}
				if profile.requestLocales {
					var before, after [3]int
					query := `SELECT (SELECT count(*) FROM identity.request_key_mappings),(SELECT count(*) FROM identity.identity_command_id_claims),(SELECT count(*) FROM identity.commands)`
					if err := f.pool.Raw().QueryRow(ctx, query).Scan(&before[0], &before[1], &before[2]); err != nil {
						t.Fatal("before locale rejection native work", err)
					}
					response, payload = invoke("/v1/password/signup", body, key, cookies, "*;q=0")
					var denied passwordhttp.SignupResponse
					if response.StatusCode != http.StatusBadRequest || json.Unmarshal(payload, &denied) != nil || denied.Error != "invalid_request" || denied.CommandID != "" || denied.Recovery != nil || denied.VerificationRequired || len(response.Cookies()) != 0 || screens.Load() != int32(index) {
						t.Fatal("all-excluded locale request secretly defaulted or reached native signup", response.StatusCode)
					}
					if err := f.pool.Raw().QueryRow(ctx, query).Scan(&after[0], &after[1], &after[2]); err != nil || before != after {
						t.Fatal("all-excluded locale request persisted native custody", err)
					}
					assertEffects(index, index, index)
				}
				response, payload = invoke("/v1/password/signup", body, key, cookies, attempt.language)
				var signup passwordhttp.SignupResponse
				if response.StatusCode != http.StatusOK || json.Unmarshal(payload, &signup) != nil || !signup.VerificationRequired || signup.Replayed || signup.CommitOutcome != "committed" || signup.CommandID == "" || signup.Recovery == nil || signup.Error != "" || len(response.Cookies()) != 0 || screens.Load() != int32(index+1) {
					_ = json.Unmarshal(payload, &signup)
					calls := int32(0)
					if providerCalls != nil {
						calls = providerCalls()
					}
					t.Fatalf("configured signup status=%d outcome=%q error=%q issuance checks=%d allowed=%d verifier=%d provider calls=%d screens=%d", response.StatusCode, signup.CommitOutcome, signup.Error, captchaChecks.Load(), captchaAllowed.Load(), captchaVerifies.Load(), calls, screens.Load())
				}
				assertEffects(index+1, index, index)
				if captchaSelected {
					assertReferenceSignupCaptchaUse(t, ctx, f, signup.CommandID, providerCalls())
				}
				select {
				case <-messages:
					t.Fatal("signup bypassed its durable delivery worker")
				default:
				}
				processed, err := workers.ProcessDeliveryOne(ctx, 0)
				if err != nil || !processed.Claimed || processed.Completion.State != delivery.StateAccepted || processed.Completion.Commit != delivery.CommitCommitted {
					t.Fatal("configured delivery worker did not persist sender acceptance", err)
				}
				var message referenceSignupDeliveryMessage
				select {
				case message = <-messages:
				case <-ctx.Done():
					t.Fatal("configured delivery sender was not invoked")
				}
				link := strings.TrimSuffix(strings.TrimPrefix(message.body, attempt.expectedBodyStart), "\n")
				parsed, err := url.Parse(link)
				if err != nil || parsed.Scheme+"://"+parsed.Host != origin || parsed.Path != "/email/confirm" || parsed.User != nil || parsed.Fragment != "" || len(parsed.Query()) != 1 || parsed.Query().Get("token") == "" {
					t.Fatal("configured delivery did not render the native confirmation URL")
				}
				if message.subject != attempt.expectedSubject || message.body != attempt.expectedBodyStart+link+"\n" || message.recipient != address || message.contentType != "text/plain" {
					t.Fatal("sender received a different selected-locale subject, body or recipient")
				}
				if captchaSelected {
					waitForReferenceSignupCaptchaExpiry(t, ctx, f)
				}
				response, payload = invoke("/v1/password/signup", body, key, cookies, attempt.equivalentLanguage)
				var replay passwordhttp.SignupResponse
				if response.StatusCode != http.StatusOK || json.Unmarshal(payload, &replay) != nil || !replay.Replayed || replay.CommandID != signup.CommandID || !replay.VerificationRequired || replay.CommitOutcome != "committed" || replay.Recovery == nil || *replay.Recovery != *signup.Recovery || replay.Error != "" || len(response.Cookies()) != 0 || screens.Load() != int32(index+1) {
					t.Fatal("equivalent effective-locale signup replay changed its committed result", response.StatusCode)
				}
				if attempt.changedLanguage != "" {
					response, payload = invoke("/v1/password/signup", body, key, cookies, attempt.changedLanguage)
					var conflict passwordhttp.SignupResponse
					if response.StatusCode != http.StatusConflict || json.Unmarshal(payload, &conflict) != nil || conflict.Error != "conflict" || conflict.CommandID != "" || conflict.Recovery != nil || conflict.VerificationRequired || len(response.Cookies()) != 0 || screens.Load() != int32(index+1) {
						t.Fatal("changed effective locale chain reused original signup key", response.StatusCode)
					}
				}
				// Keep the shared changed-input conflict case under Turnstile.
				// The reCAPTCHA profile needs that request for score admission
				// within the unchanged five-requests/hour signup IP quota.
				if profile.captcha == "turnstile" {
					body["captchaToken"] = "changed-reference-response"
					changed, changedPayload := invoke("/v1/password/signup", body, key, cookies, "")
					if changed.StatusCode != http.StatusConflict || providerCalls() != 1 || bytes.Contains(changedPayload, []byte("changed-reference-response")) {
						t.Fatal("changed CAPTCHA retried provider or replaced original signup", changed.StatusCode)
					}
				}
				if captchaSelected {
					assertReferenceSignupCaptchaUse(t, ctx, f, signup.CommandID, providerCalls())
				}
				assertEffects(index+1, index, index)
				processed, err = workers.ProcessDeliveryOne(ctx, 0)
				if err != nil || processed.Claimed {
					t.Fatal("keyed locale replay or conflict queued a second delivery", err)
				}
				select {
				case <-messages:
					t.Fatal("keyed locale replay or conflict sent a second message")
				default:
				}
				command, err := identity.NewCommandID()
				if err != nil {
					t.Fatal(err)
				}
				token := parsed.Query().Get("token")
				confirmation := map[string]string{"token": token, "callback": origin + "/confirm", "commandID": string(command)}
				response, payload = invoke("/v1/email/verification-confirm", confirmation, "", nil, "")
				var confirmed emailhttp.ConfirmationResponse
				if response.StatusCode != http.StatusOK || json.Unmarshal(payload, &confirmed) != nil || !confirmed.Confirmed || confirmed.Address == nil || confirmed.Replayed || confirmed.CommandID != command || confirmed.CommitOutcome != "committed" || len(response.Cookies()) != 0 || bytes.Contains(payload, []byte(token)) {
					t.Fatal("localized delivered URL did not complete native public confirmation", response.StatusCode)
				}
				assertEffects(index+1, index+1, index+1)
			}
			if !captchaSelected {
				return
			}
			if profile.withdrawCaptcha {
				// Use a new flow, key and provider token so even an implementation
				// that checks only prior evidence replay cannot pass this case.
				captchaWithdrawn.Store(true)
				flowResponse, payload := invoke("/v1/session/preauth-issue", map[string]string{"method": "signup"}, "", nil, "")
				var flow sessionhttp.PreAuthResponse
				if flowResponse.StatusCode != http.StatusOK || json.Unmarshal(payload, &flow) != nil || !flow.Issued {
					t.Fatal("CAPTCHA policy withdrawal unexpectedly blocked ordinary signup preparation")
				}
				before := captchaChecks.Load()
				denied, payload := invoke("/v1/password/signup", map[string]string{
					"flowID": string(flow.FlowID), "email": "withdrawn-issuance@example.invalid",
					"password": "synthetic-registration-password", "callbackURL": origin + "/confirm", "captchaToken": referenceFreshCaptchaToken,
				}, "fresh-withdrawn-issuance-key", flowResponse.Cookies(), "")
				if denied.StatusCode < 400 || denied.StatusCode == http.StatusTooManyRequests || captchaChecks.Load() <= before ||
					providerCalls() != 1 || captchaVerifies.Load() != 1 || screens.Load() != 1 ||
					len(denied.Cookies()) != 0 || bytes.Contains(payload, []byte(referenceFreshCaptchaToken)) {
					t.Fatalf("withdrawn CAPTCHA authority: status=%d, gate checked=%t, provider=%d, HIBP=%d, cookies=%d",
						denied.StatusCode, captchaChecks.Load() > before, providerCalls(), screens.Load(), len(denied.Cookies()))
				}
				assertEffects(1, 1, 1)
				var issued int
				if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM signup_captcha.captcha_issued_evidence`).Scan(&issued); err != nil || issued != 1 {
					t.Fatal("withdrawn issuance created evidence", err)
				}
				return
			}
			type captchaRejection struct {
				name, token string
				attempts    int
			}
			var rejections []captchaRejection
			switch profile.captcha {
			case "turnstile":
				rejections = []captchaRejection{{"wrong-action", referenceWrongActionToken, 2}}
			case "recaptcha":
				// Use the second denied retry to exercise reCAPTCHA's distinct
				// score outcome without weakening the real route quota.
				rejections = []captchaRejection{
					{"wrong-action", referenceWrongActionToken, 1},
					{"below-score", referenceLowScoreToken, 2},
				}
			case "hcaptcha", "captchafox":
				rejections = []captchaRejection{{"wrong-hostname", referenceWrongHostnameToken, 2}}
			}
			for index, rejection := range rejections {
				response, payload := invoke("/v1/session/preauth-issue", map[string]string{"method": "signup"}, "", nil, "")
				var flow sessionhttp.PreAuthResponse
				if response.StatusCode != http.StatusOK || json.Unmarshal(payload, &flow) != nil || !flow.Issued {
					t.Fatalf("%s signup did not establish an independent flow", rejection.name)
				}
				body := map[string]string{"flowID": string(flow.FlowID), "email": rejection.name + "@example.invalid", "password": "synthetic-registration-password", "callbackURL": origin + "/confirm", "captchaToken": rejection.token}
				once := int32(index + 2)
				for range rejection.attempts {
					denied, payload := invoke("/v1/password/signup", body, profile.captcha+"-"+rejection.name, response.Cookies(), "")
					if denied.StatusCode < 400 || denied.StatusCode == http.StatusTooManyRequests ||
						providerCalls() != once || captchaVerifies.Load() != once || screens.Load() != 1 ||
						bytes.Contains(payload, []byte(rejection.token)) || len(denied.Cookies()) != 0 {
						t.Fatalf("%s CAPTCHA: status=%d provider=%d verifies=%d HIBP=%d cookies=%d leaked-token=%t; want denied, %d calls, one prior HIBP check and no cookie or token",
							rejection.name, denied.StatusCode, providerCalls(), captchaVerifies.Load(), screens.Load(), len(denied.Cookies()), bytes.Contains(payload, []byte(rejection.token)), once)
					}
					assertEffects(1, 1, 1)
				}
				var issued int
				if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM signup_captcha.captcha_issued_evidence`).Scan(&issued); err != nil || issued != 1 {
					t.Fatalf("%s CAPTCHA produced native evidence: %v", rejection.name, err)
				}
			}
		})
	}
}

func assertReferenceSignupDeliveryLocaleTemplates(t *testing.T, ctx context.Context, c reference.StoreConfiguration, deps reference.ReferenceDependencies) {
	t.Helper()
	for _, missing := range []string{"locale", "version", "channel"} {
		t.Run("requires-exact-template-"+missing, func(t *testing.T) {
			invalid := c
			selected := *c.Delivery
			selected.Templates = slices.Clone(c.Delivery.Templates)
			found := false
			for index := range selected.Templates {
				template := &selected.Templates[index]
				if template.ID != c.PasswordSignup.Native.Delivery.TemplateID || template.Locale != "fi" {
					continue
				}
				found = true
				switch missing {
				case "locale":
					selected.Templates = slices.Delete(selected.Templates, index, index+1)
				case "version":
					template.Version++
				case "channel":
					template.Channel, template.Subject = delivery.ChannelSMS, ""
				}
				break
			}
			if !found {
				t.Fatal("missing configured Finnish template fixture")
			}
			// All catalog variants are valid renderer inputs: failure must come
			// from advertising a selected email locale without its exact template.
			if _, err := delivery.NewTemplateRenderer(selected.Templates); err != nil {
				t.Fatal("invalid renderer fixture for exact-template admission", err)
			}
			invalid.Delivery = &selected
			if graph, err := reference.ComposeStores(invalid, deps); err == nil {
				bounded, stop := context.WithTimeout(ctx, time.Second)
				defer stop()
				if err := graph.Close(bounded); err != nil {
					t.Error("unexpected accepted graph cleanup", err)
				}
				t.Fatal("request-selected signup advertised an unavailable exact email template")
			}
		})
	}
}
