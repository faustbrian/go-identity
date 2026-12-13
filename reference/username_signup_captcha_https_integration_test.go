//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	emailhttp "github.com/faustbrian/go-identity/http/email"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/risk"
)

type referenceUsernameSignupCaptchaJourney struct {
	provider, deniedToken      string
	checks, attempts, verifies atomic.Int32
	originalFlow, issuance     atomic.Value
	unavailable                atomic.Bool
	providerCalls              func() int32
	assertBeforeProvider       func()
	proved                     atomic.Bool
}

type referenceUsernameSignupCaptchaPolicy struct {
	journey *referenceUsernameSignupCaptchaJourney
}

func (p referenceUsernameSignupCaptchaPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	r := c.Request
	if r.Action != "identity.risk.captcha-issue" {
		return (referenceUsernamePolicy{}).Decide(ctx, c)
	}
	p.journey.checks.Add(1)
	operation, _ := r.Attributes["identity.captcha.operation"].String()
	kind, _ := r.Attributes["identity.captcha.flow-kind"].String()
	preAuth, _ := r.Attributes["identity.captcha.pre-auth"].String()
	challenge, _ := r.Attributes["identity.captcha.challenge"].String()
	request, _ := r.Attributes["identity.captcha.request"].String()
	original, _ := p.journey.originalFlow.Load().(string)
	digest, digestErr := base64.RawURLEncoding.Strict().DecodeString(request)
	_, flowErr := identity.ParsePreAuthTransactionID(preAuth)
	if c.PolicyRevision == 9 && r.Tenant == otpTenant && r.Subject.Kind == authorization.SubjectServiceAccount && r.Subject.ID == "AAAAAAAAAAAAAAAAAAAAAw" &&
		r.Resource.Type == "identity.anonymous-flow" && string(r.Resource.ID) == preAuth && preAuth == original && original != "" && challenge == original &&
		operation == "identity.username.signup" && kind == string(risk.FlowPreAuth) && flowErr == nil && digestErr == nil && len(digest) == 32 {
		return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
	}
	return authorization.Decision{Outcome: authorization.Deny, Revision: 9}, nil
}

func (j *referenceUsernameSignupCaptchaJourney) authorizer() authorization.Service {
	return referenceUsernameSignupCaptchaPolicy{journey: j}
}

func TestReferencePostgresUsernameSignupCaptchaHTTPS(t *testing.T) {
	for _, provider := range []string{"hcaptcha", "recaptcha", "turnstile", "captchafox"} {
		t.Run(provider, func(t *testing.T) {
			journey := &referenceUsernameSignupCaptchaJourney{provider: provider}
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
				postgresBaseline: true, username: true, usernameSignupCaptcha: journey,
			})
			if !journey.proved.Load() {
				t.Fatal("selected username signup CAPTCHA consumer was skipped")
			}
		})
	}
}

func (j *referenceUsernameSignupCaptchaJourney) configure(t *testing.T, _ *reference.StoreConfiguration) reference.PasswordSignupCaptchaConfiguration {
	t.Helper()
	fixture := reference.StoreConfiguration{PasswordSignup: &reference.PasswordSignupConfiguration{}}
	j.providerCalls = selectReferenceSignupCaptcha(t, &fixture, &j.verifies, j.provider)
	profile := *fixture.PasswordSignup.Captcha
	profile.Schema = "username_signup_captcha"
	// The shared pinned profiles expose action binding only for reCAPTCHA and
	// Turnstile; hCaptcha and CaptchaFox instead prove hostname-bound denial.
	j.deniedToken = referenceWrongHostnameToken
	if profile.Issuer.ExpectedAction != "" {
		j.deniedToken = referenceWrongActionToken
	}
	verify := profile.Issuer.Verify
	profile.Issuer.Verify = func(ctx context.Context, request risk.CaptchaVerificationRequest) (risk.CaptchaObservation, error) {
		j.attempts.Add(1)
		binding, err := request.Flow.Bindings()
		flow, _ := j.originalFlow.Load().(string)
		_, bounded := ctx.Deadline()
		if err != nil || !bounded || binding.Kind != risk.FlowPreAuth || binding.Operation != "identity.username.signup" ||
			binding.Tenant != otpTenant || flow == "" || binding.AnonymousFlow != flow || binding.PreAuthTransaction != flow ||
			binding.ChallengeID != flow || binding.RequestFingerprint == "" || binding.Subject != "" || binding.Session != "" || binding.Actor != "" {
			t.Error("username signup CAPTCHA lost its bounded original username pre-auth custody")
			return risk.CaptchaObservation{}, risk.ErrInvalidEvidenceRequest
		}
		j.assertBeforeProvider()
		if j.unavailable.Load() {
			return risk.CaptchaObservation{}, risk.ErrEvidenceUnavailable
		}
		observation, err := verify(ctx, request)
		if bytes.Equal(request.Token, []byte(referenceSignupCaptchaToken)) {
			j.issuance.Store(request.CommandID)
		}
		return observation, err
	}
	return profile
}

func assertReferenceUsernameSignupCaptchaWire(t *testing.T, server *reference.Server) {
	t.Helper()
	var document struct {
		Paths map[string]struct {
			Post struct {
				RequestBody struct {
					Content map[string]struct {
						Schema struct {
							Required   []string
							Properties map[string]struct{ WriteOnly bool }
						}
					}
				}
			}
		}
	}
	if err := json.Unmarshal(server.OpenAPI().JSON(), &document); err != nil {
		t.Fatal("username signup CAPTCHA OpenAPI", err)
	}
	username := document.Paths["/v1/username/signup"].Post.RequestBody.Content["application/json"].Schema
	if !slices.Contains(username.Required, "captchaToken") || !username.Properties["captchaToken"].WriteOnly {
		t.Fatal("selected username signup CAPTCHA is not required and write-only")
	}
	for _, path := range []string{"/v1/password/signup", "/v1/password/signin", "/v1/username/signin"} {
		ordinary := document.Paths[path].Post.RequestBody.Content["application/json"].Schema
		if _, present := ordinary.Properties["captchaToken"]; present || slices.Contains(ordinary.Required, "captchaToken") {
			t.Fatal("username signup CAPTCHA changed an unselected request contract", path)
		}
	}
}

func (j *referenceUsernameSignupCaptchaJourney) prove(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, client *http.Client, base, origin string, messages <-chan string, server *reference.Server) {
	t.Helper()
	assertReferenceUsernameSignupCaptchaWire(t, server)
	if owner, err := features.UsernameSignup(); err != nil || owner == nil {
		t.Fatal("selected native username signup owner is absent", err)
	}
	const candidate = "synthetic-registration-password"
	const address = "username-captcha@example.invalid"
	const deniedAddress = "username-captcha-denied@example.invalid"
	const username = "Straße"
	transport := *client
	transport.Jar = nil
	transport.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	call := func(method, path string, body any, key string, cookies []*http.Cookie) (*http.Response, []byte) {
		t.Helper()
		var encoded []byte
		if body != nil {
			var err error
			encoded, err = json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(encoded)
		}
		request, err := http.NewRequestWithContext(ctx, method, base+path, bytes.NewReader(encoded))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Origin", origin)
		if body != nil {
			request.Header.Set("Content-Type", "application/json")
		}
		if key != "" {
			request.Header.Set("Idempotency-Key", key)
		}
		for _, cookie := range cookies {
			request.AddCookie(cookie)
		}
		response, err := transport.Do(request)
		if err != nil {
			t.Fatal("username signup CAPTCHA HTTPS request", err)
		}
		wire, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(wire) > 16384 || response.TLS == nil || !response.TLS.HandshakeComplete || len(response.TLS.VerifiedChains) == 0 || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("Location") != "" {
			t.Fatal("username signup CAPTCHA violated verified TLS, bounded response or redirect custody")
		}
		secrets := []string{candidate, referenceSignupCaptchaToken, referenceFreshCaptchaToken, referenceWrongHostnameToken, referenceWrongActionToken}
		if path == "/v1/username/signup" {
			secrets = append(secrets, address, deniedAddress, username)
		}
		for _, secret := range secrets {
			if bytes.Contains(wire, []byte(secret)) {
				t.Fatal("username signup CAPTCHA response disclosed submitted credentials")
			}
		}
		return response, wire
	}
	issue := func(method string) (sessionhttp.PreAuthResponse, []*http.Cookie) {
		t.Helper()
		response, wire := call(http.MethodPost, "/v1/session/preauth-issue", map[string]string{"method": method}, "", nil)
		var flow sessionhttp.PreAuthResponse
		if response.StatusCode != http.StatusOK || json.Unmarshal(wire, &flow) != nil || !flow.Issued || flow.CommitOutcome != "committed" || len(response.Cookies()) != 2 {
			t.Fatal("username signup CAPTCHA original browser initiation", response.StatusCode)
		}
		return flow, response.Cookies()
	}
	confirm := func() emailhttp.ConfirmationResponse {
		t.Helper()
		if _, err := workers.ProcessDeliveryOne(ctx, 0); err != nil {
			t.Fatal("username signup CAPTCHA original encrypted email delivery", err)
		}
		var link string
		select {
		case link = <-messages:
		case <-ctx.Done():
			t.Fatal("username signup CAPTCHA original email absent")
		}
		delivered, err := url.Parse(link)
		if err != nil || delivered.Scheme != "https" || delivered.Query().Get("token") == "" {
			t.Fatal("username signup CAPTCHA original verification link absent")
		}
		command, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		token := delivered.Query().Get("token")
		response, wire := call(http.MethodPost, "/v1/email/verification-confirm", map[string]string{"commandID": string(command), "token": token, "callback": origin + "/confirm"}, "", nil)
		var confirmed emailhttp.ConfirmationResponse
		if response.StatusCode != http.StatusOK || json.Unmarshal(wire, &confirmed) != nil || !confirmed.Confirmed || confirmed.Replayed || confirmed.Address == nil || len(response.Cookies()) != 0 || response.Header.Get("X-CSRF-Token") != "" || bytes.Contains(wire, []byte(token)) {
			t.Fatal("username signup CAPTCHA original email confirmation failed or issued a session", response.StatusCode)
		}
		return confirmed
	}
	emailFlow, emailCookies := issue("signup")
	emailResponse, emailWire := call(http.MethodPost, "/v1/password/signup", map[string]any{"flowID": emailFlow.FlowID, "email": "captcha-email-control@example.invalid", "password": candidate, "callbackURL": origin + "/confirm"}, "username-captcha-email-control", emailCookies)
	var emailSignup passwordhttp.SignupResponse
	if emailResponse.StatusCode != http.StatusOK || json.Unmarshal(emailWire, &emailSignup) != nil || !emailSignup.VerificationRequired || emailSignup.CommitOutcome != "committed" || len(emailResponse.Cookies()) != 0 || j.providerCalls() != 0 || j.attempts.Load() != 0 || j.checks.Load() != 0 {
		t.Fatal("selected username signup CAPTCHA replaced ordinary email signup", emailResponse.StatusCode)
	}
	confirm()

	flow, cookies := issue("username-signup")
	j.originalFlow.Store(string(flow.FlowID))
	defer j.originalFlow.Store("")
	var originalRecord []byte
	if err := f.pool.Raw().QueryRow(ctx, `SELECT record FROM session_store.preauth_transactions WHERE tenant_id=$1 AND flow_id=$2`, otpTenant, string(flow.FlowID)).Scan(&originalRecord); err != nil {
		t.Fatal(err)
	}
	defer clear(originalRecord)
	assertFlow := func(want string) {
		t.Helper()
		var state string
		var record []byte
		if err := f.pool.Raw().QueryRow(ctx, `SELECT state,record FROM session_store.preauth_transactions WHERE tenant_id=$1 AND flow_id=$2`, otpTenant, string(flow.FlowID)).Scan(&state, &record); err != nil || state != want || !bytes.Equal(record, originalRecord) {
			t.Fatal("username signup CAPTCHA replaced or changed the original pre-auth custody", err)
		}
		clear(record)
	}
	type effects struct{ users, identifiers, passwords, registrations, factors, authorities, grants, deliveries, sessions, evidence, winners, aliases int }
	readEffects := func() effects {
		t.Helper()
		var got effects
		if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM identity.users),
 (SELECT count(*) FROM identity.identifiers),
 (SELECT count(*) FROM identity_password.credentials),
 (SELECT count(*) FROM identity.registration_bindings),
 (SELECT count(*) FROM identity_mfa.factor_authorities),
 (SELECT count(*) FROM authorization_subject_authorities),
 (SELECT count(*) FROM capability_identity_one_use),
 (SELECT count(*) FROM identity.delivery_intents),
 (SELECT count(*) FROM session_store.sessions),
 (SELECT count(*) FROM username_signup_captcha.captcha_issued_evidence),
 (SELECT count(*) FROM username_signup_captcha.captcha_replay_winners),
 (SELECT count(*) FROM username_signup_captcha.captcha_replay_aliases)`).Scan(&got.users, &got.identifiers, &got.passwords, &got.registrations, &got.factors, &got.authorities, &got.grants, &got.deliveries, &got.sessions, &got.evidence, &got.winners, &got.aliases); err != nil {
			t.Fatal("username signup CAPTCHA durable effects", err)
		}
		return got
	}
	before := readEffects()
	j.assertBeforeProvider = func() {
		if readEffects() != before {
			t.Error("username registration effects preceded the CAPTCHA provider observation")
		}
	}
	body := map[string]any{"flowID": flow.FlowID, "email": address, "username": username, "password": candidate, "callbackURL": origin + "/confirm"}
	assertDenied := func(key string, status int, attempts, verifies, provider int32) {
		t.Helper()
		response, wire := call(http.MethodPost, "/v1/username/signup", body, key, cookies)
		var out passwordhttp.SignupResponse
		if response.StatusCode != status || json.Unmarshal(wire, &out) != nil || out.VerificationRequired || out.CommitOutcome == "committed" || len(response.Cookies()) != 0 || response.Header.Get("X-CSRF-Token") != "" || readEffects() != before || j.attempts.Load() != attempts || j.verifies.Load() != verifies || j.providerCalls() != provider {
			t.Fatal("denied username signup CAPTCHA produced registration, evidence or delivery effects", response.StatusCode)
		}
		assertFlow("issued")
		select {
		case <-messages:
			t.Fatal("denied username signup CAPTCHA sent verification email")
		default:
		}
	}
	assertDenied("username-captcha-missing", http.StatusBadRequest, 0, 0, 0)
	if j.checks.Load() != 0 {
		t.Fatal("missing username signup CAPTCHA reached issuer authorization")
	}
	// The transport permits three attempts per address. Keep the provider
	// denial cases distinct from the original address whose retry we prove.
	body["email"] = deniedAddress
	body["captchaToken"] = referenceFreshCaptchaToken
	j.unavailable.Store(true)
	assertDenied("username-captcha-unavailable", http.StatusServiceUnavailable, 1, 0, 0)
	j.unavailable.Store(false)
	body["captchaToken"] = j.deniedToken
	assertDenied("username-captcha-denied", http.StatusServiceUnavailable, 2, 1, 1)
	body["email"] = address
	body["captchaToken"] = referenceSignupCaptchaToken
	response, wire := call(http.MethodPost, "/v1/username/signup", body, "username-captcha-original", cookies)
	var signup passwordhttp.SignupResponse
	if response.StatusCode != http.StatusOK || json.Unmarshal(wire, &signup) != nil || !signup.VerificationRequired || signup.CommitOutcome != "committed" || signup.Replayed || signup.CommandID == "" || signup.Recovery == nil || signup.Recovery.FlowID != flow.FlowID || len(response.Cookies()) != 0 || response.Header.Get("X-CSRF-Token") != "" || j.attempts.Load() != 3 || j.verifies.Load() != 2 || j.providerCalls() != 2 || j.checks.Load() == 0 {
		t.Fatal("selected username signup CAPTCHA did not commit neutral verification-required signup", response.StatusCode, signup.Error)
	}
	want := before
	want.users++
	want.identifiers += 2
	want.passwords++
	want.registrations++
	want.factors++
	want.authorities++
	want.grants++
	want.deliveries++
	want.evidence++
	want.winners++
	want.aliases++
	if readEffects() != want {
		t.Fatal("username signup CAPTCHA omitted or duplicated original durable effects")
	}
	assertFlow("consumed")
	command, err := base64.RawURLEncoding.Strict().DecodeString(string(signup.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	issued, _ := j.issuance.Load().(string)
	issuance, err := base64.RawURLEncoding.Strict().DecodeString(issued)
	if err != nil || len(issuance) != 16 || issued == string(signup.CommandID) {
		t.Fatal("username signup CAPTCHA did not retain a distinct original issuance command")
	}
	var finalized, consumed int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM username_signup_captcha.captcha_issued_evidence WHERE tenant_id=$1 AND command_id=$2 AND consumer_command_id=$3 AND consumer_purpose='identity.username.signup' AND anonymous_flow_id=$4 AND state='finalized' AND terminal_at>=reserved_at AND terminal_at<expires_at),
 (SELECT count(*) FROM session_store.preauth_transactions WHERE tenant_id=$1 AND flow_id=$4 AND state='consumed' AND command_id=$3)`, otpTenant, issuance, command, string(flow.FlowID)).Scan(&finalized, &consumed); err != nil || finalized != 1 || consumed != 1 {
		t.Fatal("username signup CAPTCHA did not finalize evidence for its exact original flow and command", err)
	}
	checks := j.checks.Load()
	response, wire = call(http.MethodPost, "/v1/username/signup", body, "username-captcha-original", cookies)
	var replay passwordhttp.SignupResponse
	if response.StatusCode != http.StatusOK || json.Unmarshal(wire, &replay) != nil || !replay.VerificationRequired || !replay.Replayed || replay.CommandID != signup.CommandID || replay.CommitOutcome != "committed" || len(response.Cookies()) != 0 || response.Header.Get("X-CSRF-Token") != "" || readEffects() != want || j.attempts.Load() != 3 || j.verifies.Load() != 2 || j.providerCalls() != 2 || j.checks.Load() != checks {
		t.Fatal("exact username signup CAPTCHA retry repeated provider, registration or delivery effects", response.StatusCode, replay.Error)
	}
	confirmed := confirm()
	var canonical, display, purpose string
	var verified bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT u.canonical_value,u.display_value,r.purpose,e.verified
 FROM identity.registration_bindings r
 JOIN identity.identifiers u ON u.tenant_id=r.tenant_id AND u.user_id=r.user_id AND u.kind='username'
 JOIN identity.identifiers e ON e.tenant_id=r.tenant_id AND e.user_id=r.user_id AND e.kind='email'
 WHERE r.command_id=$1 AND r.user_id=$2`, command, string(confirmed.Address.UserID)).Scan(&canonical, &display, &purpose, &verified); err != nil || canonical != "strasse" || display != username || purpose != "identity.username.signup" || !verified {
		t.Fatal("original username signup CAPTCHA verification lost its original registration identity", err)
	}
	if _, err := workers.ProcessDeliveryOne(ctx, 0); err != nil {
		t.Fatal("username signup CAPTCHA duplicate-delivery check", err)
	}
	select {
	case <-messages:
		t.Fatal("exact username signup CAPTCHA retry sent a second verification email")
	default:
	}
	response, wire = call(http.MethodGet, "/v1/session/get", nil, "", nil)
	var current sessionhttp.GetResponse
	if response.StatusCode != http.StatusOK || json.Unmarshal(wire, &current) != nil || current.Authenticated || current.Session != nil || current.Principal != nil {
		t.Fatal("verification-required username signup CAPTCHA created a session")
	}
	var sessions int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM session_store.sessions`).Scan(&sessions); err != nil || sessions != before.sessions {
		t.Fatal("username signup CAPTCHA or original confirmation persisted a session", err)
	}
	if readEffects() != want || j.attempts.Load() != 3 || j.verifies.Load() != 2 || j.providerCalls() != 2 {
		t.Fatal("original username email confirmation repeated signup or CAPTCHA effects")
	}
	j.proved.Store(true)
}
