//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	issuerpg "github.com/faustbrian/go-capability/postgres/identity"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	"github.com/faustbrian/go-identity/email"
	magichttp "github.com/faustbrian/go-identity/http/magiclink"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	magicpg "github.com/faustbrian/go-identity/magiclink/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/session"
)

// Reuse real public registration/confirmation to create account, identifier,
// factor and policy authority. No fixture inserts an account or original flow,
// substitutes risk signals, or bypasses the selected reference transport.
func TestReferenceServerNativeMagicLink(t *testing.T) {
	proveReferenceSignupGraph(t, false, false, true)
}

func TestReferenceServerNativeMagicLinkTOTP(t *testing.T) {
	proveReferenceSignupGraph(t, false, false, true, true)
}

func TestReferenceServerHTTPMagicLinkTOTP(t *testing.T) {
	proveReferenceSignupGraph(t, false, false, true, true, true)
}

func TestReferenceServerHTTPMagicLinkSignup(t *testing.T) {
	proveReferenceSignupGraph(t, false, false, true, false, false, true)
}

func TestReferenceServerHTTPMagicLinkSignupExisting(t *testing.T) {
	proveReferenceSignupGraph(t, false, false, true, false, false, true, true)
}

func TestReferenceServerHTTPMagicLinkSignupExistingTOTP(t *testing.T) {
	proveReferenceSignupGraph(t, false, false, true, true, true, true, true)
}

func configureReferenceMagicLink(t *testing.T, c *reference.StoreConfiguration, origin string) {
	t.Helper()
	key := bytes.Repeat([]byte{181}, 32)
	signer, err := capability.NewHMACSHA256Signer("reference-magic", key)
	if err != nil {
		t.Fatal(err)
	}
	verifier, _ := capability.NewHMACSHA256Verifier(key)
	resolver, err := capability.NewKeySet([]capability.Key{{Issuer: origin, ID: "reference-magic", Verifier: verifier}})
	if err != nil {
		t.Fatal(err)
	}
	query := c.OTP.RequestKeys.Policy
	requestKeys, err := kernel.NewRequestKeyConfig("reference-magic", [32]byte{182}, query)
	if err != nil {
		t.Fatal(err)
	}
	coordinator := c.OTP.Signin.Coordinator
	coordinator.QueryPolicy, coordinator.AdmissionPolicy = &query, &query
	callback := origin + "/magic/complete"
	address, err := email.NewAddressParser(c.PasswordSignin.Native.Address)
	if err != nil {
		t.Fatal(err)
	}
	c.Delivery.Templates = append(c.Delivery.Templates, delivery.Template{ID: "magic-link", Version: 1, Channel: delivery.ChannelEmail, Locale: "en", Body: "{{.link}}", ContentType: "text/plain", RequiredVariables: []string{"link"}, VariableSchema: []delivery.VariableSchema{{Name: "link", Kind: "url", Sensitive: true}}, AllowedOrigins: []string{origin}, MaxRenderedBytes: 4096})
	c.MagicLink = &reference.MagicLinkConfiguration{
		Request: magicpg.RequestConfig{MaximumDuration: c.OTP.Timeout, ConfigurationID: "reference-magic-v1", PolicyID: "magic-login", GlobalAuthorityID: c.OTP.Store.GlobalAuthorityID, IssuerURL: origin, Origins: []string{origin}, Callbacks: []string{callback}, Lifetime: time.Minute, Address: address,
			Coordinator: coordinator, RequestKeys: requestKeys,
			Issuer:          issuerpg.IssuerConfig{Crypto: capability.ServiceConfig{Issuer: origin, Signer: signer, Resolver: resolver, Clock: time.Now, Limits: capability.DefaultLimits()}, Audience: c.OTP.Signin.Profile.Audience, CurrentReplayKeyVersion: 1, RetainedReplayKeys: map[uint32][32]byte{1: {183}}, PreparationTimeout: time.Second},
			IssuanceCustody: issuerpg.IssuancePreparationConfig{Deployment: "reference-magic", ActiveEnvelopeKey: "magic-issuer", EnvelopeKeys: map[string][]byte{"magic-issuer": bytes.Repeat([]byte{184}, 32)}, VerificationKeys: []issuerpg.PreparationVerificationKey{{ID: "reference-magic", HMAC: key}}, Clock: time.Now},
			Risk:            risk.AuthenticationAdmissionCustodyConfig{ConfigurationID: "reference-magic-v1", Keys: c.OTP.RiskKeys}, Session: c.OTP.Signin.Session, CookieKeys: map[uint32]session.DigestKey{3: c.PasswordSignin.Native.FlowKeys[0]}, IntentKey: [32]byte{185}, ActiveEnvelopeKeyID: "issue-envelope",
			Delivery: magicpg.RequestDeliveryConfig{Endpoint: origin + "/magic", TemplateID: "magic-link", TemplateVersion: 1, ProviderVersion: 1, Locales: []string{"en"}, ScopeKey: [32]byte{186}, Timeout: time.Second}},
		Consume: &magicpg.ConsumeConfig{ConfigurationID: "reference-magic-session-v1", PolicyNamespace: c.OTP.Signin.Profile.PolicyNamespace, Issuer: c.OTP.Signin.Issuer, CSRF: c.OTP.Signin.CSRFKey},
		PreAuth: &reference.MagicLinkPreAuthConfiguration{ActorID: "AAAAAAAAAAAAAAAAAAAAAw", Origin: origin, CallbackURL: callback, LookupKeyVersion: 3, AuditRetentionVersion: 1, FlowTTL: 5 * time.Minute, TokenSize: 32, Cookie: c.OTP.PreAuth.Cookie},
	}
	c.HTTPMagicLink = &reference.HTTPMagicLinkConfiguration{Request: true, Consume: true, ActorID: "AAAAAAAAAAAAAAAAAAAAAw", PolicyRevision: 9, VerificationNamespace: "reference-magic", VerificationKey: [32]byte{187}}
}

type referenceMagicLinkLocaleJourney struct {
	requested, subject, bodyPrefix string
	messages                       chan referenceSignupDeliveryMessage
}

type referenceMagicLinkLocaleSender struct {
	endpoint  string
	localized referenceSignupDeliverySender
	other     nativeBrowserCodeSender
}

func (s referenceMagicLinkLocaleSender) Send(ctx context.Context, a delivery.Attempt) (delivery.DeliveryResult, error) {
	if strings.Contains(a.Body, s.endpoint+"#") {
		return s.localized.Send(ctx, a)
	}
	return s.other.Send(ctx, a)
}

func configureReferenceMagicLinkDeliveryLocale(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	c.MagicLink.Request.Delivery.RequestLocales = true
	c.MagicLink.Request.Delivery.Locales = []string{"en", "fi"}
	for i := range c.Delivery.Templates {
		if c.Delivery.Templates[i].ID != "magic-link" {
			continue
		}
		english := &c.Delivery.Templates[i]
		english.Subject, english.Body = "Sign-in link", "Sign in: {{.link}}"
		finnish := *english
		finnish.Locale, finnish.Subject, finnish.Body = "fi", "Kirjautumislinkki", "Kirjaudu: {{.link}}"
		c.Delivery.Templates = append(c.Delivery.Templates, finnish)
		return
	}
	t.Fatal("missing original magic-link template fixture")
}

func proveReferenceMagicLink(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, client *http.Client, base, origin string, messages <-chan string, config reference.StoreConfiguration, deps reference.ReferenceDependencies, existingSignup bool, localized *referenceMagicLinkLocaleJourney, captcha *referenceMagicLinkCaptchaJourney, organizationRead *referenceOrganizationMagicLinkReadFixture, localeRead *referenceLocalePreferenceMagicLinkReadFixture, localeWrite *referenceMagicLinkLocaleWriteFixture, persistentSession bool) {
	t.Helper()
	if config.MagicLink.TOTP != nil {
		seedReferenceTOTPEnrollment(t, ctx, f, deps)
	}
	var language string
	if localized != nil {
		language = localized.requested
	}
	invoke := func(path string, body any, cookies []*http.Cookie, key string) (*http.Response, []byte) {
		t.Helper()
		wire, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, bytes.NewReader(wire))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", origin)
		if key != "" {
			r.Header.Set("Idempotency-Key", key)
		}
		if language != "" && path == "/v1/magic-link/request" {
			r.Header.Set("Accept-Language", language)
		}
		if fixture := referenceMagicLinkErrorLocale(ctx); fixture != nil {
			fixture.decorate(r, path)
		}
		for _, cookie := range cookies {
			r.AddCookie(cookie)
		}
		response, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		payload, err := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		if err != nil || closeErr != nil || len(payload) > 16384 || response.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("unbounded/cacheable magic-link response")
		}
		if fixture := referenceMagicLinkErrorLocale(ctx); fixture != nil {
			fixture.observe(t, response, payload, path)
		}
		return response, payload
	}
	preAuth := map[string]any{"method": "magic-link"}
	rememberChoice := session.BrowserSession
	if persistentSession {
		preAuth["remember"] = true
		rememberChoice = session.PersistentSession
	}
	r, payload := invoke("/v1/session/preauth-issue", preAuth, nil, "")
	var flow sessionhttp.PreAuthResponse
	if r.StatusCode != 200 || json.Unmarshal(payload, &flow) != nil || !flow.Issued {
		t.Fatal("original magic-link browser initiation", r.StatusCode)
	}
	browser := r.Cookies()
	id, _ := identity.NewCommandID()
	callback := origin + "/magic/complete"
	address, intent := "registered@example.invalid", "signin-only"
	prospective := config.MagicLink.Request.Signup != nil && !existingSignup
	if config.MagicLink.Request.Signup != nil {
		intent = "signup-if-allowed"
		if prospective {
			address = "passwordless-new@example.invalid"
		}
	}
	accountCount := func() int {
		var count int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.identifiers WHERE tenant_id=$1 AND kind='email' AND canonical_value=$2`, otpTenant, address).Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}
	accounts := accountCount()
	if prospective && accounts != 0 {
		t.Fatal("prospective mailbox already has an account")
	}
	request := map[string]string{"commandID": string(id), "preAuthID": string(flow.FlowID), "email": address, "intent": intent, "callbackURL": callback}
	var absentAnswer *magichttp.RequestResponse
	if captcha != nil {
		if missing, _ := invoke("/v1/magic-link/request", request, browser, "reference-magic-original"); missing.StatusCode != http.StatusBadRequest || captcha.providerCalls() != 0 {
			t.Fatal("selected Magic-link request accepted a missing CAPTCHA token or entered provider work", missing.StatusCode)
		}
		// Known and absent recipients take the identical path with an
		// identical public answer: a provider outage is a retryable 503 that
		// keeps its lease, and a provider rejection is a definite effect-free
		// refusal that keeps the key usable for a corrected token.
		r, payload = invoke("/v1/session/preauth-issue", preAuth, nil, "")
		var absentFlow sessionhttp.PreAuthResponse
		if r.StatusCode != 200 || json.Unmarshal(payload, &absentFlow) != nil || !absentFlow.Issued {
			t.Fatal("absent-recipient magic-link browser initiation", r.StatusCode)
		}
		absentBrowser := r.Cookies()
		absentID, _ := identity.NewCommandID()
		absent := map[string]string{"commandID": string(absentID), "preAuthID": string(absentFlow.FlowID), "email": "absent-magic@example.invalid", "intent": intent, "callbackURL": callback}
		public := func(response *http.Response, payload []byte) magichttp.RequestResponse {
			t.Helper()
			var ack magichttp.RequestResponse
			if json.Unmarshal(payload, &ack) != nil || len(response.Cookies()) != 0 || bytes.Contains(payload, []byte("absent-magic@")) || bytes.Contains(payload, []byte(address)) {
				t.Fatal("magic-link CAPTCHA answer malformed or disclosed custody", response.StatusCode)
			}
			if ack.CommandID == "" {
				t.Fatal("magic-link CAPTCHA answer lost its command")
			}
			ack.CommandID = ""
			return ack
		}
		grants := func() int {
			t.Helper()
			var n int
			if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM capability_identity_one_use WHERE origin_command_id IN ($1,$2)`, string(id), string(absentID)).Scan(&n); err != nil {
				t.Fatal(err)
			}
			return n
		}
		request["captchaToken"], absent["captchaToken"] = referenceMagicLinkOutageCaptchaToken, referenceMagicLinkOutageCaptchaToken
		knownOutage, knownOutagePayload := invoke("/v1/magic-link/request", request, browser, "reference-magic-outage-known")
		absentOutage, absentOutagePayload := invoke("/v1/magic-link/request", absent, absentBrowser, "reference-magic-outage-absent")
		if knownOutage.StatusCode != http.StatusServiceUnavailable || absentOutage.StatusCode != knownOutage.StatusCode || public(knownOutage, knownOutagePayload) != public(absentOutage, absentOutagePayload) || captcha.providerCalls() != 0 || grants() != 0 {
			t.Fatal("magic-link provider outage was not an identical retryable failure", knownOutage.StatusCode, absentOutage.StatusCode)
		}
		request["captchaToken"], absent["captchaToken"] = referenceMagicLinkRejectedCaptchaToken, referenceMagicLinkRejectedCaptchaToken
		knownRejected, knownRejectedPayload := invoke("/v1/magic-link/request", request, browser, "reference-magic-original")
		absentRejected, absentRejectedPayload := invoke("/v1/magic-link/request", absent, absentBrowser, "reference-magic-absent")
		refused := public(knownRejected, knownRejectedPayload)
		if knownRejected.StatusCode != http.StatusForbidden || refused.Accepted || refused.Error != "captcha_rejected" || refused.CommitOutcome != "not_committed" ||
			absentRejected.StatusCode != knownRejected.StatusCode || public(absentRejected, absentRejectedPayload) != refused || captcha.providerCalls() != 2 || grants() != 0 {
			t.Fatal("rejected Magic-link CAPTCHA was not an identical definite retryable refusal", knownRejected.StatusCode, absentRejected.StatusCode)
		}
		// The absent recipient's corrected token under its same key: the same
		// neutral acceptance a known recipient gets, with no grant.
		absent["captchaToken"] = referenceMagicLinkAbsentCaptchaToken
		absentAccepted, absentAcceptedPayload := invoke("/v1/magic-link/request", absent, absentBrowser, "reference-magic-absent")
		absentAck := public(absentAccepted, absentAcceptedPayload)
		if absentAccepted.StatusCode != http.StatusOK || !absentAck.Accepted || absentAck.CommitOutcome != "committed" || captcha.providerCalls() != 3 || grants() != 0 {
			t.Fatal("corrected absent-recipient Magic-link CAPTCHA did not answer neutrally", absentAccepted.StatusCode)
		}
		absentAnswer = &absentAck
		request["captchaToken"] = referenceSignupCaptchaToken
	}
	r, payload = invoke("/v1/magic-link/request", request, browser, "reference-magic-original")
	var ack magichttp.RequestResponse
	if r.StatusCode != 200 || json.Unmarshal(payload, &ack) != nil || !ack.Accepted || ack.CommitOutcome != "committed" || len(r.Cookies()) != 0 || bytes.Contains(payload, []byte(address)) {
		t.Fatal("reference magic-link request", r.StatusCode, ack.Error, ack.CommitOutcome)
	}
	if absentAnswer != nil {
		known := ack
		known.CommandID = ""
		if known != *absentAnswer {
			t.Fatal("known and absent corrected Magic-link requests answered differently")
		}
		// The token left the request intent, but everything else still binds
		// the key: another recipient under the committed key conflicts.
		swapped := maps.Clone(request)
		swapped["email"] = "swapped-magic@example.invalid"
		if conflict, _ := invoke("/v1/magic-link/request", swapped, browser, "reference-magic-original"); conflict.StatusCode != http.StatusConflict {
			t.Fatal("committed Magic-link key accepted another recipient", conflict.StatusCode)
		}
	}
	if config.MagicLink.Request.Signup != nil || localized != nil || captcha != nil {
		r, payload = invoke("/v1/magic-link/request", request, browser, "reference-magic-original")
		var retry magichttp.RequestResponse
		if r.StatusCode != 200 || json.Unmarshal(payload, &retry) != nil || !retry.Accepted || retry.CommandID != ack.CommandID || retry.CommitOutcome != "committed" || len(r.Cookies()) != 0 || bytes.Contains(payload, []byte(address)) {
			t.Fatal("public magic-link request retry lost original neutral outcome", r.StatusCode)
		}
		var grants int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM capability_identity_one_use WHERE origin_command_id=$1`, string(ack.CommandID)).Scan(&grants); err != nil || grants != 1 || accountCount() != accounts {
			t.Fatal("magic-link request retry regenerated issuance or created an account", err)
		}
		if captcha != nil {
			captcha.check(t, ctx, f, 2, 4)
		}
	}
	// The composed owner exposes the committed-replay probe: once requests
	// for the same address spend the destination budget, the original
	// browser's same-key replay still returns its receipt and issues nothing.
	// The spending requests name an unknown flow, so native work refuses them
	// before any issuance or provider call. Start from fresh test-owned
	// budget so earlier graph deliveries cannot spend the shared IP bucket.
	grants := func() int {
		t.Helper()
		var n int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM capability_identity_one_use`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	issued := grants()
	if _, err := f.pool.Raw().Exec(ctx, `DELETE FROM public.rate_limit_states`); err != nil {
		t.Fatal("reset test-owned delivery budget", err)
	}
	for i := range 6 {
		unknown, _ := identity.NewPreAuthTransactionID()
		spend := maps.Clone(request)
		spend["preAuthID"] = string(unknown)
		r, _ = invoke("/v1/magic-link/request", spend, browser, "reference-magic-spend-"+strconv.Itoa(i))
		if r.StatusCode == http.StatusOK || i == 5 && r.StatusCode != http.StatusTooManyRequests || grants() != issued {
			t.Fatal("a request for an unknown flow issued or escaped the destination budget", i, r.StatusCode)
		}
	}
	r, payload = invoke("/v1/magic-link/request", request, browser, "reference-magic-original")
	var stored magichttp.RequestResponse
	if r.StatusCode != http.StatusOK || json.Unmarshal(payload, &stored) != nil || !stored.Accepted || stored.CommandID != ack.CommandID || grants() != issued {
		t.Fatal("a committed magic-link replay paid the spent destination budget", r.StatusCode, string(payload))
	}
	// Give the rest of the journey, which sends a genuinely new request, a
	// fresh destination budget again.
	if _, err := f.pool.Raw().Exec(ctx, `DELETE FROM public.rate_limit_states`); err != nil {
		t.Fatal("reset test-owned delivery budget", err)
	}
	if localized != nil {
		language = "fi"
		if localized.subject == "Kirjautumislinkki" {
			language = "en"
		}
		r, payload = invoke("/v1/magic-link/request", map[string]string{"commandID": string(id), "preAuthID": string(flow.FlowID), "email": address, "intent": intent, "callbackURL": callback}, browser, "reference-magic-original")
		var conflict magichttp.RequestResponse
		if r.StatusCode != http.StatusConflict || json.Unmarshal(payload, &conflict) != nil || conflict.Accepted || conflict.Error != "conflict" || (referenceMagicLinkErrorLocale(ctx) == nil && r.Header.Get("Content-Language") != "") {
			t.Fatal("changed delivery language did not retain original intent", r.StatusCode)
		}
		language = localized.requested
	}
	receiveLink := func() string {
		t.Helper()
		if localized != nil {
			select {
			case sent := <-localized.messages:
				link, exactPrefix := strings.CutPrefix(sent.body, localized.bodyPrefix)
				if sent.subject != localized.subject || sent.recipient != address || sent.contentType != "text/plain" || !exactPrefix || !strings.HasPrefix(link, config.MagicLink.Request.Delivery.Endpoint+"#token=") {
					t.Fatal("delivery did not use the exact expected localized template and recipient")
				}
				return link
			case <-ctx.Done():
				t.Fatal("localized magic-link delivery absent")
			}
		}
		select {
		case link := <-messages:
			return link
		case <-ctx.Done():
			t.Fatal("magic-link delivery absent")
			return ""
		}
	}
	if _, err := workers.ProcessDeliveryOne(ctx, 0); err != nil {
		t.Fatal("reference encrypted magic-link delivery", err)
	}
	link := receiveLink()
	u, err := url.Parse(link)
	if err != nil || u.RawQuery != "" || !strings.HasPrefix(u.Fragment, "token=") || u.Scheme != "https" {
		t.Fatal("magic-link landing custody")
	}
	token := strings.TrimPrefix(u.Fragment, "token=")
	if fixture := referenceMagicLinkPolicyRefusal(ctx); fixture != nil {
		fixture.prove(t, ctx, f, workers, invoke, receiveLink, flow, browser, request, token, ack.CommandID)
		return
	}
	if fixture := referenceMagicLinkEnumeration(ctx); fixture != nil {
		fixture.prove(t, ctx, f, workers, invoke, receiveLink, callback, address)
		return
	}
	if fixture := referenceMagicLinkExpiry(ctx); fixture != nil {
		fixture.prove(t, ctx, f, features, config, invoke, flow, browser, request, token, ack.CommandID)
		return
	}
	before := func() (int, int) {
		var sessions, remaining int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM session_store.sessions),max_uses-uses FROM capability_identity_one_use WHERE origin_command_id=$1`, string(ack.CommandID)).Scan(&sessions, &remaining); err != nil {
			t.Fatal("original capability/session effects", err)
		}
		return sessions, remaining
	}
	sessions, remaining := before()
	if remaining != 1 || accountCount() != accounts {
		t.Fatal("delivery consumed the grant")
	}
	// A scanner's landing request cannot consume: the bearer stays in a fragment
	// and the reference backend only exposes explicit POST consumption.
	scanner, err := client.Get(base + u.EscapedPath())
	if err != nil {
		t.Fatal(err)
	}
	_, readErr := io.Copy(io.Discard, io.LimitReader(scanner.Body, 16385))
	closeErr := scanner.Body.Close()
	if readErr != nil || closeErr != nil || scanner.StatusCode != 404 || len(scanner.Cookies()) != 0 {
		t.Fatal("scanner landing unexpectedly authenticated")
	}
	if count, left := before(); count != sessions || left != 1 {
		t.Fatal("scanner changed grant/session effects")
	}
	oldToken, oldOrigin := token, ack.CommandID
	resendID, _ := identity.NewCommandID()
	request["commandID"] = string(resendID)
	if captcha != nil {
		request["captchaToken"] = referenceFreshCaptchaToken
	}
	r, payload = invoke("/v1/magic-link/request", request, browser, "reference-magic-resend")
	if r.StatusCode != 200 || json.Unmarshal(payload, &ack) != nil || !ack.Accepted || ack.CommitOutcome != "committed" {
		t.Fatal("reference magic-link resend", r.StatusCode)
	}
	if captcha != nil {
		captcha.check(t, ctx, f, 3, 5)
	}
	if _, err := workers.ProcessDeliveryOne(ctx, 0); err != nil {
		t.Fatal("reference replacement delivery", err)
	}
	link = receiveLink()
	u, err = url.Parse(link)
	if err != nil || u.RawQuery != "" || !strings.HasPrefix(u.Fragment, "token=") || u.Scheme != "https" {
		t.Fatal("replacement custody")
	}
	token = strings.TrimPrefix(u.Fragment, "token=")
	if p := f.methodLastLogin; p != nil {
		var user string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT user_id FROM identity.identifiers WHERE tenant_id=$1 AND kind='email' AND canonical_value=$2`, otpTenant, address).Scan(&user); err != nil {
			t.Fatal("magic-link last-login proof needs an existing account", err)
		}
		p.start(t, ctx, f, user)
	}
	oldConsumeID, _ := identity.NewCommandID()
	r, payload = invoke("/v1/magic-link/consume", map[string]string{"commandID": string(oldConsumeID), "preAuthID": string(flow.FlowID), "token": oldToken, "callbackURL": callback}, browser, "")
	var superseded magichttp.ConsumeResponse
	decodeSuperseded := json.Unmarshal(payload, &superseded)
	if r.StatusCode != http.StatusConflict || decodeSuperseded != nil || superseded.Error != "superseded" || superseded.SignedIn || len(r.Cookies()) != 0 || r.Header.Get("X-CSRF-Token") != "" {
		t.Fatal("reference old link not superseded", r.StatusCode, superseded.Error)
	}
	var oldUses int
	var replacement string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT uses,superseded_by_command_id FROM capability_identity_one_use WHERE origin_command_id=$1`, string(oldOrigin)).Scan(&oldUses, &replacement); err != nil || oldUses != 0 || replacement != string(ack.CommandID) {
		t.Fatal("reference original provenance", err)
	}
	if count, left := before(); count != sessions || left != 1 {
		t.Fatal("reference supersession mutated session/use")
	}
	consumeID, _ := identity.NewCommandID()
	body := map[string]string{"commandID": string(consumeID), "preAuthID": string(flow.FlowID), "token": token, "callbackURL": callback}
	var foreignBrowser []*http.Cookie
	if fixture := referenceMagicLinkErrorLocale(ctx); fixture != nil && fixture.requireNativeDenial {
		foreignResponse, foreignPayload := invoke("/v1/session/preauth-issue", preAuth, nil, "")
		var foreignFlow sessionhttp.PreAuthResponse
		if foreignResponse.StatusCode != http.StatusOK || json.Unmarshal(foreignPayload, &foreignFlow) != nil || !foreignFlow.Issued || foreignFlow.FlowID == flow.FlowID {
			t.Fatal("foreign browser did not receive independent native intent")
		}
		foreignBrowser = foreignResponse.Cookies()
	}
	r, payload = invoke("/v1/magic-link/consume", body, foreignBrowser, "")
	if r.StatusCode == 200 || len(r.Cookies()) != 0 || r.Header.Get("X-CSRF-Token") != "" {
		t.Fatal("foreign browser authenticated")
	}
	if count, left := before(); count != sessions || left != 1 {
		t.Fatal("foreign browser mutated protected effects")
	}
	if p := f.methodLastLogin; p != nil {
		p.unchanged(t, ctx, f)
	}
	if f.completionFault != nil {
		f.completionFault.armed.Store(true)
	}
	r, payload = invoke("/v1/magic-link/consume", body, browser, "")
	var result magichttp.ConsumeResponse
	if f.completionFault != nil {
		// The existing loopback-driver fault drops only the final COMMIT ack.
		// Actual identity/capability/session writes still reach PostgreSQL.
		if r.StatusCode != http.StatusAccepted || json.Unmarshal(payload, &result) != nil || result.Error != "unknown" || result.CommandID == "" || result.CommitOutcome != "unknown" || result.SignedIn || result.SessionID != "" || result.ChallengeRequired || len(r.Cookies()) != 0 || r.Header.Get("X-CSRF-Token") != "" || !f.completionFault.hit.Load() {
			t.Fatal("ambiguous magic-link commit redelivered credentials or hid outcome", r.StatusCode)
		}
		if count, left := before(); count != sessions+1 || left != 0 {
			t.Fatal("lost commit acknowledgement split magic-link use/session effects")
		}
		wantAccounts := accounts
		if prospective {
			wantAccounts++
		}
		if accountCount() != wantAccounts {
			t.Fatal("ambiguous signup created missing or duplicate accounts")
		}
		owner, err := features.MagicLinkConsume()
		if err != nil {
			t.Fatal(err)
		}
		query := identity.RecoveryQuery{TenantID: otpTenant, CommandID: consumeID, AnonymousFlowID: string(flow.FlowID), ActorID: config.HTTPMagicLink.ActorID, ActorKind: authorization.SubjectServiceAccount, OperationID: "identity.magic-link.consume"}
		caller := authorization.DecisionContext{PolicyRevision: config.HTTPMagicLink.PolicyRevision, Request: authorization.Request{Tenant: authorization.TenantID(otpTenant), Subject: authorization.Subject{Kind: query.ActorKind, ID: authorization.SubjectID(query.ActorID)}, Action: "identity.magic-link.consume", Resource: authorization.Resource{Type: "identity.anonymous-flow", ID: authorization.ResourceID(flow.FlowID)}}}
		history, err := owner.RecoverConsume(ctx, query, caller)
		if err != nil || history.Outcome != identity.CommitOutcomeCommitted || history.Session.CommandID != consumeID || !history.Session.Replayed || history.Session.Token != (session.Token{}) || history.Session.Cookie.Name != "" || history.CSRFToken != (session.CSRFToken{}) {
			t.Fatal("magic-link unknown recovery lost original metadata or redelivered custody", err)
		}
		r, payload = invoke("/v1/magic-link/consume", body, browser, "")
		var retry magichttp.ConsumeResponse
		if r.StatusCode != http.StatusConflict || json.Unmarshal(payload, &retry) != nil || retry.CommitOutcome != "committed" || retry.SignedIn || len(r.Cookies()) != 0 || r.Header.Get("X-CSRF-Token") != "" {
			t.Fatal("ambiguous magic-link retry regenerated credentials", r.StatusCode)
		}
		if count, left := before(); count != sessions+1 || left != 0 || accountCount() != wantAccounts {
			t.Fatal("magic-link recovery/retry repeated account, session or use effects")
		}
		return
	}
	if config.MagicLink.TOTP != nil {
		if r.StatusCode != http.StatusOK || json.Unmarshal(payload, &result) != nil || result.SignedIn || !result.ChallengeRequired || len(r.Cookies()) != 0 || r.Header.Get("X-CSRF-Token") != "" {
			t.Fatal("reference enrolled primary did not return challenge only", r.StatusCode, result.Error, "signed-in", result.SignedIn, "challenge", result.ChallengeRequired, "cookies", len(r.Cookies()), "csrf-present", r.Header.Get("X-CSRF-Token") != "")
		}
		proveReferenceTOTPCompletion(t, ctx, f, features, config, deps, flow.FlowID, browser, origin, callback, result, r.Header.Get("X-MFA-Token"), client, base)
		return
	}
	if r.StatusCode != 200 || json.Unmarshal(payload, &result) != nil || !result.SignedIn || result.CommitOutcome != "committed" || len(r.Cookies()) != 1 || result.SessionID == "" {
		t.Fatal("reference magic-link consumption", r.StatusCode, result.Error, result.CommitOutcome)
	}
	if p := f.methodLastLogin; p != nil {
		p.recorded(t, ctx, f)
	}
	cookies, csrf := r.Cookies(), r.Header.Get("X-CSRF-Token")
	if !cookies[0].Secure || !cookies[0].HttpOnly || cookies[0].Path != "/" || cookies[0].Domain != "" || bytes.Contains(payload, []byte(cookies[0].Value)) {
		t.Fatal("reference bearer custody leaked")
	}
	r, payload = invoke("/v1/magic-link/consume", body, browser, "")
	var replay magichttp.ConsumeResponse
	if r.StatusCode != 409 || json.Unmarshal(payload, &replay) != nil || replay.SignedIn || replay.CommitOutcome != "committed" || len(r.Cookies()) != 0 || r.Header.Get("X-CSRF-Token") != "" {
		t.Fatal("reference replay redelivered credentials", r.StatusCode)
	}
	if count, left := before(); count != sessions+1 || left != 0 {
		t.Fatal("consumption/replay did not retain exactly one session/use")
	}
	wantAccounts := accounts
	if prospective {
		wantAccounts++
	}
	if accountCount() != wantAccounts {
		t.Fatal("signup/replay did not create exactly one intended account")
	}
	if config.HTTPMagicLinkSessionRefresh {
		proveReferenceMagicLinkSessionRefresh(t, ctx, config, features, client, base, origin, cookies, csrf, result.SessionID, rememberChoice)
		return
	}
	var afterLogout func()
	if organizationRead != nil {
		afterLogout = organizationRead.prove(t, ctx, liveStores{pool: f.pool, config: config}, features, cookies, result.SessionID)
	}
	var afterLocaleLogout func()
	if localeRead != nil {
		afterLocaleLogout = localeRead.prove(t, ctx, liveStores{pool: f.pool, config: config}, features, client, base, cookies, result.SessionID)
	}
	if localeWrite != nil {
		if afterLocaleLogout != nil {
			t.Fatal("MagicLink locale read and write fixtures must retain their separately selected profiles")
		}
		afterLocaleLogout = localeWrite.prove(t, ctx, features, client, base, origin, cookies, csrf)
	}
	proveRegistrationSessionLogout(t, ctx, client, base, origin, cookies, csrf, result.SessionID, f, features)
	if afterLogout != nil {
		afterLogout()
	}
	if afterLocaleLogout != nil {
		afterLocaleLogout()
	}
}
