//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/faustbrian/go-identity/delivery"
	otphttp "github.com/faustbrian/go-identity/http/otp"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/reference"
)

const referenceFinnishSigninCodePrefix = "Kirjautumiskoodi: "

func TestReferencePostgresEmailOTPSendDeliveryLanguageHTTPS(t *testing.T) {
	for _, profile := range []struct {
		name, language    string
		selected, finnish bool
	}{
		{name: "selected Finnish", selected: true, language: "fi-FI,en;q=0.5", finnish: true},
		{name: "unsupported uses configured English", selected: true, language: "de"},
		{name: "absent uses configured English", selected: true},
		{name: "unselected ignores Finnish", language: "fi-FI,en;q=0.5"},
	} {
		t.Run(profile.name, func(t *testing.T) {
			fixture := &referenceEmailOTPSendDeliveryFixture{selected: profile.selected, language: profile.language, finnish: profile.finnish}
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
				postgresBaseline: true, emailSignin: "browser", emailOTPSendDelivery: fixture,
			})
			if !fixture.configured || !fixture.proved {
				t.Fatal("original anonymous OTP Send did not prove native delivery and consuming session")
			}
		})
	}
}

// Registration supplies the verified identity. Every flow, challenge, delivery
// and session below comes from the real Reference graph and HTTPS routes.
type referenceEmailOTPSendDeliveryFixture struct {
	// receipt, when set, records a signed provider receipt for the delivered OTP.
	receipt *referenceDeliveryReceiptProof
	// reconcile, when set, makes the provider outcome unknown and settles it.
	reconcile          *referenceDeliveryReconcileProof
	selected, finnish  bool
	language           string
	configured, proved bool
}

func (f *referenceEmailOTPSendDeliveryFixture) configure(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	if f.configured || c.HTTPEmailSignin == nil || c.OTP == nil || c.OTP.Signin == nil || c.Delivery == nil {
		t.Fatal("delivery-language selection requires the genuine email signin graph")
	}
	c.HTTPEmailSignin.RequestDeliveryLocales = f.selected
	c.OTP.LocaleChain = []string{"en", "fi"}
	found := false
	for _, template := range c.Delivery.Templates {
		if template.ID != c.OTP.TemplateID || template.Version != uint64(c.OTP.TemplateVersion) || template.Channel != delivery.ChannelEmail || template.Locale != "en" {
			continue
		}
		finnish := template
		finnish.Locale = "fi"
		finnish.Body = referenceFinnishSigninCodePrefix + "{{.code}}"
		c.Delivery.Templates = append(c.Delivery.Templates, finnish)
		found = true
		break
	}
	if !found {
		t.Fatal("existing English OTP delivery template unavailable")
	}
	if f.receipt != nil {
		f.receipt.configure(c)
	}
	if f.reconcile != nil {
		f.reconcile.configure(c)
	}
	f.configured = true
}

func (f *referenceEmailOTPSendDeliveryFixture) prove(t *testing.T, ctx context.Context, stores liveStores, features reference.FeatureSet, workers reference.WorkerSet, client *http.Client, base, origin string, messages <-chan string) {
	t.Helper()
	if !f.configured || f.proved || !strings.HasPrefix(base, "https://") {
		t.Fatal("delivery proof requires the selected genuine HTTPS graph")
	}
	anonymous := *client
	anonymous.Jar = nil
	invoke := func(path string, body any, cookies []*http.Cookie, key, language string) (*http.Response, []byte) {
		t.Helper()
		wire, err := json.Marshal(body)
		if err != nil {
			t.Fatal("email OTP serialization", err)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, bytes.NewReader(wire))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", origin)
		if key != "" {
			req.Header.Set("Idempotency-Key", key)
		}
		if language != "" {
			req.Header.Set("Accept-Language", language)
		}
		for _, cookie := range cookies {
			if cookie.Name == "__Host-session" {
				t.Fatal("anonymous delivery proof acquired an authenticated cookie")
			}
			req.AddCookie(cookie)
		}
		response, err := anonymous.Do(req)
		if err != nil {
			t.Fatal("email OTP HTTPS request", err)
		}
		payload, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(payload) > 16384 || response.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("email OTP response bounds or cache policy changed", readErr, closeErr)
		}
		return response, payload
	}
	response, payload := invoke("/v1/session/preauth-issue", map[string]bool{"remember": false}, nil, "", "")
	var flow sessionhttp.PreAuthResponse
	if response.StatusCode != http.StatusOK || json.Unmarshal(payload, &flow) != nil || !flow.Issued || len(response.Cookies()) != 2 {
		t.Fatal("original anonymous email OTP browser not issued", response.StatusCode)
	}
	browser := response.Cookies()
	counts := func() [3]int {
		t.Helper()
		var result [3]int
		if err := stores.pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM otp_store.challenges),(SELECT count(*) FROM identity.delivery_intents),(SELECT count(*) FROM session_store.session_issuances)`).Scan(&result[0], &result[1], &result[2]); err != nil {
			t.Fatal("native OTP effect counts unavailable", err)
		}
		return result
	}
	before := counts()
	body := map[string]any{"flowID": flow.FlowID, "email": "registered@example.invalid"}
	const key = "reference-display-language-email-otp-send"
	response, payload = invoke("/v1/otp/send", body, browser, key, f.language)
	var sent otphttp.SendResponse
	if response.StatusCode != http.StatusAccepted || json.Unmarshal(payload, &sent) != nil || !sent.Accepted || sent.CommandID == "" || sent.CommitOutcome != "committed" || sent.Error != "" || len(response.Cookies()) != 0 || response.Header.Get("X-CSRF-Token") != "" || bytes.Contains(payload, []byte("registered@example.invalid")) {
		t.Fatal("display language changed anonymous native Send outcome or credential policy", response.StatusCode)
	}
	var projection map[string]any
	if json.Unmarshal(payload, &projection) != nil || len(projection) != 3 || response.Header.Get("Content-Language") != "" || referenceOTPSigninVariesByLanguage(response.Header) {
		t.Fatal("delivery language changed the successful Send response projection")
	}
	accepted := counts()
	if accepted != [3]int{before[0] + 1, before[1] + 1, before[2]} {
		t.Fatal("anonymous Send did not commit exactly one challenge and encrypted delivery without a session")
	}
	snapshot := func() string {
		t.Helper()
		var result string
		if err := stores.pool.Raw().QueryRow(ctx, `SELECT jsonb_build_object('challenges',(SELECT jsonb_agg(to_jsonb(c) ORDER BY challenge_id) FROM otp_store.challenges c),'deliveries',(SELECT jsonb_agg(to_jsonb(d) ORDER BY command_id,effect_index) FROM identity.delivery_intents d))::text`).Scan(&result); err != nil {
			t.Fatal("original challenge and encrypted delivery unavailable", err)
		}
		return result
	}
	frozen := snapshot()
	changedLanguage := "fi"
	if f.finnish {
		changedLanguage = "en"
	}
	response, payload = invoke("/v1/otp/send", body, browser, key, changedLanguage)
	var replay otphttp.SendResponse
	if response.StatusCode != http.StatusAccepted || json.Unmarshal(payload, &replay) != nil || replay != sent || snapshot() != frozen || counts() != accepted || len(response.Cookies()) != 0 || response.Header.Get("X-CSRF-Token") != "" {
		t.Fatal("changed display hint replaced the original native command or encrypted delivery")
	}
	if result, err := workers.ProcessDeliveryOne(ctx, 0); (err != nil && (f.reconcile == nil || !errors.Is(err, delivery.ErrOutcomeUnknown))) || !result.Claimed {
		t.Fatal("native worker did not deliver the retained encrypted OTP", err)
	}
	var delivered string
	select {
	case delivered = <-messages:
	case <-ctx.Done():
		t.Fatal("native delivery sender did not receive the retained OTP")
	}
	if f.receipt != nil {
		f.receipt.prove(t, ctx, stores, features)
	}
	if f.reconcile != nil {
		f.reconcile.prove(t, ctx, stores, features)
	}
	code := delivered
	if f.finnish {
		if !strings.HasPrefix(delivered, referenceFinnishSigninCodePrefix) {
			t.Fatal("native delivery did not retain the first Finnish display selection")
		}
		code = strings.TrimPrefix(delivered, referenceFinnishSigninCodePrefix)
	}
	if len(code) != 6 || strings.Trim(code, "0123456789") != "" {
		t.Fatal("native delivery lost the configured English fallback or selected code profile")
	}
	if result, err := workers.ProcessDeliveryOne(ctx, 0); err != nil || result.Claimed {
		t.Fatal("same-key display retry created another native delivery", err)
	}
	select {
	case <-messages:
		t.Fatal("same-key display retry duplicated actual sender delivery")
	default:
	}
	response, payload = invoke("/v1/otp/signin", map[string]any{"flowID": flow.FlowID, "sendCommandID": sent.CommandID, "code": code}, browser, "", "en")
	var signed otphttp.SigninResponse
	if response.StatusCode != http.StatusOK || json.Unmarshal(payload, &signed) != nil || !signed.SignedIn || signed.SessionID == "" || signed.CommitOutcome != "committed" || len(response.Cookies()) != 1 || response.Header.Get("X-CSRF-Token") == "" {
		t.Fatal("localized delivery code could not complete its original native session", response.StatusCode)
	}
	cookie := response.Cookies()[0]
	if cookie.Name != "__Host-session" || !cookie.Secure || !cookie.HttpOnly || cookie.Path != "/" || cookie.Domain != "" || cookie.MaxAge != 0 || !cookie.Expires.IsZero() || bytes.Contains(payload, []byte(code)) || bytes.Contains(payload, []byte(cookie.Value)) {
		t.Fatal("delivery selection changed browser-session defaults or exposed credentials")
	}
	if counts() != [3]int{accepted[0], accepted[1], accepted[2] + 1} {
		t.Fatal("consuming the delivered code did not issue exactly one original session")
	}
	proveRegistrationSessionLogout(t, ctx, client, base, origin, response.Cookies(), response.Header.Get("X-CSRF-Token"), signed.SessionID, stores, features)
	f.proved = true
}
