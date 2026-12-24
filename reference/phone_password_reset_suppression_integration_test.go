//go:build integration

package reference_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"testing"

	identity "github.com/faustbrian/go-identity"
	phonehttp "github.com/faustbrian/go-identity/http/phone"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/reference"
)

// In a fully composed Reference graph with suppression, a number without an
// account answers exactly as the registered one: the same 202 and replay on
// the first request, and the same 429 and Retry-After on a resend. The
// suppression ledgers install and startup readiness passes.
func TestReferencePostgresPhonePasswordResetSuppressionHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, phoneEnrollment: true, phonePassword: true, phoneTOTP: true,
		phonePasswordReset: true, mfaEnrollment: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizePhoneResetCompletionOutputs: true, anonymizePendingStatus: true,
		phoneResetRequestOutputs: &referencePhoneResetRequestOutputFixture{
			includeInputs: true, suppression: &referencePhoneResetSuppressionFixture{},
		},
	}, true)
}

type referencePhoneResetSuppressionContextKey struct{}

type referencePhoneResetSuppressionFixture struct{ proved bool }

func (*referencePhoneResetSuppressionFixture) configure(c *reference.StoreConfiguration) {
	c.PhonePasswordReset.Request.Suppression = true
	c.PhonePasswordReset.Request.RequestKeys.PhonePasswordResetRequestSuppression = true
	c.PhonePasswordReset.Request.Risk.Store.SuppressedInitiation = true
	if c.HTTPPhonePasswordReset != nil {
		c.HTTPPhonePasswordReset.ReportSendLimited = true
	}
}

// install proves startup refuses until the native suppression ledger is
// installed, then installs it from the Reference-exposed source.
func (p *referencePhoneResetSuppressionFixture) install(t *testing.T, ctx context.Context, f liveStores, stores reference.StoreSet, features reference.FeatureSet) {
	t.Helper()
	t.Cleanup(func() {
		if !p.proved {
			t.Error("suppression parity proof never ran")
		}
	})
	if err := features.Initialize(ctx); err == nil {
		t.Fatal("suppression initialized before its native ledger")
	}
	source, err := stores.PhonePasswordResetSuppressionMigrationSource(ctx)
	if err != nil {
		t.Fatal("suppression ledger source", err)
	}
	installReferencePhoneHistoricalInputHistory(t, ctx, f, source, reference.PhonePasswordResetSuppressionMigrationNamespace)
}

func (p *referencePhoneResetSuppressionFixture) prove(t *testing.T,
	call func(string, any, string, []*http.Cookie) (*http.Response, []byte),
	registeredWire []byte, registeredCommand identity.CommandID,
) {
	t.Helper()
	start := func(number string) (sessionhttp.PreAuthResponse, []*http.Cookie) {
		t.Helper()
		r, wire := call("/v1/session/preauth-issue", map[string]string{"method": "phone-reset", "identifier": number}, "", nil)
		var out sessionhttp.PreAuthResponse
		if r.StatusCode != 200 || json.Unmarshal(wire, &out) != nil || !out.Issued || len(r.Cookies()) != 2 {
			t.Fatal("recovery browser unavailable", number, r.StatusCode)
		}
		return out, r.Cookies()
	}
	request := func(number, key string) (identity.CommandID, func() (*http.Response, []byte)) {
		t.Helper()
		flow, browser := start(number)
		command, _ := identity.NewCommandID()
		issuance, _ := identity.NewCommandID()
		body := map[string]any{"commandID": command, "riskIssuanceCommandID": issuance, "flowID": flow.FlowID, "number": number}
		return command, func() (*http.Response, []byte) { return call("/v1/phone/password-reset-request", body, key, browser) }
	}
	normalized := func(wire []byte, command identity.CommandID) phonehttp.PasswordResetResponse {
		t.Helper()
		var out phonehttp.PasswordResetResponse
		if json.Unmarshal(wire, &out) != nil || out.CommandID != command {
			t.Fatal("response lost its attempt", string(wire))
		}
		out.CommandID = ""
		return out
	}
	registered := normalized(registeredWire, registeredCommand)

	// First request: the absent number gets the registered 202, and replays it.
	absentCommand, absent := request("+12025550199", "suppressed-phone-reset")
	r, wire := absent()
	if r.StatusCode != 202 || normalized(wire, absentCommand) != registered || len(r.Cookies()) != 0 {
		t.Fatal("absent number answered differently from the registered one", r.StatusCode, string(wire))
	}
	if again, replay := absent(); again.StatusCode != 202 || string(replay) != string(wire) {
		t.Fatal("suppressed replay changed", again.StatusCode)
	}

	// Resend inside the interval: both get the same 429 and Retry-After.
	limited := func(command identity.CommandID, send func() (*http.Response, []byte)) (phonehttp.PasswordResetResponse, int) {
		t.Helper()
		r, wire := send()
		retry, err := strconv.Atoi(r.Header.Get("Retry-After"))
		if r.StatusCode != 429 || err != nil || retry < 1 || retry > 3600 {
			t.Fatal("resend was not 429 with Retry-After", r.StatusCode, string(wire))
		}
		if again, replay := send(); again.StatusCode != 429 || again.Header.Get("Retry-After") == "" {
			t.Fatal("429 replay changed", again.StatusCode, string(replay))
		}
		return normalized(wire, command), retry
	}
	registeredResend, registeredRetry := limited(request("+12025550123", "registered-phone-reset-resend"))
	absentResend, absentRetry := limited(request("+12025550199", "suppressed-phone-reset-resend"))
	if registeredResend != absentResend || registeredResend.Error != "rate_limited" || registeredResend.CommitOutcome != "not_committed" {
		t.Fatal("resend refusals differ", registeredResend, absentResend)
	}
	if d := registeredRetry - absentRetry; d > 2 || d < -2 {
		t.Fatal("resend waits differ", registeredRetry, absentRetry)
	}
	p.proved = true
}
