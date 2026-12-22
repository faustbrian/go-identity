//go:build integration

package reference_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	otphttp "github.com/faustbrian/go-identity/http/otp"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/reference"
)

// Each denial runs in its own actual graph so the per-mailbox send cadence of
// one journey cannot hide another journey's delivery or debit.
func TestReferencePostgresEmailOTPPasswordResetDenialsHTTPS(t *testing.T) {
	for _, denial := range []string{"unknown-mailbox", "other-flow", "exhausted", "expired"} {
		t.Run(denial, func(t *testing.T) {
			p := &referenceEmailOTPResetFixture{denial: denial}
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, emailOTPReset: p}, true)
			if !p.proven {
				t.Fatal("selected denial journey was not reached", denial)
			}
		})
	}
}

type emailOTPResetCall func(string, any, string, []*http.Cookie, string) (*http.Response, []byte)

func (p *referenceEmailOTPResetFixture) proveDenial(t *testing.T, ctx context.Context, f liveStores, workers reference.WorkerSet, origin string, call emailOTPResetCall, login func(string) (*http.Response, passwordhttp.SigninResponse), readSession func([]*http.Cookie) bool, cookies []*http.Cookie, messages <-chan string) {
	t.Helper()
	issue := func(address string) (sessionhttp.PreAuthResponse, []*http.Cookie) {
		t.Helper()
		r, body := call("/v1/session/preauth-issue", map[string]any{"method": "email-reset", "identifier": address}, "", nil, origin)
		var flow sessionhttp.PreAuthResponse
		if r.StatusCode != 200 || json.Unmarshal(body, &flow) != nil || !flow.Issued || flow.FlowID == "" {
			t.Fatal("purpose-bound reset browser", r.StatusCode)
		}
		return flow, r.Cookies()
	}
	send := func(flow sessionhttp.PreAuthResponse, browser []*http.Cookie, address, key string) otphttp.SendResponse {
		t.Helper()
		r, body := call("/v1/otp/send", map[string]any{"flowID": string(flow.FlowID), "email": address}, key, browser, origin)
		var sent otphttp.SendResponse
		if r.StatusCode != 202 || json.Unmarshal(body, &sent) != nil || !sent.Accepted || sent.CommandID == "" || sent.CommitOutcome != "committed" {
			t.Fatal("enumeration-safe send acknowledgement", r.StatusCode, sent.Error)
		}
		return sent
	}
	deliver := func() string {
		t.Helper()
		if _, err := workers.ProcessDeliveryOne(ctx, 0); err != nil {
			t.Fatal(err)
		}
		select {
		case code := <-messages:
			if len(code) != 6 || strings.Trim(code, "0123456789") != "" {
				t.Fatal("wrong selected delivery profile")
			}
			return code
		case <-ctx.Done():
			t.Fatal("reset delivery absent")
		}
		return ""
	}
	reset := func(flow sessionhttp.PreAuthResponse, browser []*http.Cookie, sent otphttp.SendResponse, code string) (int, otphttp.PasswordResetResponse) {
		t.Helper()
		r, body := call("/v1/otp/password-reset", map[string]any{"flowID": string(flow.FlowID), "sendCommandID": sent.CommandID, "code": code, "newPassword": "synthetic-email-otp-reset-password"}, "", browser, origin)
		var out otphttp.PasswordResetResponse
		if json.Unmarshal(body, &out) != nil {
			t.Fatal("reset response was not the selected typed contract", r.StatusCode)
		}
		return r.StatusCode, out
	}
	wrongFor := func(code string) string {
		if code == "000000" {
			return "000001"
		}
		return "000000"
	}
	unchanged := func() {
		t.Helper()
		oldResponse, old := login("synthetic-registration-password")
		if oldResponse.StatusCode != 200 || !old.SignedIn || !readSession(cookies) {
			t.Fatal("denied reset changed password or session authority", oldResponse.StatusCode, old.Error)
		}
	}
	var state string
	var used, failed int
	challenge := func(sent otphttp.SendResponse) {
		t.Helper()
		if err := f.pool.Raw().QueryRow(ctx, `SELECT used_attempts,failed_attempts,state FROM `+p.otpSchema+`.challenges WHERE tenant_id=$1 AND challenge_id=$2`, otpTenant, string(sent.CommandID)).Scan(&used, &failed, &state); err != nil {
			t.Fatal("native reset challenge", err)
		}
	}
	switch p.denial {
	case "unknown-mailbox":
		// An unknown mailbox gets the same acknowledgement shape as a known one,
		// but no challenge or delivery exists to disclose or consume.
		const unknown = "unknown-reset@example.invalid"
		flow, browser := issue(unknown)
		sent := send(flow, browser, unknown, "email-reset-unknown")
		var challenges int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM `+p.otpSchema+`.challenges WHERE tenant_id=$1 AND challenge_id=$2`, otpTenant, string(sent.CommandID)).Scan(&challenges); err != nil || challenges != 0 {
			t.Fatal("unknown mailbox received a reset challenge", challenges, err)
		}
		if processed, err := workers.ProcessDeliveryOne(ctx, 0); err != nil || processed.Claimed {
			t.Fatal("unknown mailbox received a delivery", err)
		}
		if status, out := reset(flow, browser, sent, "000000"); status < 400 || out.Completed {
			t.Fatal("unknown mailbox completed a reset", status)
		}
	case "other-flow":
		// Another genuine reset browser for the same mailbox cannot use the
		// original flow's command and code; the original then still completes.
		flow, browser := issue("registered@example.invalid")
		sent := send(flow, browser, "registered@example.invalid", "email-reset-owner")
		code := deliver()
		other, otherBrowser := issue("registered@example.invalid")
		if status, out := reset(other, otherBrowser, sent, code); status < 400 || out.Completed {
			t.Fatal("another flow consumed the original code", status)
		}
		if status, out := reset(flow, otherBrowser, sent, code); status < 400 || out.Completed {
			t.Fatal("another browser presented the original flow", status)
		}
		challenge(sent)
		if state != "issued" {
			t.Fatal("foreign presentation spent the original challenge", state)
		}
		unchanged()
		if status, out := reset(flow, browser, sent, code); status != 200 || !out.Completed {
			t.Fatal("original flow lost its code to a foreign presentation", status, out.Error)
		}
	case "exhausted":
		// Three counted failures exhaust the code; the correct code then fails.
		flow, browser := issue("registered@example.invalid")
		sent := send(flow, browser, "registered@example.invalid", "email-reset-exhausted")
		code := deliver()
		for range 3 {
			if status, out := reset(flow, browser, sent, wrongFor(code)); status < 400 || out.Completed {
				t.Fatal("wrong code completed reset", status)
			}
		}
		challenge(sent)
		if failed != 3 || state == "issued" {
			t.Fatal("attempt budget not exhausted natively", failed, state)
		}
		if status, out := reset(flow, browser, sent, code); status < 400 || out.Completed {
			t.Fatal("exhausted code still reset the password", status)
		}
		unchanged()
	case "expired":
		flow, browser := issue("registered@example.invalid")
		sent := send(flow, browser, "registered@example.invalid", "email-reset-expired")
		code := deliver()
		time.Sleep(31 * time.Second)
		if status, out := reset(flow, browser, sent, code); status < 400 || out.Completed {
			t.Fatal("expired code reset the password", status)
		}
		unchanged()
	default:
		t.Fatal("unknown denial", p.denial)
	}
	p.proven = true
}
