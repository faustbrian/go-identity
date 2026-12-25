//go:build integration

package reference_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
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
	var lastResponse *http.Response
	var lastBody []byte
	issue := func(address string) (sessionhttp.PreAuthResponse, []*http.Cookie) {
		t.Helper()
		r, body := call("/v1/session/preauth-issue", map[string]any{"method": "email-reset", "identifier": address}, "", nil, origin)
		var flow sessionhttp.PreAuthResponse
		if r.StatusCode != 200 || json.Unmarshal(body, &flow) != nil || !flow.Issued || flow.FlowID == "" {
			t.Fatal("purpose-bound reset browser", r.StatusCode)
		}
		lastResponse, lastBody = r, body
		return flow, r.Cookies()
	}
	send := func(flow sessionhttp.PreAuthResponse, browser []*http.Cookie, address, key string) otphttp.SendResponse {
		t.Helper()
		r, body := call("/v1/otp/send", map[string]any{"flowID": string(flow.FlowID), "email": address}, key, browser, origin)
		var sent otphttp.SendResponse
		if r.StatusCode != 202 || json.Unmarshal(body, &sent) != nil || !sent.Accepted || sent.CommandID == "" || sent.CommitOutcome != "committed" {
			t.Fatal("enumeration-safe send acknowledgement", r.StatusCode, sent.Error)
		}
		lastResponse, lastBody = r, body
		return sent
	}
	// shape is the status, header names and body with per-request IDs removed.
	shape := func(r *http.Response, body []byte) string {
		t.Helper()
		names := make([]string, 0, len(r.Header))
		for name := range r.Header {
			if name != "Date" && name != "Set-Cookie" && name != "Content-Length" {
				names = append(names, name)
			}
		}
		slices.Sort(names)
		// Per-request correlation and instants differ by construction; every
		// other member, and the member set itself, must be identical.
		var fields map[string]any
		if json.Unmarshal(body, &fields) != nil {
			t.Fatal("acknowledgement is not closed JSON")
		}
		for _, name := range []string{"commandID", "flowID", "issuedAt", "expiresAt"} {
			if _, ok := fields[name]; ok {
				fields[name] = "<varies>"
			}
		}
		normalized, _ := json.Marshal(fields)
		cookies := make([]string, 0, len(r.Cookies()))
		for _, c := range r.Cookies() {
			cookies = append(cookies, c.Name)
		}
		slices.Sort(cookies)
		return fmt.Sprint(r.StatusCode, names, cookies, string(normalized))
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
		knownFlow, knownBrowser := issue("registered@example.invalid")
		knownIssue := shape(lastResponse, lastBody)
		send(knownFlow, knownBrowser, "registered@example.invalid", "email-reset-known")
		knownSend := shape(lastResponse, lastBody)
		deliver()
		flow, browser := issue(unknown)
		if got := shape(lastResponse, lastBody); got != knownIssue {
			t.Fatal("unknown mailbox browser issue differs from a known one", got, knownIssue)
		}
		sent := send(flow, browser, unknown, "email-reset-unknown")
		if got := shape(lastResponse, lastBody); got != knownSend {
			t.Fatal("unknown mailbox send differs from a known one", got, knownSend)
		}
		// The unknown mailbox keeps one never-delivered decoy under its send,
		// as the known one keeps its real challenge, and no real challenge.
		var challenges, decoys int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FILTER (WHERE NOT decoy),count(*) FILTER (WHERE decoy) FROM `+p.otpSchema+`.challenges WHERE tenant_id=$1 AND challenge_id=$2`, otpTenant, string(sent.CommandID)).Scan(&challenges, &decoys); err != nil || challenges != 0 || decoys != 1 {
			t.Fatal("unknown mailbox received a reset challenge or kept no decoy", challenges, decoys, err)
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
		if state != "issued" || failed != 0 {
			t.Fatal("foreign presentation spent or counted against the original challenge", state, failed)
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
		if failed != 3 || used != 3 || state != "exhausted" {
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
		// The wait outlives only the 30s code: the reset browser flow, its
		// cookie and this test's deadline must all outlive it, so a denial
		// below is the code's expiry and not anything else.
		const wait = 35 * time.Second
		var flowAlive bool
		if err := f.pool.Raw().QueryRow(ctx, `SELECT expires_at::text::timestamptz > clock_timestamp() + $3::interval FROM `+p.sessionSchema+`.preauth_transactions WHERE tenant_id=$1 AND flow_id=$2`, otpTenant, string(flow.FlowID), "40 seconds").Scan(&flowAlive); err != nil || !flowAlive {
			t.Fatal("reset browser flow would not outlive the expiry wait", err)
		}
		for _, c := range browser {
			if c.MaxAge > 0 && time.Duration(c.MaxAge)*time.Second < wait+5*time.Second || !c.Expires.IsZero() && time.Until(c.Expires) < wait+5*time.Second {
				t.Fatal("reset browser cookie would not outlive the expiry wait", c.Name)
			}
		}
		if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < wait+30*time.Second {
			t.Fatal("test deadline would not outlive the expiry wait")
		}
		time.Sleep(wait)
		var expired bool
		if err := f.pool.Raw().QueryRow(ctx, `SELECT state='issued' AND expires_at <= clock_timestamp() FROM `+p.otpSchema+`.challenges WHERE tenant_id=$1 AND challenge_id=$2`, otpTenant, string(sent.CommandID)).Scan(&expired); err != nil || !expired {
			t.Fatal("challenge is not an issued code past its expiry", err)
		}
		if status, out := reset(flow, browser, sent, code); status < 400 || out.Completed {
			t.Fatal("expired code reset the password", status)
		}
		challenge(sent)
		if failed != 0 {
			t.Fatal("expired code was counted as a wrong attempt", failed)
		}
		unchanged()
	default:
		t.Fatal("unknown denial", p.denial)
	}
	p.proven = true
}
