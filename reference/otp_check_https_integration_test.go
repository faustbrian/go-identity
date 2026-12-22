//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"testing"

	otphttp "github.com/faustbrian/go-identity/http/otp"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
)

// Actual graph: genuine registration, original browser, public Send, encrypted
// delivery and the native check owner. Nothing is seeded.
func TestReferencePostgresEmailOTPCheckHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, emailSignin: "check"})
}

func proveReferenceEmailOTPCheckHTTPS(t *testing.T, ctx context.Context, f liveStores, client *http.Client, base, origin string, flow sessionhttp.PreAuthResponse, browser []*http.Cookie, sent otphttp.SendResponse, code string, facts func() [4]int, initial [4]int, invoke func(string, string, any, []*http.Cookie, string, string) (*http.Response, []byte), signin map[string]any) {
	t.Helper()
	checks := func() int {
		t.Helper()
		var n int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT checks FROM otp_store.challenges WHERE challenge_id=$1`, string(sent.CommandID)).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	get := func(query url.Values, header string, requestOrigin string) (int, otphttp.CheckResponse) {
		t.Helper()
		r, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/v1/otp/check?"+query.Encode(), nil)
		if err != nil {
			t.Fatal(err)
		}
		if header != "" {
			r.Header.Set(otphttp.CheckCodeHeader, header)
		}
		if requestOrigin != "" {
			r.Header.Set("Origin", requestOrigin)
		}
		for _, c := range browser {
			r.AddCookie(c)
		}
		response, err := client.Do(r)
		if err != nil {
			t.Fatal("OTP check request", err)
		}
		payload, err := io.ReadAll(io.LimitReader(response.Body, 4097))
		_ = response.Body.Close()
		var out otphttp.CheckResponse
		plain := response.StatusCode == 403 && bytes.Equal(payload, []byte("identity.http.origin_denied\n"))
		if err != nil || !plain && json.Unmarshal(payload, &out) != nil || len(response.Cookies()) != 0 || bytes.Contains(payload, []byte(code)) {
			t.Fatal("check response carried custody", response.StatusCode)
		}
		if !plain && response.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("check response is cacheable")
		}
		return response.StatusCode, out
	}
	query := url.Values{"flowID": {string(flow.FlowID)}, "sendCommandID": {string(sent.CommandID)}}
	inQuery := url.Values{"flowID": query["flowID"], "sendCommandID": query["sendCommandID"], "code": {code}}
	// A code in the query is refused, and a simple request without the custom
	// header (what a cross-site page can send without preflight) charges nothing.
	if status, out := get(inQuery, code, ""); status != 400 || out.Valid {
		t.Fatal("code in query admitted", status)
	}
	if status, out := get(query, "", ""); status != 400 || out.Valid {
		t.Fatal("check without the code header admitted", status)
	}
	if status, _ := get(query, code, "https://foreign.example"); status != 403 {
		t.Fatal("foreign Origin admitted check", status)
	}
	if facts() != initial || checks() != 0 {
		t.Fatal("refused check charged the challenge")
	}
	status, valid := get(query, code, origin)
	if status != 200 || !valid.Valid || valid.CommitOutcome != "committed" || valid.CommandID == "" || valid.CommandID == sent.CommandID {
		t.Fatal("correct check", status, valid.Error)
	}
	if got := facts(); got != [4]int{initial[0] + 1, initial[1], initial[2], initial[3]} || checks() != 1 {
		t.Fatal("correct check was not one metered non-consuming attempt", got)
	}
	wrong := "000000"
	if code == wrong {
		wrong = "111111"
	}
	status, denied := get(query, wrong, "")
	if status != 403 || denied.Valid || denied.Error != "invalid_code" {
		t.Fatal("wrong check", status, denied.Error)
	}
	if got := facts(); got != [4]int{initial[0] + 2, initial[1] + 1, initial[2], initial[3]} || checks() != 2 {
		t.Fatal("wrong check was not one counted failure", got)
	}
	// The challenge was checked, not consumed: the original flow still signs in.
	r, payload := invoke(http.MethodPost, "/v1/otp/signin", signin, browser, "", origin)
	var signed otphttp.SigninResponse
	if r.StatusCode != 200 || json.Unmarshal(payload, &signed) != nil || !signed.SignedIn {
		t.Fatal("check consumed the original code", r.StatusCode, signed.Error)
	}
}
