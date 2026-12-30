//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/reference"
	database "github.com/faustbrian/go-postgres"
)

// A password/TOTP session revokes another of the same user's sessions by ID
// over HTTPS and cannot revoke another user's session.
func TestReferencePostgresMFASelfSessionRevokeTOTP(t *testing.T) {
	p := &referenceMFASelfRevokeFixture{}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, mfaSelfRevoke: p}, true)
	if !p.proven {
		t.Fatal("TOTP self revoke-one journey was not reached")
	}
}

type referenceMFASelfRevokeFixture struct{ proven bool }

// proveTOTP signs in a second time with the genuine factor for a sibling
// session, registers a second user, then proves revoke-one from the
// original TOTP session.
func (p *referenceMFASelfRevokeFixture) proveTOTP(t *testing.T, ctx context.Context, pool *database.Pool, client *http.Client, base, origin string, features reference.FeatureSet, workers reference.WorkerSet, messages <-chan string, factor mfa.FactorID, secret []byte, caller []*http.Cookie, csrf string, budget func()) {
	t.Helper()
	// The enrollment journey completes TOTP for more than one primary
	// profile; prove self-revoke once, on the first.
	if p.proven {
		return
	}
	// Siblings sign in without the shared cookie jar, so the journey's own
	// session cookie stays the one its later steps present.
	jarless := *client
	jarless.Jar = nil
	post := func(path string, body any, cookies []*http.Cookie) (*http.Response, []byte) {
		t.Helper()
		wire, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, bytes.NewReader(wire))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Origin", origin)
		for _, cookie := range cookies {
			request.AddCookie(cookie)
		}
		response, err := jarless.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(io.LimitReader(response.Body, 16385))
		closed := response.Body.Close()
		if err != nil || closed != nil || len(data) > 16384 {
			t.Fatal("bounded TOTP sibling response")
		}
		return response, data
	}
	// Each new completion needs the next TOTP step, so wait for the boundary
	// instead of replaying a used code.
	login := func() []*http.Cookie {
		t.Helper()
		// Let earlier completions leave the short credential-mutation window.
		budget()
		time.Sleep(time.Duration(30-time.Now().Unix()%30)*time.Second + 100*time.Millisecond)
		response, data := post("/v1/session/preauth-issue", map[string]any{"method": "password"}, nil)
		var flow sessionhttp.PreAuthResponse
		if response.StatusCode != http.StatusOK || json.Unmarshal(data, &flow) != nil || !flow.Issued {
			t.Fatal("sibling flow unavailable", response.StatusCode)
		}
		cookies := response.Cookies()
		response, data = post("/v1/password/signin", map[string]any{"flowID": flow.FlowID, "identifier": "registered@example.invalid", "password": "synthetic-registration-password", "callbackURL": origin + "/reset"}, cookies)
		var challenge passwordhttp.SigninResponse
		if response.StatusCode != http.StatusOK || json.Unmarshal(data, &challenge) != nil || !challenge.ChallengeRequired {
			t.Fatal("sibling sign-in did not require TOTP", response.StatusCode)
		}
		command, _ := identity.NewCommandID()
		body := map[string]any{"commandID": command, "preAuthID": flow.FlowID, "challengeID": challenge.ChallengeID, "factorID": factor, "token": response.Header.Get("X-MFA-Token"), "code": referenceNextTOTPCode(t, ctx, pool, factor, secret), "callbackURL": origin + "/reset", "trustDevice": false}
		response, data = post("/v1/mfa/totp-verify", body, cookies)
		if response.StatusCode != http.StatusOK || len(response.Cookies()) == 0 {
			t.Fatal("sibling TOTP completion failed", response.StatusCode, string(data))
		}
		return response.Cookies()
	}
	sibling := login()
	foreign := registerReferenceOrganizationHuman(t, ctx, &jarless, base, origin, features, workers, messages, "mfa-self-revoke-foreign")
	// The harness ends the journey after this hook, since revoke-all ends
	// every session of the user; the caller's own revocation is proved too.
	proveReferenceMFASelfRevoke(t, ctx, client, base, origin, caller, csrf, sibling, foreign.cookies, login, true)
	p.proven = true
}

// proveReferenceMFASelfRevoke proves that the MFA caller cannot revoke
// another user's session by ID and does revoke its sibling by ID, leaving
// itself and the other user signed in.
func proveReferenceMFASelfRevoke(t *testing.T, ctx context.Context, client *http.Client, base, origin string, caller []*http.Cookie, csrf string, sibling, foreign []*http.Cookie, another func() []*http.Cookie, includeCurrent bool) {
	t.Helper()
	transport := *client
	transport.Jar = nil
	call := func(method, path string, cookies []*http.Cookie, proof string, body []byte) (*http.Response, []byte) {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, method, base+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		for _, cookie := range cookies {
			request.AddCookie(cookie)
		}
		if body != nil {
			request.Header.Set("Origin", origin)
			request.Header.Set("Content-Type", "application/json")
		}
		if proof != "" {
			request.Header.Set("X-CSRF-Token", proof)
		}
		response, err := transport.Do(request)
		if err != nil {
			t.Fatal("MFA self-revoke request failed", err)
		}
		payload, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		closed := response.Body.Close()
		if readErr != nil || closed != nil || len(payload) > 16384 {
			t.Fatal("bounded MFA self-revoke response")
		}
		return response, payload
	}
	read := func(cookies []*http.Cookie) (sessionhttp.GetResponse, string) {
		t.Helper()
		response, payload := call(http.MethodGet, "/v1/session/get", cookies, "", nil)
		var got sessionhttp.GetResponse
		if response.StatusCode != http.StatusOK || json.Unmarshal(payload, &got) != nil {
			t.Fatal("session read failed", response.StatusCode)
		}
		return got, response.Header.Get("X-Session-Version")
	}
	revoke := func(id, version string) (int, map[string]json.RawMessage) {
		t.Helper()
		wire, err := json.Marshal(map[string]string{"sessionID": id, "expectedVersion": version})
		if err != nil {
			t.Fatal(err)
		}
		response, payload := call(http.MethodPost, "/v1/session/revoke-one", caller, csrf, wire)
		var out map[string]json.RawMessage
		if json.Unmarshal(payload, &out) != nil {
			t.Fatal("revoke-one response malformed", response.StatusCode)
		}
		return response.StatusCode, out
	}
	self, _ := read(caller)
	mine, mineVersion := read(sibling)
	theirs, theirsVersion := read(foreign)
	if !self.Authenticated || !mine.Authenticated || !theirs.Authenticated || self.Session.ID == mine.Session.ID || self.Principal.UserID != mine.Principal.UserID || self.Principal.UserID == theirs.Principal.UserID {
		t.Fatal("expected an MFA caller, its sibling and another user's session")
	}
	if status, out := revoke(theirs.Session.ID, theirsVersion); status != http.StatusForbidden || out["disposition"] != nil {
		t.Fatal("an MFA session revoked another user's session", status)
	}
	if still, _ := read(foreign); !still.Authenticated {
		t.Fatal("a refused revocation signed the other user out")
	}
	status, out := revoke(mine.Session.ID, mineVersion)
	if status != http.StatusOK || string(out["disposition"]) != `"revoked"` || string(out["commitOutcome"]) != `"committed"` {
		t.Fatal("an MFA session could not revoke its own sibling", status, string(out["error"]))
	}
	if gone, _ := read(sibling); gone.Authenticated {
		t.Fatal("the revoked sibling still reads as authenticated")
	}
	if kept, _ := read(caller); !kept.Authenticated {
		t.Fatal("revoking the sibling signed the caller out")
	}
	if another == nil {
		return
	}
	// revoke-other ends every other session of the same user only.
	second := another()
	if fresh, _ := read(second); !fresh.Authenticated {
		t.Fatal("second sibling unavailable")
	}
	wire, err := json.Marshal(map[string]any{"currentSessionID": self.Session.ID})
	if err != nil {
		t.Fatal(err)
	}
	response, payload := call(http.MethodPost, "/v1/session/revoke-other", caller, csrf, wire)
	if response.StatusCode != http.StatusOK {
		t.Fatal("an MFA session could not revoke its other sessions", response.StatusCode, string(payload))
	}
	if gone, _ := read(second); gone.Authenticated {
		t.Fatal("revoke-other left a sibling signed in")
	}
	if kept, _ := read(caller); !kept.Authenticated {
		t.Fatal("revoke-other signed the caller out")
	}
	if still, _ := read(foreign); !still.Authenticated {
		t.Fatal("revoke-other signed another user out")
	}
	var other struct {
		SubjectVersion string `json:"subjectVersion"`
	}
	if json.Unmarshal(payload, &other) != nil || other.SubjectVersion == "" {
		t.Fatal("revoke-other reported no subject version")
	}
	// revoke-all ends every session of the same user, and the caller's own
	// when includeCurrent is set.
	third := another()
	wire, err = json.Marshal(map[string]any{"currentSessionID": self.Session.ID, "includeCurrent": includeCurrent, "expectedSubjectVersion": other.SubjectVersion})
	if err != nil {
		t.Fatal(err)
	}
	response, payload = call(http.MethodPost, "/v1/session/revoke-all", caller, csrf, wire)
	if response.StatusCode != http.StatusOK {
		t.Fatal("an MFA session could not revoke all its sessions", response.StatusCode, string(payload))
	}
	if gone, _ := read(third); gone.Authenticated {
		t.Fatal("revoke-all left a sibling signed in")
	}
	if current, _ := read(caller); current.Authenticated == includeCurrent {
		t.Fatal("revoke-all did not honour includeCurrent for the caller", includeCurrent)
	}
	if still, _ := read(foreign); !still.Authenticated {
		t.Fatal("revoke-all signed another user out")
	}
}
