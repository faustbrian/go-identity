//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
)

// The email, username and phone password sign-in profiles must answer a
// post-credential Deny or authorization outage exactly like a wrong password.
func TestReferencePostgresPasswordSigninOracleHTTPS(t *testing.T) {
	witness := &referenceSigninOracleFixture{}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, signinOracle: true, signinOracleEmail: witness}, true)
	if !witness.completed {
		t.Fatal("email sign-in oracle journey did not run")
	}
}

func TestReferencePostgresUsernameSigninOracleHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, username: true, signinOracle: true})
}

func TestReferencePostgresPhonePasswordSigninOracleHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, phoneEnrollment: true, phonePassword: true, signinOracle: true}, true)
}

const (
	signinOracleOff int32 = iota
	signinOracleDeny
	signinOracleOutage
)

// signinOracleToggle fails only the post-credential selected-user sign-in
// decision while armed, with an explicit Deny or a Decide error.
type signinOracleToggle struct {
	base authorization.Service
	mode atomic.Int32
}

func (p *signinOracleToggle) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	_, signin := c.Request.Attributes["identity.authentication.method"]
	selected := signin && c.Request.Resource.Type == "identity.user"
	switch c.Request.Action {
	case "identity.password.signin", "identity.username.signin", "identity.phone.password-signin":
	default:
		selected = false
	}
	if selected {
		switch p.mode.Load() {
		case signinOracleDeny:
			return authorization.Decision{Outcome: authorization.Deny, Revision: c.PolicyRevision}, nil
		case signinOracleOutage:
			return authorization.Decision{}, authorization.ErrDecisionUnavailable
		}
	}
	return p.base.Decide(ctx, c)
}

// proveSigninOracle posts the same original flow three times: a wrong
// password, then the correct password under a post-credential Deny and under
// an authorization outage. Status and body must match exactly once the
// per-attempt command identity is removed. The flow stays usable afterwards.
func proveSigninOracle(t *testing.T, toggle *signinOracleToggle, post func(password string) (*http.Response, []byte), wrongPassword, rightPassword string) {
	t.Helper()
	r, wire := post(wrongPassword)
	proveSigninOracleAgainst(t, toggle, r, wire, post, rightPassword)
}

// proveSigninOracleAgainst compares an already observed wrong-password
// response on the same flow with the Deny and outage responses.
func proveSigninOracleAgainst(t *testing.T, toggle *signinOracleToggle, wrongResponse *http.Response, wrongWire []byte, post func(password string) (*http.Response, []byte), rightPassword string) {
	t.Helper()
	if toggle == nil {
		t.Fatal("sign-in oracle toggle not selected")
	}
	normalize := func(r *http.Response, wire []byte) string {
		t.Helper()
		var body map[string]any
		if err := json.Unmarshal(wire, &body); err != nil {
			t.Fatal("sign-in response is not JSON", err)
		}
		delete(body, "commandID")
		if recovery, ok := body["recovery"].(map[string]any); ok {
			delete(recovery, "commandID")
		}
		canonical, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		if len(r.Cookies()) != 0 || r.Header.Get("X-CSRF-Token") != "" {
			t.Fatal("denied sign-in delivered credentials")
		}
		return r.Status + "\n" + r.Header.Get("Content-Type") + "\n" + string(canonical)
	}
	wrong := normalize(wrongResponse, wrongWire)
	for _, mode := range []int32{signinOracleDeny, signinOracleOutage} {
		toggle.mode.Store(mode)
		got := normalize(post(rightPassword))
		toggle.mode.Store(signinOracleOff)
		if got != wrong {
			t.Fatalf("post-credential failure distinguishable from a wrong password (mode %d):\nwrong: %s\ngot:   %s", mode, wrong, got)
		}
	}
	if bytes.Contains([]byte(wrong), []byte(rightPassword)) {
		t.Fatal("sign-in response echoed the password")
	}
}

type referenceSigninOracleFixture struct{ completed bool }

// prove runs after a genuine registration and login, through the email
// profile's public routes, then leaves the session journey to the caller.
func (s *referenceSigninOracleFixture) prove(t *testing.T, ctx context.Context, f liveStores, _ reference.FeatureSet, client *http.Client, base, origin string, cookies []*http.Cookie, _ string, _ identity.UserID, _ *atomic.Int32) {
	t.Helper()
	send := func(path string, body any, jar []*http.Cookie) (*http.Response, []byte) {
		t.Helper()
		data, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", origin)
		for _, c := range jar {
			r.AddCookie(c)
		}
		response, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		wire, err := io.ReadAll(io.LimitReader(response.Body, 16385))
		closed := response.Body.Close()
		if err != nil || closed != nil || len(wire) > 16384 {
			t.Fatal("unbounded sign-in response")
		}
		return response, wire
	}
	r, wire := send("/v1/session/preauth-issue", map[string]string{"method": "password"}, cookies)
	var flow struct {
		FlowID string `json:"flowID"`
		Issued bool   `json:"issued"`
	}
	if r.StatusCode != http.StatusOK || json.Unmarshal(wire, &flow) != nil || !flow.Issued {
		t.Fatal("email sign-in initiation", r.StatusCode)
	}
	jar := r.Cookies()
	for _, c := range cookies {
		if c.Name == "__Host-identity_device" {
			jar = append(jar, c)
		}
	}
	proveSigninOracle(t, f.signinOracle, func(password string) (*http.Response, []byte) {
		return send("/v1/password/signin", map[string]any{"flowID": flow.FlowID, "identifier": "registered@example.invalid", "password": password, "callbackURL": origin + "/reset"}, jar)
	}, "synthetic-wrong-password", "synthetic-registration-password")
	s.completed = true
}
