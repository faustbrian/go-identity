package passkeyhttp

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	passkey "github.com/faustbrian/go-passkey"
)

// distinctCSRFKeys returns n keys with versions 1 through n.
func distinctCSRFKeys(t *testing.T, n int) []session.CSRFKey {
	t.Helper()
	keys := make([]session.CSRFKey, 0, n)
	for version := 1; version <= n; version++ {
		key, err := session.NewCSRFKey(uint32(version), make([]byte, 32))
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, key)
	}
	return keys
}

// managementCase adapts the update and delete handlers, which share one
// session, CSRF, proof and rate contract, to one table.
type managementCase struct {
	action string
	wire   string
	build  func(t *testing.T) (handler func(mutate func(*managementConfig)) (http.Handler, error), proofs *deniedEnrollment, reader *observedSession, calls func() int, cookie *http.Cookie, csrf string)
	req    func(body string, cookie *http.Cookie, csrf string) *http.Request
}

// managementConfig is the common subset of UpdateConfig and DeleteConfig.
type managementConfig struct {
	Sessions        *session.SessionService
	Proofs          auth.ReauthenticationSource
	ServiceAbsent   bool
	RateAbsent      bool
	PolicyRevision  uint64
	Audience        string
	Now             func() time.Time
	MaximumDuration time.Duration
	CSRFKeys        []session.CSRFKey
	Network         identityhttp.NetworkConfig
	Origin          identityhttp.Origin
	SessionCookie   session.CookiePolicy
}

func managementCases() []managementCase {
	return []managementCase{
		{action: "identity.passkey.update", wire: updateWire, req: updateRequest, build: func(t *testing.T) (func(func(*managementConfig)) (http.Handler, error), *deniedEnrollment, *observedSession, func() int, *http.Cookie, string) {
			c, owner, proofs, reader, cookie, csrf := updateFixture(t)
			return func(mutate func(*managementConfig)) (http.Handler, error) {
				m := managementConfig{Sessions: c.Sessions, Proofs: c.Proofs, PolicyRevision: uint64(c.PolicyRevision), Audience: c.Audience, Now: c.Now, MaximumDuration: c.MaximumDuration, CSRFKeys: c.CSRFKeys, Network: c.Network, Origin: c.Origin, SessionCookie: c.SessionCookie}
				if mutate != nil {
					mutate(&m)
				}
				u := c
				u.Sessions, u.Proofs, u.PolicyRevision, u.Audience, u.Now, u.MaximumDuration, u.CSRFKeys, u.Network, u.Origin, u.SessionCookie = m.Sessions, m.Proofs, c.PolicyRevision, m.Audience, m.Now, m.MaximumDuration, m.CSRFKeys, m.Network, m.Origin, m.SessionCookie
				if m.PolicyRevision == 0 {
					u.PolicyRevision = 0
				}
				if m.ServiceAbsent {
					u.Service = nil
				}
				if m.RateAbsent {
					u.Rate = nil
				}
				return NewUpdateHandler(u)
			}, proofs, reader, func() int { return owner.calls }, cookie, csrf
		}},
		{action: "identity.passkey.delete", wire: deleteWire, req: deletionRequest, build: func(t *testing.T) (func(func(*managementConfig)) (http.Handler, error), *deniedEnrollment, *observedSession, func() int, *http.Cookie, string) {
			// The deletion fixture exposes no session reader; no row needs one.
			var reader *observedSession
			c, owner, proofs, cookie, csrf := deletionFixture(t)
			return func(mutate func(*managementConfig)) (http.Handler, error) {
				m := managementConfig{Sessions: c.Sessions, Proofs: c.Proofs, PolicyRevision: uint64(c.PolicyRevision), Audience: c.Audience, Now: c.Now, MaximumDuration: c.MaximumDuration, CSRFKeys: c.CSRFKeys, Network: c.Network, Origin: c.Origin, SessionCookie: c.SessionCookie}
				if mutate != nil {
					mutate(&m)
				}
				d := c
				d.Sessions, d.Proofs, d.Audience, d.Now, d.MaximumDuration, d.CSRFKeys, d.Network, d.Origin, d.SessionCookie = m.Sessions, m.Proofs, m.Audience, m.Now, m.MaximumDuration, m.CSRFKeys, m.Network, m.Origin, m.SessionCookie
				if m.PolicyRevision == 0 {
					d.PolicyRevision = 0
				}
				if m.ServiceAbsent {
					d.Service = nil
				}
				if m.RateAbsent {
					d.Rate = nil
				}
				return NewDeleteHandler(d)
			}, proofs, reader, func() int { return owner.calls }, cookie, csrf
		}},
	}
}

func TestManagementHandlersRefuseEveryInvalidConfiguration(t *testing.T) {
	for _, mc := range managementCases() {
		handler, _, _, _, _, _ := mc.build(t)
		if _, err := handler(nil); err != nil {
			t.Fatal("the fixture configuration was refused", mc.action, err)
		}
		if _, err := handler(func(m *managementConfig) { m.CSRFKeys = distinctCSRFKeys(t, 16) }); err != nil {
			t.Fatal("sixteen distinct keys were refused", mc.action, err)
		}
		for name, mutate := range map[string]func(*managementConfig){
			"no sessions":           func(m *managementConfig) { m.Sessions = nil },
			"no proofs":             func(m *managementConfig) { m.Proofs = nil },
			"no service":            func(m *managementConfig) { m.ServiceAbsent = true },
			"no rate":               func(m *managementConfig) { m.RateAbsent = true },
			"no clock":              func(m *managementConfig) { m.Now = nil },
			"no policy revision":    func(m *managementConfig) { m.PolicyRevision = 0 },
			"no audience":           func(m *managementConfig) { m.Audience = "" },
			"duration too short":    func(m *managementConfig) { m.MaximumDuration = time.Millisecond - 1 },
			"duration too long":     func(m *managementConfig) { m.MaximumDuration = 30*time.Second + 1 },
			"no csrf keys":          func(m *managementConfig) { m.CSRFKeys = nil },
			"too many csrf keys":    func(m *managementConfig) { m.CSRFKeys = distinctCSRFKeys(t, 17) },
			"zero csrf key version": func(m *managementConfig) { m.CSRFKeys = append(distinctCSRFKeys(t, 1), session.CSRFKey{}) },
			"duplicate csrf key":    func(m *managementConfig) { m.CSRFKeys = append(distinctCSRFKeys(t, 2), distinctCSRFKeys(t, 1)...) },
			"invalid network":       func(m *managementConfig) { m.Network = identityhttp.NetworkConfig{} },
			"invalid origin":        func(m *managementConfig) { m.Origin = "" },
			"invalid cookie":        func(m *managementConfig) { m.SessionCookie = session.CookiePolicy{} },
		} {
			if h, err := handler(mutate); h != nil || err == nil {
				t.Fatal("an invalid management configuration was accepted", mc.action, name)
			}
		}
	}
}

// Update and delete reach the native owner only with a parseable current
// session for this audience, whose proof is exactly this session's proof for
// the action, and which stays fresh through admission and delivery.
func TestManagementHandlersRefuseEveryForeignRequest(t *testing.T) {
	unknown, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	unknownWire, _ := unknown.Reveal()
	for _, mc := range managementCases() {
		for name, tc := range map[string]struct {
			config  func(*managementConfig)
			proof   func(*deniedEnrollment)
			request func(*http.Request)
			fresh   int
			status  int
		}{
			"malformed token":      {request: func(r *http.Request) { r.Header.Set("Cookie", "__Host-identity_session=short") }, status: 400},
			"lapsed session":       {config: func(m *managementConfig) { m.Now = steppedClock(m.Now(), 0) }, status: 503},
			"other audience":       {config: func(m *managementConfig) { m.Audience = "other-audience" }, status: 503},
			"proof unavailable":    {config: func(m *managementConfig) { m.Proofs = failingProofs{} }, status: 503},
			"proof invalid":        {config: func(m *managementConfig) { m.Proofs = failingProofs{invalid: true} }, status: 403},
			"unknown session":      {request: func(r *http.Request) { r.Header.Set("Cookie", "__Host-identity_session="+unknownWire) }, status: 401},
			"proof other tenant":   {proof: func(p *deniedEnrollment) { p.proof.Proof.Tenant = "tenant-b" }, status: 403},
			"proof other subject":  {proof: func(p *deniedEnrollment) { p.proof.Proof.Subject = "user-b" }, status: 403},
			"proof other session":  {proof: func(p *deniedEnrollment) { p.proof.SessionID = "session-b" }, status: 403},
			"proof other version":  {proof: func(p *deniedEnrollment) { p.proof.SessionVersion = 2 }, status: 403},
			"proof other action":   {proof: func(p *deniedEnrollment) { p.proof.Action = "identity.passkey.register-options" }, status: 403},
			"proof other purpose":  {proof: func(p *deniedEnrollment) { p.proof.Proof.Purpose = "session-issue" }, status: 403},
			"lapsed before admit":  {fresh: 1, status: 503},
			"lapsed before handle": {fresh: 2, status: 503},
		} {
			t.Run(mc.action+"/"+name, func(t *testing.T) {
				handler, proofs, _, calls, cookie, csrf := mc.build(t)
				if tc.proof != nil {
					tc.proof(proofs)
				}
				h, err := handler(func(m *managementConfig) {
					if tc.config != nil {
						tc.config(m)
					}
					if tc.fresh != 0 {
						m.Now = steppedClock(m.Now(), tc.fresh)
					}
				})
				if err != nil {
					t.Fatal(err)
				}
				r := mc.req(mc.wire, cookie, csrf)
				if tc.request != nil {
					tc.request(r)
				}
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				if w.Code != tc.status || calls() != 0 || w.Header().Get("Set-Cookie") != "" {
					t.Fatal("a foreign management request reached the native owner", w.Code, calls(), w.Body.String())
				}
			})
		}
	}
}

type failingProofs struct{ invalid bool }

func (f failingProofs) Reauthentication(context.Context, auth.ProofID) (auth.SignedReauthenticationRecord, error) {
	if f.invalid {
		return auth.SignedReauthenticationRecord{}, auth.ErrInvalidProof
	}
	return auth.SignedReauthenticationRecord{}, errors.New("synthetic")
}

// Each non-committed native outcome with a valid receipt is reported with its
// own status and original command, never as success.
func TestUpdateReportsEveryNativeOutcomeWithItsCommand(t *testing.T) {
	for _, tc := range []struct {
		outcome identity.CommitOutcome
		status  int
		code    string
	}{
		{identity.CommitOutcomeUnknown, 503, "unknown"},
		{identity.CommitOutcomeNotCommitted, 503, "not_committed"},
		{identity.CommitOutcomeConflict, 409, "conflict"},
		{identity.CommitOutcomeInProgress, 409, "in_progress"},
	} {
		t.Run(tc.code, func(t *testing.T) {
			c, owner, _, _, cookie, csrf := updateFixture(t)
			out := updateObservation(t, identity.CommitOutcomeNotCommitted)
			out.Outcome, out.Receipt.Outcome = tc.outcome, tc.outcome
			if tc.outcome == identity.CommitOutcomeInProgress {
				out.Receipt.RetryAfter = time.Second
			}
			if err := out.Receipt.Validate(); err != nil {
				t.Fatal("invalid receipt fixture", err)
			}
			owner.result, owner.err = &out, errors.New("private-native-failure")
			h, err := NewUpdateHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, updateRequest(updateWire, cookie, csrf))
			if w.Code != tc.status || !strings.Contains(w.Body.String(), `"commitOutcome":"`+tc.code+`"`) || !strings.Contains(w.Body.String(), `"commandID":"`+string(out.CommandID)+`"`) || strings.Contains(w.Body.String(), "private-") {
				t.Fatal("a native outcome was not reported with its command", w.Code, w.Body.String())
			}
		})
	}
}

// Delete reports each non-committed native outcome with its own class and the
// original command, and never as success or as a generic outage.
func TestDeleteReportsEveryNativeOutcomeWithItsCommand(t *testing.T) {
	for _, tc := range []struct {
		outcome identity.CommitOutcome
		status  int
		code    string
	}{
		{identity.CommitOutcomeUnknown, 503, "unknown"},
		{identity.CommitOutcomeNotCommitted, 503, "not_committed"},
		{identity.CommitOutcomeConflict, 409, "conflict"},
		{identity.CommitOutcomeInProgress, 409, "in_progress"},
	} {
		t.Run(tc.code, func(t *testing.T) {
			c, owner, _, cookie, csrf := deletionFixture(t)
			u := updateObservation(t, identity.CommitOutcomeNotCommitted)
			receipt := u.Receipt
			receipt.Binding.OperationID, receipt.Binding.SchemaID = "identity.passkey.delete", "identity.passkey.delete.native-v1"
			receipt.Feature.Operation.OperationID, receipt.Feature.Operation.SchemaID = receipt.Binding.OperationID, receipt.Binding.SchemaID
			receipt.Outcome = tc.outcome
			if tc.outcome == identity.CommitOutcomeInProgress {
				receipt.RetryAfter = time.Second
			}
			if err := receipt.Validate(); err != nil {
				t.Fatal("invalid receipt fixture", err)
			}
			owner.out, owner.err = passkey.DeleteResult{CommandID: receipt.Binding.CommandID, Outcome: tc.outcome, Receipt: receipt}, errors.New("private-native-failure")
			h, err := NewDeleteHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, deletionRequest(deleteWire, cookie, csrf))
			body := w.Body.String()
			if w.Code != tc.status || !strings.Contains(body, `"commitOutcome":"`+tc.code+`"`) || !strings.Contains(body, `"commandID":"`+string(receipt.Binding.CommandID)+`"`) || strings.Contains(body, "private-") {
				t.Fatal("a native delete outcome was not reported with its command", w.Code, body)
			}
		})
	}
}
