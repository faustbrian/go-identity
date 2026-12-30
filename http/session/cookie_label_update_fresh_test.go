package sessionhttp_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

// protectedLabelExecutor commits every update with the successor session
// the command carries, and declares the CSRF-rebinding cookie update.
type protectedLabelExecutor struct{}

func (protectedLabelExecutor) CookieUpdateConfigured() bool { return true }
func (protectedLabelExecutor) ExecuteUpdate(_ context.Context, r session.UpdateCommandRequest) (session.UpdateExecution, error) {
	c, _ := r.Command()
	u, _ := c.Update()
	s, _ := u.Source.Bindings()
	return session.UpdateExecution{Receipt: identity.CommandResult{Binding: u.Binding, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "audit", Feature: &identity.FeatureReceipt{Operation: session.UpdateOperation(), BeforeVersion: s.Version, AfterVersion: s.Version + 1}}, Session: u.Successor, DeviceLabel: u.DeviceLabel}, nil
}
func (e protectedLabelExecutor) RecoverUpdate(ctx context.Context, r session.UpdateCommandRequest) (identity.CommandResult, error) {
	out, err := e.ExecuteUpdate(ctx, r)
	return out.Receipt, err
}

// freshLabelOwner runs the native cookie updater over the fixture's session,
// then lets a test edit the fresh result before the handler sees it.
type freshLabelOwner struct {
	sessions *session.SessionService
	update   *session.CookieSessionUpdater
	edit     func(*session.CookieUpdateResult)
	calls    int
}

func (o *freshLabelOwner) UpdateCookieLabel(ctx context.Context, in sessionhttp.CookieLabelUpdateRequest, admit func(context.Context, identity.UserID) error) (session.CookieUpdateResult, error) {
	o.calls++
	caller, err := o.sessions.Get(ctx, session.GetRequest{TenantID: in.TenantID, Credential: in.Credential})
	if err != nil {
		return session.CookieUpdateResult{}, err
	}
	spec, err := caller.Session.Bindings()
	if err != nil {
		return session.CookieUpdateResult{}, err
	}
	if err := admit(ctx, spec.UserID); err != nil {
		return session.CookieUpdateResult{}, err
	}
	command, err := identity.NewCommandID()
	if err != nil {
		return session.CookieUpdateResult{}, err
	}
	prepared, err := o.update.Prepare(caller, session.UpdatePreparation{CommandID: command, CorrelationID: string(command), SessionID: in.SessionID, ExpectedVersion: in.ExpectedVersion, DeviceLabel: in.DeviceLabel}, in.Proof)
	if err != nil {
		return session.CookieUpdateResult{}, err
	}
	out, err := o.update.Update(ctx, prepared)
	if o.edit != nil {
		o.edit(&out)
	}
	return out, err
}

// freshLabelConfig binds a current synchronizer to the fixture's session
// and selects the native cookie updater as the label owner.
func freshLabelConfig(t *testing.T) (*fixture, *freshLabelOwner, sessionhttp.CookieLabelUpdateConfig, string) {
	t.Helper()
	f, _, c, _ := m38LabelConfig(t)
	keys := make([]session.CSRFKey, 2)
	for i, m := range []string{"a", "b"} {
		var err error
		if keys[i], err = session.NewCSRFKey(uint32(i+1), []byte(strings.Repeat(m, 32))); err != nil {
			t.Fatal(err)
		}
	}
	proof, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	source, err := f.observation.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	state, err := proof.Digest(keys[0], session.CSRFBinding{TenantID: source.TenantID, SessionID: source.SessionID, SessionVersion: source.Version})
	if err != nil {
		t.Fatal(err)
	}
	if f.observation.Session, err = session.NewSessionWithCSRF(source, state); err != nil {
		t.Fatal(err)
	}
	sessions := f.config.Sessions
	base, err := session.NewSessionUpdater(sessions, protectedLabelExecutor{}, session.UpdateConfig{PolicyID: "session-policy", PolicyVersion: 1, MaximumDuration: c.MaximumDuration})
	if err != nil {
		t.Fatal(err)
	}
	update, err := session.NewCookieSessionUpdater(base, keys[1], keys)
	if err != nil {
		t.Fatal(err)
	}
	owner := &freshLabelOwner{sessions: sessions, update: update}
	c.Native = owner
	wire, err := proof.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	return f, owner, c, wire
}

func TestCookieLabelUpdateDeliversAFreshCommit(t *testing.T) {
	f, owner, c, proof := freshLabelConfig(t)
	h := m38LabelHandler(t, c)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, m38LabelRequest(f, proof, `{"sessionID":"session-a","expectedVersion":1,"deviceLabel":"Work laptop"}`))
	successor := w.Header().Get("X-CSRF-Token")
	if _, err := session.ParseCSRFToken(successor); err != nil || successor == proof || len(w.Header().Values("Set-Cookie")) != 0 || w.Header().Get("Cache-Control") != "no-store" ||
		strings.Contains(w.Body.String(), f.wire) || strings.Contains(w.Body.String(), proof) || strings.Contains(w.Body.String(), successor) {
		t.Fatalf("the fresh synchronizer was not delivered alone in its header: status=%d header=%v", w.Code, w.Header())
	}
	var out map[string]any
	if w.Code != http.StatusOK || owner.calls != 1 || json.Unmarshal(w.Body.Bytes(), &out) != nil || out["commitOutcome"] != "committed" || out["error"] != nil {
		t.Fatalf("a fresh commit was not delivered: status=%d body=%s", w.Code, w.Body)
	}
	session, _ := out["session"].(map[string]any)
	device, _ := out["device"].(map[string]any)
	if session["id"] != "session-a" || session["version"] != float64(2) || device["label"] != "Work laptop" || device["current"] != true {
		t.Fatalf("the fresh commit projected the wrong session or device: %s", w.Body)
	}
}

// A result carrying a fresh synchronizer must be a fresh committed result:
// a replayed copy, a non-delivering outcome or an unknown outcome carrying
// one is refused rather than answered.
func TestCookieLabelUpdateRefusesAProofOnAnyOtherOutcome(t *testing.T) {
	for name, edit := range map[string]func(*session.CookieUpdateResult){
		"replayed":     func(r *session.CookieUpdateResult) { r.Replayed = true },
		"conflict":     func(r *session.CookieUpdateResult) { r.CommitOutcome = identity.CommitOutcomeConflict },
		"undefined":    func(r *session.CookieUpdateResult) { r.CommitOutcome = identity.CommitOutcome(250) },
		"wrong device": func(r *session.CookieUpdateResult) { r.Device.Label = "another label" },
	} {
		t.Run(name, func(t *testing.T) {
			f, owner, c, proof := freshLabelConfig(t)
			owner.edit = edit
			h := m38LabelHandler(t, c)
			w := m38LabelServe(t, f, proof, h, m38LabelRequest(f, proof, `{"sessionID":"session-a","expectedVersion":1,"deviceLabel":"Work laptop"}`))
			var out map[string]any
			if w.Code != http.StatusServiceUnavailable || owner.calls != 1 || json.Unmarshal(w.Body.Bytes(), &out) != nil || out["error"] != "unavailable" || out["session"] != nil || out["device"] != nil {
				t.Fatalf("status=%d body=%s", w.Code, w.Body)
			}
		})
	}
}
