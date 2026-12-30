package passwordhttp_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	"github.com/faustbrian/go-identity/session"
)

// An owner result that fails projection may still stand for a committed
// command, so each handler answers exactly "unknown" with no owner-supplied
// command or recovery: a malformed outcome and CommitOutcomeInvalid naming a
// command are both failed projections.
var unknownOutcomeRows = []struct {
	name    string
	outcome identity.CommitOutcome
}{
	{"out-of-range-outcome", identity.CommitOutcome(250)},
	{"invalid-with-command", identity.CommitOutcomeInvalid},
}

func requireBareUnknown(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if w.Code != http.StatusServiceUnavailable || out["commitOutcome"] != "unknown" || out["error"] != "unavailable" || out["commandID"] != nil || out["recovery"] != nil {
		t.Fatal("a possibly committed owner result answered other than a bare unknown", w.Code, out)
	}
}

func TestVerificationFailedProjectionAnswersUnknown(t *testing.T) {
	for _, row := range unknownOutcomeRows {
		t.Run(row.name, func(t *testing.T) {
			f, c, work := newVerification(t)
			work.result.Outcome = row.outcome
			requireBareUnknown(t, serveVerification(t, c, verificationRequest(f)))
		})
	}
}

func TestChangeFailedProjectionAnswersUnknown(t *testing.T) {
	for _, row := range unknownOutcomeRows {
		t.Run(row.name, func(t *testing.T) {
			f := newChange(t, session.CredentialBearer)
			f.work.result.Outcome = row.outcome
			requireBareUnknown(t, serveChange(t, f, changeRequest(f)))
		})
	}
}

func TestFirstPasswordFailedProjectionAnswersUnknown(t *testing.T) {
	for _, row := range unknownOutcomeRows {
		t.Run(row.name, func(t *testing.T) {
			f, c, owner := newFirstPassword(t)
			owner.result.Outcome = row.outcome
			requireBareUnknown(t, serveFirstPassword(t, c, firstPasswordRequest(f)))
		})
	}
}

func TestAdminPasswordSetFailedProjectionAnswersUnknown(t *testing.T) {
	const body = `{"userID":"AAAAAAAAAAAAAAAAAAAAAQ","newPassword":" replacement password ","forceChange":false,"sessionDisposition":"revoke-all","reason":"helpdesk reset"}`
	for _, row := range unknownOutcomeRows {
		t.Run(row.name, func(t *testing.T) {
			f := newChangeActive(t, session.CredentialCookie, time.Minute)
			owner := &expiringAdminPasswordSet{}
			owner.result.CommandID, owner.result.Outcome = changeCommandID, row.outcome
			c := passwordhttp.AdminPasswordSetConfig{Network: f.config.Network, Sessions: f.config.Sessions, Service: owner, Rate: &unusedAdminPasswordRate{}, Cookie: f.config.Cookie, TrustedOrigins: f.config.TrustedOrigins, PolicyRevision: 1, Now: f.clock.Now, MaximumDuration: time.Second}
			h, err := passwordhttp.NewAdminPasswordSetHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			r := changeRequest(f)
			r.URL.Path = "/v1/admin/user-password-set"
			r.Body, r.ContentLength = httpBody(body), int64(len(body))
			r.RequestURI = r.URL.RequestURI()
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if owner.calls != 1 {
				t.Fatal("admin set owner did not run once", owner.calls)
			}
			requireBareUnknown(t, w)
		})
	}
}
