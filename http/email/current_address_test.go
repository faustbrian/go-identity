package emailhttp_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	emailhttp "github.com/faustbrian/go-identity/http/email"
)

// Transport-only double: native proof, token, SQL and keyed custody are proved
// by the reference PostgreSQL/HTTPS journey, not by this fixture.
type currentAddressOwner struct {
	*requestOwner
	requests      []emailhttp.CurrentAddressChangeRequest
	confirmations []emailhttp.CurrentAddressChangeConfirmation
	err           error
	// receipt, when set, replaces the committed receipt of either stage.
	receipt func(emailhttp.CurrentAddressChangeResult) emailhttp.CurrentAddressChangeResult
}

func (s *currentAddressOwner) CurrentAddressChangeRequest(_ context.Context, r emailhttp.CurrentAddressChangeRequest) (emailhttp.CurrentAddressChangeResult, error) {
	s.requests = append(s.requests, r)
	id, _ := identity.NewCommandID()
	return s.edit(emailhttp.CurrentAddressChangeResult{CommandID: id, Outcome: identity.CommitOutcomeCommitted, CandidateID: "AAAAAAAAAAAAAAAAAAAAAg"}), s.err
}
func (s *currentAddressOwner) edit(r emailhttp.CurrentAddressChangeResult) emailhttp.CurrentAddressChangeResult {
	if s.receipt != nil {
		return s.receipt(r)
	}
	return r
}
func (s *currentAddressOwner) CurrentAddressChangeConfirm(_ context.Context, r emailhttp.CurrentAddressChangeConfirmation) (emailhttp.CurrentAddressChangeResult, error) {
	s.confirmations = append(s.confirmations, r)
	id, _ := identity.NewCommandID()
	return s.edit(emailhttp.CurrentAddressChangeResult{CommandID: id, Outcome: identity.CommitOutcomeCommitted}), s.err
}

func currentAddressFixture(t *testing.T, body string) (emailhttp.CurrentAddressRequestConfig, *currentAddressOwner, *http.Request) {
	t.Helper()
	base, owner, r := emailRequestFixture(t, true)
	selected := &currentAddressOwner{requestOwner: owner}
	c := emailhttp.CurrentAddressRequestConfig{Network: base.Network, Proofs: owner, Service: selected, SecretRate: base.SecretRate, Cookie: base.Cookie, Origin: base.Origin, PolicyRevision: base.PolicyRevision, MaximumDuration: base.MaximumDuration}
	if body != "" {
		r.Body = io.NopCloser(strings.NewReader(body))
		r.ContentLength = int64(len(body))
	}
	return c, selected, r
}

func serveCurrentAddress(t *testing.T, c emailhttp.CurrentAddressRequestConfig, r *http.Request) (int, emailhttp.RequestResponse) {
	t.Helper()
	h, err := emailhttp.NewCurrentAddressChangeRequestHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var out emailhttp.RequestResponse
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal("closed response", w.Body.String())
	}
	if len(w.Result().Cookies()) != 0 || w.Header().Get("Location") != "" {
		t.Fatal("current-address transport issued browser authority")
	}
	return w.Code, out
}

func currentAddressToken(t *testing.T) string {
	t.Helper()
	now := time.Unix(1800000000, 0).UTC()
	signer, err := capability.NewHMACSHA256Signer("synthetic", []byte(strings.Repeat("x", 32)))
	if err != nil {
		t.Fatal(err)
	}
	token, err := capability.Issue(t.Context(), capability.Payload{Version: 1, Issuer: "https://tenant.example", Audiences: []string{"current"}, Subject: "original-user", Resource: "original-address", Operation: "identity.email.change-request", IssuedAt: now, NotBefore: now, ExpiresAt: now.Add(time.Hour), ID: "original-old-grant", Tenant: "tenant-a", MaxUses: 1}, signer, capability.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func TestCurrentAddressHTTPStartAndContinue(t *testing.T) {
	c, owner, r := currentAddressFixture(t, "")
	status, out := serveCurrentAddress(t, c, r)
	if status != 202 || !out.Queued || out.ProofRequired != "current_address" || out.CandidateID != "AAAAAAAAAAAAAAAAAAAAAg" || out.DeliveryState != "queued" || len(owner.requests) != 1 || len(owner.confirmations) != 0 {
		t.Fatal("start did not return the old-address requirement", status, out)
	}
	start := owner.requests[0]
	if start.NewAddress != "Requested@example.test" || start.Callback.String() != "https://tenant.example/finish" || start.Caller.Request.Subject.ID != "original-user" || start.Caller.Request.Action != "identity.email.change-request" || start.Primary.Proof.Proof.ID != "AAAAAAAAAAAAAAAAAAAAAQ" {
		t.Fatal("start changed original intent")
	}
	c, owner, r = currentAddressFixture(t, `{"proofID":"AAAAAAAAAAAAAAAAAAAAAQ","token":"`+currentAddressToken(t)+`","candidateID":"AAAAAAAAAAAAAAAAAAAAAg"}`)
	status, out = serveCurrentAddress(t, c, r)
	if status != 202 || out.ProofRequired != "new_address" || out.CandidateID != "" || len(owner.confirmations) != 1 || len(owner.requests) != 0 || owner.confirmations[0].CandidateID != "AAAAAAAAAAAAAAAAAAAAAg" {
		t.Fatal("continuation did not queue new-address possession", status, out)
	}
}

func TestCurrentAddressHTTPDenials(t *testing.T) {
	for name, tc := range map[string]struct {
		body   string
		mutate func(*http.Request)
		err    error
		want   int
	}{
		"mixed-fields":      {body: `{"proofID":"AAAAAAAAAAAAAAAAAAAAAQ","token":"x","candidateID":"AAAAAAAAAAAAAAAAAAAAAg","newAddress":"a@example.test"}`, want: 400},
		"missing-candidate": {body: `{"proofID":"AAAAAAAAAAAAAAAAAAAAAQ","token":"x"}`, want: 400},
		"bad-token":         {body: `{"proofID":"AAAAAAAAAAAAAAAAAAAAAQ","token":"not-a-proof","candidateID":"AAAAAAAAAAAAAAAAAAAAAg"}`, want: 400},
		"bad-candidate":     {body: `{"proofID":"AAAAAAAAAAAAAAAAAAAAAQ","token":"x","candidateID":"bad candidate"}`, want: 400},
		"origin":            {mutate: func(r *http.Request) { r.Header.Set("Origin", "https://foreign.example") }, want: 403},
		"csrf":              {mutate: func(r *http.Request) { r.Header.Del("X-CSRF-Token") }, want: 403},
		"key":               {mutate: func(r *http.Request) { r.Header.Del("Idempotency-Key") }, want: 400},
		"owner-denied":      {err: identity.ForbiddenError{}, want: 403},
		"owner-conflict":    {err: identity.ConflictError{}, want: 409},
	} {
		t.Run(name, func(t *testing.T) {
			c, owner, r := currentAddressFixture(t, tc.body)
			owner.err = tc.err
			if tc.mutate != nil {
				tc.mutate(r)
			}
			status, out := serveCurrentAddress(t, c, r)
			if status != tc.want || out.Queued || out.ProofRequired != "" || out.CandidateID != "" {
				t.Fatal("denial leaked progress", status, out)
			}
			if tc.err == nil && len(owner.requests)+len(owner.confirmations) != 0 {
				t.Fatal("transport denial reached the native owner")
			}
		})
	}
}

func TestCurrentAddressHTTPSelection(t *testing.T) {
	c, _, _ := currentAddressFixture(t, "")
	if _, err := emailhttp.NewCurrentAddressChangeRequestHandler(emailhttp.CurrentAddressRequestConfig{}); err == nil {
		t.Fatal("absent owners selected current-address route")
	}
	base, _, _ := emailRequestFixture(t, true)
	if _, err := emailhttp.NewFeature(emailhttp.FeatureConfig{ChangeRequest: &base, CurrentAddressChangeRequest: &c}); err == nil {
		t.Fatal("both change-request profiles selected one route")
	}
	feature, err := emailhttp.NewFeature(emailhttp.FeatureConfig{CurrentAddressChangeRequest: &c})
	if err != nil {
		t.Fatal(err)
	}
	h, doc, err := identityhttp.NewDocumentedHandler(t.Context(), identityhttp.DocumentConfig{Title: "Email", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil || h == nil || !strings.Contains(string(doc.JSON()), "proofRequired") || !strings.Contains(string(doc.JSON()), "/v1/email/change-request") {
		t.Fatal("selected current-address route/wire absent", err)
	}
}

// A malformed owner receipt cannot be tied to the request: the browser is
// told neither its claimed outcome nor its command, only an unknown outage.
// A well-formed in-progress receipt still reports its own outcome.
func TestCurrentAddressHTTPMalformedReceiptIsUnknown(t *testing.T) {
	continuation := `{"proofID":"AAAAAAAAAAAAAAAAAAAAAQ","token":"` + currentAddressToken(t) + `","candidateID":"AAAAAAAAAAAAAAAAAAAAAg"}`
	for name, tc := range map[string]struct {
		body string
		edit func(*emailhttp.CurrentAddressChangeResult)
	}{
		"committed without command":   {edit: func(r *emailhttp.CurrentAddressChangeResult) { r.CommandID = "" }},
		"unparseable command":         {edit: func(r *emailhttp.CurrentAddressChangeResult) { r.CommandID = "not a command" }},
		"committed without candidate": {edit: func(r *emailhttp.CurrentAddressChangeResult) { r.CandidateID = "" }},
		"unknown outcome value":       {edit: func(r *emailhttp.CurrentAddressChangeResult) { r.Outcome = identity.CommitOutcome(99) }},
		"retry after a commit":        {edit: func(r *emailhttp.CurrentAddressChangeResult) { r.RetryAfter = time.Second }},
		"unbounded in-progress retry": {edit: func(r *emailhttp.CurrentAddressChangeResult) {
			r.Outcome, r.RetryAfter = identity.CommitOutcomeInProgress, 2*time.Minute
		}},
		"negative in-progress retry": {edit: func(r *emailhttp.CurrentAddressChangeResult) {
			r.Outcome, r.RetryAfter = identity.CommitOutcomeInProgress, -time.Second
		}},
		"continuation without command":    {body: continuation, edit: func(r *emailhttp.CurrentAddressChangeResult) { r.CommandID = "" }},
		"continuation with a bad command": {body: continuation, edit: func(r *emailhttp.CurrentAddressChangeResult) { r.CommandID = "not a command" }},
	} {
		t.Run(name, func(t *testing.T) {
			c, owner, r := currentAddressFixture(t, tc.body)
			owner.receipt = func(r emailhttp.CurrentAddressChangeResult) emailhttp.CurrentAddressChangeResult {
				tc.edit(&r)
				return r
			}
			status, out := serveCurrentAddress(t, c, r)
			if status != 503 || out != (emailhttp.RequestResponse{CommitOutcome: "unknown", Error: "unavailable"}) || len(owner.requests)+len(owner.confirmations) != 1 {
				t.Fatalf("malformed receipt reached the browser: %d %+v", status, out)
			}
		})
	}
	c, owner, r := currentAddressFixture(t, "")
	var command identity.CommandID
	owner.receipt = func(r emailhttp.CurrentAddressChangeResult) emailhttp.CurrentAddressChangeResult {
		command = r.CommandID
		return emailhttp.CurrentAddressChangeResult{CommandID: r.CommandID, Outcome: identity.CommitOutcomeInProgress, RetryAfter: time.Second}
	}
	status, out := serveCurrentAddress(t, c, r)
	if status != 409 || out != (emailhttp.RequestResponse{CommandID: command, CommitOutcome: "in_progress", Error: "in_progress"}) || command == "" {
		t.Fatalf("well-formed in-progress receipt = %d %+v", status, out)
	}
}
