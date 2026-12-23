package mfahttp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/session"
)

// The delegate double is only the native durable executor seam. These tests
// prove HTTP projection, not approval capture or the reset itself.
type adminMFAResetOwner struct {
	calls    int
	keys     [][32]byte
	last     mfa.AdminMFAResetIntent
	approval mfa.AdminMFAResetApprovalReference
	channel  AdminMFAResetChannel
	csrf     session.CSRFToken
	result   mfa.AdminMFAResetResult
	err      error
	during   func()
}

func (o *adminMFAResetOwner) Reset(ctx context.Context, _ session.GetRequest, csrf session.CSRFToken, key identity.IdempotencyKey, intent mfa.AdminMFAResetIntent, approval mfa.AdminMFAResetApprovalReference, channel AdminMFAResetChannel) (mfa.AdminMFAResetResult, error) {
	if _, ok := ctx.Deadline(); !ok || intent.Validate() != nil {
		panic("invalid native reset delegation")
	}
	digest, err := key.Digest([32]byte{1})
	if err != nil {
		panic("missing original request key")
	}
	o.keys = append(o.keys, digest)
	o.calls++
	o.last, o.approval, o.channel, o.csrf = intent, approval, channel, csrf
	if o.during != nil {
		o.during()
	}
	return o.result, o.err
}

type adminMFAResetRate struct {
	calls int
	retry time.Duration
	err   error
}

func (*adminMFAResetRate) Configured() bool { return true }
func (r *adminMFAResetRate) AdmitMFAReset(context.Context, identityhttp.NetworkFacts, identity.UserID) (time.Duration, error) {
	r.calls++
	return r.retry, r.err
}

const adminMFAResetBody = `{"approvalReference":"AAAAAAAAAAAAAAAAAAAAAw","targetSubjectID":"target","approverID":"approver","target":"all","expectedAuthorityVersion":5,"reason":"independently approved account recovery","identifierKind":"email","identifierID":"email-original","identifierVersion":3,"verificationVersion":4,"userAuthorityVersion":6,"identifierAuthorityVersion":7,"credentialAuthorityVersion":8}`

func adminMFAResetFixture(t *testing.T) (AdminMFAResetConfig, *adminMFAResetOwner, *adminMFAResetRate, func(string) *http.Request) {
	t.Helper()
	c, owner, rate, request, _, _ := adminMFAResetFixtureWithSession(t)
	return c, owner, rate, request
}

func adminMFAResetFixtureWithSession(t *testing.T) (AdminMFAResetConfig, *adminMFAResetOwner, *adminMFAResetRate, func(string) *http.Request, *enableReader, *enableClock) {
	t.Helper()
	c, _, reader, clock, base := uriFixture(t)
	owner := &adminMFAResetOwner{result: mfa.AdminMFAResetResult{CommandID: "AAAAAAAAAAAAAAAAAAAAAg", Outcome: identity.CommitOutcomeCommitted, AuthorityVersion: 6}}
	rate := &adminMFAResetRate{}
	request := func(body string) *http.Request {
		r := base.Clone(base.Context())
		r.URL.Path = adminMFAResetPath
		r.RequestURI = r.URL.RequestURI()
		r.Body, r.ContentLength = ioBody(body), int64(len(body))
		r.Header.Set("Idempotency-Key", "original-reset")
		return r
	}
	return AdminMFAResetConfig{Network: c.Network, Sessions: c.Sessions, Native: owner, Rate: rate, Cookie: c.Cookie, TrustedOrigins: c.TrustedOrigins, Now: c.Now, MaximumDuration: c.MaximumDuration}, owner, rate, request, reader, clock
}

func TestAdminMFAResetHTTPConservesNativeScopeAndRetryIdentity(t *testing.T) {
	c, owner, quota, request := adminMFAResetFixture(t)
	h, err := NewAdminMFAResetHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, request(adminMFAResetBody))
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"reset":true`) || !strings.Contains(w.Body.String(), `"commandID":"AAAAAAAAAAAAAAAAAAAAAg"`) || !strings.Contains(w.Body.String(), `"authorityVersion":6`) {
			t.Fatal("committed reset lost", w.Code, w.Body.String())
		}
		if w.Header().Get("Cache-Control") != "no-store" || strings.Contains(w.Body.String(), "independently approved") || strings.Contains(w.Body.String(), "approvalReference") {
			t.Fatal("sensitive response escaped")
		}
	}
	spec := owner.last.Spec()
	if owner.calls != 2 || quota.calls != 2 || owner.keys[0] != owner.keys[1] || spec.TenantID != "tenant-a" || spec.AdministratorID != "user-a" || spec.Target != mfa.AllFactors || spec.ExpectedAuthorityVersion != 5 || owner.approval.ID() != "AAAAAAAAAAAAAAAAAAAAAw" || owner.csrf == (session.CSRFToken{}) {
		t.Fatal("original native inputs changed", spec)
	}
	if owner.channel != (AdminMFAResetChannel{IdentifierID: "email-original", Kind: identity.IdentifierEmail, IdentifierVersion: 3, VerificationVersion: 4, UserAuthorityVersion: 6, IdentifierAuthorityVersion: 7, CredentialAuthorityVersion: 8}) {
		t.Fatal("recovery channel changed", owner.channel)
	}
}

func TestAdminMFAResetHTTPMapsNativeOutcomes(t *testing.T) {
	command := identity.CommandID("AAAAAAAAAAAAAAAAAAAAAg")
	for name, c := range map[string]struct {
		err     error
		result  mfa.AdminMFAResetResult
		status  int
		code    string
		outcome string
		command bool
		retry   string
	}{
		"denied":                  {err: identity.ForbiddenError{}, status: 403, code: "denied", outcome: "none"},
		"proof denied":            {err: identity.ProofDeniedError{}, status: 403, code: "denied", outcome: "none"},
		"replayed denial":         {err: identity.ForbiddenError{}, result: mfa.AdminMFAResetResult{CommandID: command, Outcome: identity.CommitOutcomeNotCommitted}, status: 403, code: "denied", outcome: "none"},
		"conflict":                {err: identity.ConflictError{CommandID: command}, status: 409, code: "conflict", outcome: "conflict", command: true},
		"conflict result":         {result: mfa.AdminMFAResetResult{CommandID: command, Outcome: identity.CommitOutcomeConflict}, status: 409, code: "conflict", outcome: "conflict", command: true},
		"native invalid input":    {err: identity.InvalidInputError{Field: "channel"}, status: 400, code: "invalid_request", outcome: "none"},
		"unknown commit":          {err: identity.UnknownCommitError{CommandID: command}, status: 202, code: "unknown", outcome: "unknown", command: true},
		"unknown result":          {result: mfa.AdminMFAResetResult{CommandID: command, Outcome: identity.CommitOutcomeUnknown}, status: 202, code: "unknown", outcome: "unknown", command: true},
		"invalid result":          {result: mfa.AdminMFAResetResult{CommandID: command, Outcome: identity.CommitOutcomeCommitted}, status: 202, code: "unknown", outcome: "unknown"},
		"unclassified error":      {err: identity.UnavailableError{}, status: 202, code: "unknown", outcome: "unknown"},
		"journaled outage":        {err: identity.UnavailableError{}, result: mfa.AdminMFAResetResult{CommandID: command, Outcome: identity.CommitOutcomeNotCommitted}, status: 503, code: "not_committed", outcome: "not_committed", command: true},
		"journaled cancellation":  {err: identity.CancelledError{}, result: mfa.AdminMFAResetResult{CommandID: command, Outcome: identity.CommitOutcomeNotCommitted}, status: 503, code: "not_committed", outcome: "not_committed", command: true},
		"journaled deadline":      {err: identity.DeadlineExceededError{}, result: mfa.AdminMFAResetResult{CommandID: command, Outcome: identity.CommitOutcomeNotCommitted}, status: 503, code: "not_committed", outcome: "not_committed", command: true},
		"in progress":             {err: identity.InProgressError{CommandID: command, RetryAfter: 2 * time.Second}, status: 202, code: "in_progress", outcome: "in_progress", command: true, retry: "2"},
		"in progress result":      {result: mfa.AdminMFAResetResult{CommandID: command, Outcome: identity.CommitOutcomeInProgress}, status: 202, code: "in_progress", outcome: "in_progress", command: true},
		"classless not committed": {result: mfa.AdminMFAResetResult{CommandID: command, Outcome: identity.CommitOutcomeNotCommitted}, status: 503, code: "not_committed", outcome: "not_committed", command: true},
	} {
		t.Run(name, func(t *testing.T) {
			config, owner, _, request := adminMFAResetFixture(t)
			owner.result, owner.err = c.result, c.err
			h, err := NewAdminMFAResetHandler(config)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, request(adminMFAResetBody))
			var out map[string]any
			if w.Code != c.status || json.Unmarshal(w.Body.Bytes(), &out) != nil || out["error"] != c.code || out["commitOutcome"] != c.outcome || w.Header().Get("Retry-After") != c.retry {
				t.Fatal("native outcome mapped wrongly", w.Code, w.Body.String(), w.Header().Get("Retry-After"))
			}
			if _, has := out["commandID"]; has != c.command || c.command && out["commandID"] != string(command) {
				t.Fatal("original command correlation mapped wrongly", out)
			}
		})
	}
}

func TestAdminMFAResetHTTPAnswersACommitWhateverHappensAfterTheCall(t *testing.T) {
	config, owner, _, request, _, clock := adminMFAResetFixtureWithSession(t)
	// The session expires while the native reset commits.
	owner.during = func() { clock.now = clock.now.Add(time.Hour) }
	h, err := NewAdminMFAResetHandler(config)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, request(adminMFAResetBody))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"reset":true`) {
		t.Fatal("committed reset reported as failed after the call", w.Code, w.Body.String())
	}
}

func TestAdminMFAResetHTTPRefusesAMissingSessionBeforeTheNativeOwner(t *testing.T) {
	config, owner, quota, request, reader, _ := adminMFAResetFixtureWithSession(t)
	reader.observation = session.SessionObservation{}
	h, err := NewAdminMFAResetHandler(config)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, request(adminMFAResetBody))
	if w.Code != http.StatusUnauthorized || owner.calls != 0 || quota.calls != 0 || !strings.Contains(w.Body.String(), `"error":"denied"`) {
		t.Fatal("unauthenticated reset was not refused before the native owner", w.Code, owner.calls, quota.calls, w.Body.String())
	}
}

func TestAdminMFAResetHTTPSelectsOneFactor(t *testing.T) {
	config, owner, _, request := adminMFAResetFixture(t)
	h, err := NewAdminMFAResetHandler(config)
	if err != nil {
		t.Fatal(err)
	}
	one := strings.Replace(adminMFAResetBody, `"target":"all"`, `"target":"one","factorID":"AAAAAAAAAAAAAAAAAAAABA"`, 1)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, request(one))
	if spec := owner.last.Spec(); w.Code != http.StatusOK || spec.Target != mfa.OneFactor || spec.FactorID != "AAAAAAAAAAAAAAAAAAAABA" {
		t.Fatal("one-factor reset lost its selection", w.Code, spec.Target)
	}
}

func TestAdminMFAResetHTTPRefusesBeforeTheNativeOwner(t *testing.T) {
	one := strings.Replace(adminMFAResetBody, `"target":"all"`, `"target":"one","factorID":"AAAAAAAAAAAAAAAAAAAABA"`, 1)
	for name, mutate := range map[string]func(*http.Request, *adminMFAResetRate) (string, int){
		"missing key": func(r *http.Request, _ *adminMFAResetRate) (string, int) {
			r.Header.Del("Idempotency-Key")
			return adminMFAResetBody, 400
		},
		"foreign origin": func(r *http.Request, _ *adminMFAResetRate) (string, int) {
			r.Header.Set("Origin", "https://foreign.example")
			return adminMFAResetBody, 403
		},
		"missing csrf": func(r *http.Request, _ *adminMFAResetRate) (string, int) {
			r.Header.Del("X-CSRF-Token")
			return adminMFAResetBody, 403
		},
		"one without factor": func(*http.Request, *adminMFAResetRate) (string, int) {
			return strings.Replace(adminMFAResetBody, `"target":"all"`, `"target":"one"`, 1), 400
		},
		"all with factor": func(*http.Request, *adminMFAResetRate) (string, int) {
			return strings.Replace(one, `"target":"one"`, `"target":"all"`, 1), 400
		},
		"unknown field": func(*http.Request, *adminMFAResetRate) (string, int) {
			return strings.Replace(adminMFAResetBody, `"reason"`, `"administratorID":"other","reason"`, 1), 400
		},
		"rate limited": func(_ *http.Request, q *adminMFAResetRate) (string, int) {
			q.retry, q.err = 3*time.Second, identityhttp.ErrRateLimited
			return adminMFAResetBody, 429
		},
	} {
		t.Run(name, func(t *testing.T) {
			config, owner, quota, request := adminMFAResetFixture(t)
			h, err := NewAdminMFAResetHandler(config)
			if err != nil {
				t.Fatal(err)
			}
			r := request(adminMFAResetBody)
			body, want := mutate(r, quota)
			r.Body, r.ContentLength = ioBody(body), int64(len(body))
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != want || owner.calls != 0 {
				t.Fatal("request reached the native owner or mapped wrongly", w.Code, owner.calls, w.Body.String())
			}
			if name == "rate limited" && w.Header().Get("Retry-After") != "3" {
				t.Fatal("rate limit lost its wait")
			}
		})
	}
}

func TestAdminMFAResetHTTPSelectsOnlyItsClosedLeaf(t *testing.T) {
	if h, err := NewAdminMFAResetHandler(AdminMFAResetConfig{}); err == nil || h != nil {
		t.Fatal("unconfigured reset exposed")
	}
	c, _, _, _ := adminMFAResetFixture(t)
	feature, err := NewAdminMFAResetFeature(c)
	if err != nil {
		t.Fatal(err)
	}
	ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil || len(ops) != 1 {
		t.Fatal("selected leaf required unrelated operations", err)
	}
	if _, _, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: c.Network, HandlerTimeout: time.Second, Document: identityhttp.DocumentConfig{Title: "Admin reset", Version: "1"}}, ops, nil); err != nil {
		t.Fatal("selected wire incompatible with canonical transport", err)
	}
}
