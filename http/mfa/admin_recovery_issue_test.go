package mfahttp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/session"
)

// The delegate double is only the native durable executor seam. These tests
// prove HTTP projection, not approval capture, persistence or delivery.
type adminRecoveryIssueOwner struct {
	calls    int
	keys     [][32]byte
	last     mfa.AdminMFARecoveryIssueIntent
	approval mfa.AdminMFARecoveryIssueApprovalReference
	request  session.GetRequest
	csrf     session.CSRFToken
	network  string
	result   identity.CommandResult
	err      error
	during   func()
}

func (o *adminRecoveryIssueOwner) Issue(ctx context.Context, req session.GetRequest, csrf session.CSRFToken, key identity.IdempotencyKey, intent mfa.AdminMFARecoveryIssueIntent, approval mfa.AdminMFARecoveryIssueApprovalReference, network string) (identity.CommandResult, error) {
	if _, ok := ctx.Deadline(); !ok || intent.Validate() != nil || approval.Validate() != nil {
		panic("invalid native issue delegation")
	}
	digest, err := key.Digest([32]byte{1})
	if err != nil {
		panic("missing original request key")
	}
	o.keys = append(o.keys, digest)
	o.calls++
	o.last, o.approval, o.request, o.csrf, o.network = intent, approval, req, csrf, network
	if o.during != nil {
		o.during()
	}
	return o.result, o.err
}

type adminRecoveryIssueRate struct {
	calls int
	retry time.Duration
	err   error
}

func (*adminRecoveryIssueRate) Configured() bool { return true }
func (r *adminRecoveryIssueRate) AdmitMFARecoveryIssue(context.Context, identityhttp.NetworkFacts, identity.UserID) (time.Duration, error) {
	r.calls++
	return r.retry, r.err
}

func adminRecoveryIssueFixture(t *testing.T) (AdminMFARecoveryIssueConfig, *adminRecoveryIssueOwner, *adminRecoveryIssueRate, *http.Request, string) {
	t.Helper()
	c, _, _, _, request := uriFixture(t)
	client := "AAAAAAAAAAAAAAAAAAAAAQ"
	native := identity.CommandID("AAAAAAAAAAAAAAAAAAAAAg")
	body := `{"commandID":"` + client + `","approvalReference":"mfa-recovery-issue-approval.v1.AAAAAAAAAAAAAAAAAAAAAw","targetSubjectID":"target","approverID":"approver","reason":"approved account recovery","resetCommandID":"AAAAAAAAAAAAAAAAAAAABA","resetFactorAuthorityVersion":2,"resetCascadeID":"AAAAAAAAAAAAAAAAAAAABQ","resetCascadeGeneration":1,"identifierKind":"email","identifierID":"email-original","identifierVersion":3,"verificationVersion":4}`
	request.URL.Path = "/v1/admin/mfa-recovery-issue"
	request.RequestURI = request.URL.RequestURI()
	request.Body, request.ContentLength = ioBody(body), int64(len(body))
	binding := identity.CommandBinding{CommandID: native, TenantID: "tenant-a", UserID: "target", ActorID: "user-a", ActorKind: authorization.SubjectUser, OperationID: "identity.admin.mfa-recovery-issue", SchemaID: "mfa-admin-recovery-issue", SchemaVersion: 1, PolicyID: "recovery", PolicyVersion: 1, CorrelationID: string(native), RecordID: "target"}
	op := identity.FeatureOperation{Owner: "identity/mfa", OperationID: binding.OperationID, SchemaID: binding.SchemaID, SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired, VersionPolicy: identity.FeatureVersionSequentialOrUnchanged}
	owner := &adminRecoveryIssueOwner{result: identity.CommandResult{Binding: binding, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "issue-audit", Feature: &identity.FeatureReceipt{Operation: op, BeforeVersion: 2, AfterVersion: 2}}}
	rate := &adminRecoveryIssueRate{}
	return AdminMFARecoveryIssueConfig{Network: c.Network, Sessions: c.Sessions, Native: owner, Rate: rate, Cookie: c.Cookie, TrustedOrigins: c.TrustedOrigins, Now: c.Now, MaximumDuration: c.MaximumDuration}, owner, rate, request, body
}

func TestAdminRecoveryIssueHTTPConservesNativeScopeAndRetryIdentity(t *testing.T) {
	c, owner, quota, request, body := adminRecoveryIssueFixture(t)
	h, err := NewAdminMFARecoveryIssueHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		r := request.Clone(request.Context())
		r.Body = ioBody(body)
		w := httptest.NewRecorder()
		w.Header().Set("Set-Cookie", "injected")
		h.ServeHTTP(w, r)
		if w.Code != 200 || !strings.Contains(w.Body.String(), `"queued":true`) || !strings.Contains(w.Body.String(), `"requestCommandID":"AAAAAAAAAAAAAAAAAAAAAQ"`) || !strings.Contains(w.Body.String(), `"commandID":"AAAAAAAAAAAAAAAAAAAAAg"`) {
			t.Fatal("committed queue outcome lost", w.Code, w.Body.String())
		}
		if w.Header().Get("Set-Cookie") != "" || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Pragma") != "no-cache" || strings.Contains(w.Body.String(), "approved account recovery") || strings.Contains(w.Body.String(), "approvalReference") {
			t.Fatal("sensitive response escaped")
		}
	}
	if owner.calls != 2 || quota.calls != 2 || len(owner.keys) != 2 {
		t.Fatal("original and exact retry did not both reach the admitted native boundary", owner.calls, quota.calls, len(owner.keys))
	}
	if owner.keys[0] != owner.keys[1] || owner.last.Spec().TenantID != "tenant-a" || owner.last.Spec().AdministratorID != "user-a" || owner.last.Spec().VerificationVersion != 4 || owner.network != "198.51.100.7" || owner.csrf == (session.CSRFToken{}) {
		t.Fatal("original native inputs changed")
	}
	changed := strings.Replace(body, "AAAAAAAAAAAAAAAAAAAAAQ", "AAAAAAAAAAAAAAAAAAAABg", 1)
	r := request.Clone(request.Context())
	r.Body = ioBody(changed)
	r.ContentLength = int64(len(changed))
	successor := httptest.NewRecorder()
	h.ServeHTTP(successor, r)
	if successor.Code != http.StatusOK || owner.calls != 3 || quota.calls != 3 || len(owner.keys) != 3 {
		t.Fatal("new correlation was rejected before the native test delegate", successor.Code, owner.calls, quota.calls, len(owner.keys), successor.Body.String())
	}
	if owner.keys[0] == owner.keys[2] {
		t.Fatal("intentional successor reused original request identity")
	}
	owner.result = identity.CommandResult{}
	owner.err = identity.ConflictError{}
	changedIntent := strings.Replace(body, "approved account recovery", "changed reason", 1)
	r = request.Clone(request.Context())
	r.Body = ioBody(changedIntent)
	r.ContentLength = int64(len(changedIntent))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if owner.calls != 4 || quota.calls != 4 || len(owner.keys) != 4 {
		t.Fatal("changed intent was rejected before native conflict resolution", w.Code, owner.calls, quota.calls, len(owner.keys), w.Body.String())
	}
	var conflict map[string]any
	if json.Unmarshal(w.Body.Bytes(), &conflict) != nil || owner.keys[0] != owner.keys[3] || owner.last.Spec().Reason != "changed reason" || w.Code != http.StatusConflict || conflict["error"] != "conflict" || conflict["commitOutcome"] != "conflict" || conflict["queued"] != nil || conflict["requestCommandID"] != "AAAAAAAAAAAAAAAAAAAAAQ" {
		t.Fatal("same-correlation changed intent did not preserve the native conflict", w.Code, w.Body.String())
	}
}

func TestAdminRecoveryIssueHTTPRequiresCompleteCompositionAndClosedWire(t *testing.T) {
	if h, err := NewAdminMFARecoveryIssueHandler(AdminMFARecoveryIssueConfig{}); err == nil || h != nil {
		t.Fatal("unconfigured issuance exposed")
	}
	c, _, _, _, _ := adminRecoveryIssueFixture(t)
	feature, err := NewAdminMFARecoveryIssueFeature(c)
	if err != nil {
		t.Fatal(err)
	}
	ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil || len(ops) != 1 {
		t.Fatal("selected leaf required unrelated operations", err)
	}
	if _, _, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: c.Network, HandlerTimeout: time.Second, Document: identityhttp.DocumentConfig{Title: "Admin recovery", Version: "1"}}, ops, nil); err != nil {
		t.Fatal("selected wire incompatible with canonical transport", err)
	}
}

func TestAdminRecoveryIssueHTTPRejectsAlternateAuthorityBeforeNative(t *testing.T) {
	for _, mode := range []string{"unknown", "duplicate", "case-alias", "null-version", "key", "duplicate-key", "authorization", "csrf", "origin", "cookie", "query", "trailer", "wrong-path", "method", "wrong-approval", "zero-command"} {
		t.Run(mode, func(t *testing.T) {
			c, o, rate, r, body := adminRecoveryIssueFixture(t)
			switch mode {
			case "unknown":
				body = strings.TrimSuffix(body, "}") + `,"tenantID":"foreign"}`
			case "duplicate":
				body = strings.TrimSuffix(body, "}") + `,"commandID":"AAAAAAAAAAAAAAAAAAAAAQ"}`
			case "case-alias":
				body = strings.Replace(body, `"reason"`, `"Reason"`, 1)
			case "null-version":
				body = strings.Replace(body, `"verificationVersion":4`, `"verificationVersion":null`, 1)
			case "key":
				r.Header.Set("Idempotency-Key", "forbidden")
			case "duplicate-key":
				r.Header["Idempotency-Key"] = []string{"a", "b"}
			case "authorization":
				r.Header.Set("Authorization", "Bearer forbidden")
			case "csrf":
				r.Header.Del("X-CSRF-Token")
			case "origin":
				r.Header.Set("Origin", "https://foreign.example")
			case "cookie":
				r.Header.Del("Cookie")
			case "query":
				r.URL.RawQuery = "override=1"
			case "trailer":
				r.Trailer = http.Header{"X-Override": []string{"1"}}
			case "wrong-path":
				r.URL.Path = "/v1/admin/mfa-reset"
			case "method":
				r.Method = http.MethodGet
			case "wrong-approval":
				body = strings.Replace(body, "mfa-recovery-issue-approval.v1.", "mfa-reset-approval.v1.", 1)
			case "zero-command":
				body = strings.Replace(body, "AAAAAAAAAAAAAAAAAAAAAQ", "AAAAAAAAAAAAAAAAAAAAAA", 1)
			}
			r.Body, r.ContentLength = ioBody(body), int64(len(body))
			h, err := NewAdminMFARecoveryIssueHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code == 200 || o.calls != 0 || rate.calls != 0 {
				t.Fatal("alternate authority reached owner", w.Code)
			}
		})
	}
}

func TestAdminRecoveryIssueHTTPKeepsCommitAndAvailabilityDistinct(t *testing.T) {
	notCommitted := func(o *adminRecoveryIssueOwner) { o.result.Outcome = identity.CommitOutcomeNotCommitted }
	for _, c := range []struct {
		mode    string
		arrange func(*adminRecoveryIssueOwner, *adminRecoveryIssueRate)
		status  int
		outcome string
		command bool
		retry   string
	}{
		{"unknown", func(o *adminRecoveryIssueOwner, _ *adminRecoveryIssueRate) {
			o.result.Outcome = identity.CommitOutcomeUnknown
		}, 202, "unknown", true, ""},
		{"conflict", func(o *adminRecoveryIssueOwner, _ *adminRecoveryIssueRate) {
			o.result.Outcome = identity.CommitOutcomeConflict
		}, 409, "conflict", true, ""},
		{"in-progress", func(o *adminRecoveryIssueOwner, _ *adminRecoveryIssueRate) {
			o.result.Outcome, o.result.RetryAfter = identity.CommitOutcomeInProgress, time.Second
		}, 202, "in_progress", true, "1"},
		{"in-progress-error", func(o *adminRecoveryIssueOwner, _ *adminRecoveryIssueRate) {
			o.err = identity.InProgressError{CommandID: o.result.Binding.CommandID, RetryAfter: 2 * time.Second}
			o.result = identity.CommandResult{}
		}, 202, "in_progress", true, "2"},
		{"not-committed", func(o *adminRecoveryIssueOwner, _ *adminRecoveryIssueRate) { notCommitted(o) }, 503, "not_committed", true, ""},
		{"journaled-outage", func(o *adminRecoveryIssueOwner, _ *adminRecoveryIssueRate) {
			notCommitted(o)
			o.err = identity.UnavailableError{}
		}, 503, "not_committed", true, ""},
		{"journaled-cancellation", func(o *adminRecoveryIssueOwner, _ *adminRecoveryIssueRate) {
			notCommitted(o)
			o.err = identity.CancelledError{}
		}, 503, "not_committed", true, ""},
		{"journaled-deadline", func(o *adminRecoveryIssueOwner, _ *adminRecoveryIssueRate) {
			notCommitted(o)
			o.err = identity.DeadlineExceededError{}
		}, 503, "not_committed", true, ""},
		{"replayed-denial", func(o *adminRecoveryIssueOwner, _ *adminRecoveryIssueRate) {
			notCommitted(o)
			o.err = identity.ForbiddenError{}
		}, 403, "none", false, ""},
		{"unproven-outage", func(o *adminRecoveryIssueOwner, _ *adminRecoveryIssueRate) {
			o.result = identity.CommandResult{}
			o.err = identity.UnavailableError{}
		}, 202, "unknown", false, ""},
		{"denied", func(o *adminRecoveryIssueOwner, _ *adminRecoveryIssueRate) {
			o.result = identity.CommandResult{}
			o.err = identity.ForbiddenError{}
		}, 403, "none", false, ""},
		{"proof-denied", func(o *adminRecoveryIssueOwner, _ *adminRecoveryIssueRate) {
			o.result = identity.CommandResult{}
			o.err = identity.ProofDeniedError{}
		}, 403, "none", false, ""},
		{"wrong-scope", func(o *adminRecoveryIssueOwner, _ *adminRecoveryIssueRate) { o.result.Binding.UserID = "foreign" }, 202, "unknown", false, ""},
		{"wrong-version", func(o *adminRecoveryIssueOwner, _ *adminRecoveryIssueRate) { o.result.Feature.AfterVersion = 3 }, 202, "unknown", false, ""},
		{"committed-error", func(o *adminRecoveryIssueOwner, _ *adminRecoveryIssueRate) { o.err = identity.UnavailableError{} }, 202, "unknown", false, ""},
		{"typed-unknown", func(o *adminRecoveryIssueOwner, _ *adminRecoveryIssueRate) {
			o.err = identity.UnknownCommitError{CommandID: o.result.Binding.CommandID}
			o.result = identity.CommandResult{}
		}, 202, "unknown", true, ""},
		{"rate-limit", func(_ *adminRecoveryIssueOwner, rate *adminRecoveryIssueRate) {
			rate.err, rate.retry = identityhttp.ErrRateLimited, time.Second
		}, 429, "none", false, "1"},
		{"invalid-rate-hint", func(_ *adminRecoveryIssueOwner, rate *adminRecoveryIssueRate) { rate.retry = time.Second }, 503, "none", false, ""},
	} {
		t.Run(c.mode, func(t *testing.T) {
			config, o, rate, r, _ := adminRecoveryIssueFixture(t)
			command := o.result.Binding.CommandID
			c.arrange(o, rate)
			if o.result.Outcome != identity.CommitOutcomeCommitted && o.result.Feature != nil {
				o.result.AuditEventID = ""
				o.result.Feature.BeforeVersion = 0
				o.result.Feature.AfterVersion = 0
			}
			h, err := NewAdminMFARecoveryIssueHandler(config)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			var out map[string]any
			if json.Unmarshal(w.Body.Bytes(), &out) != nil || w.Code != c.status || out["commitOutcome"] != c.outcome || out["queued"] != nil || w.Header().Get("Retry-After") != c.retry || o.calls != 0 && out["requestCommandID"] != "AAAAAAAAAAAAAAAAAAAAAQ" {
				t.Fatal("outcome scope changed", w.Code, w.Body.String(), w.Header().Get("Retry-After"))
			}
			if _, has := out["commandID"]; has != c.command || c.command && out["commandID"] != string(command) {
				t.Fatal("original command correlation mapped wrongly", out)
			}
			if (c.mode == "rate-limit" || c.mode == "invalid-rate-hint") && o.calls != 0 {
				t.Fatal("rate denial reached native issuance")
			}
		})
	}
}

func TestAdminRecoveryIssueHTTPAnswersACommitWhateverHappensAfterTheCall(t *testing.T) {
	c, owner, _, request, body := adminRecoveryIssueFixture(t)
	current := c.Now()
	c.Now = func() time.Time { return current }
	// The administrator's session expires while the native issuance commits.
	owner.during = func() { current = current.Add(time.Hour) }
	h, err := NewAdminMFARecoveryIssueHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	r := request.Clone(request.Context())
	r.Body = ioBody(body)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"queued":true`) {
		t.Fatal("committed issuance reported as failed after the call", w.Code, w.Body.String())
	}
}
