package impersonationhttp_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	impersonationhttp "github.com/faustbrian/go-identity/http/impersonation"
	impersonationpg "github.com/faustbrian/go-identity/impersonation/postgres"
	"github.com/faustbrian/go-identity/session"
)

const (
	approveReason = "private independent approval decision"
	approveBody   = `{"grantID":"` + startGrantID + `","expectedVersion":1,"reason":"` + approveReason + `"}`
)

type approvePort struct {
	t                  testing.TB
	input              impersonationpg.KeyedApprovalInput
	csrf               string
	quorum             int
	calls              int
	admissionCalls     int
	actor              identity.UserID
	outcome            identity.CommitOutcome
	err                error
	ignoreAdmissionErr bool
	changeReceipt      func(*identity.CommandResult)
}

func (p *approvePort) RequiredApprovals() int { return p.quorum }

func (p *approvePort) ApproveWithAdmission(ctx context.Context, input impersonationpg.KeyedApprovalInput, admit func(context.Context, identity.UserID) error) (identity.CommandResult, error) {
	p.t.Helper()
	if deadline, bounded := ctx.Deadline(); !bounded || time.Until(deadline) > time.Second {
		p.t.Error("native Approve lacks its selected deadline")
	}
	p.calls++
	p.input = input
	csrf, err := input.Authentication.CSRF.Reveal()
	p.csrf = csrf
	if err != nil || csrf != startToken(2) {
		return identity.CommandResult{}, session.ErrCSRFDenied
	}
	if admit == nil {
		p.t.Fatal("transport omitted native Approve admission")
	}
	for range p.admissionCalls {
		if err := admit(ctx, p.actor); err != nil && !p.ignoreAdmissionErr {
			return identity.CommandResult{}, err
		}
	}
	op := identity.FeatureOperation{
		Owner: "identity/impersonation", OperationID: "identity.impersonation.approve",
		SchemaID: "impersonation-approve", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired,
	}
	r := identity.CommandResult{
		Binding: identity.CommandBinding{
			CommandID: startCommandID, TenantID: "tenant-a", UserID: "target-user", ActorID: "independent-admin", ActorKind: authorization.SubjectUser,
			OperationID: op.OperationID, PolicyID: "impersonation-policy", PolicyVersion: 1, SchemaID: op.SchemaID, SchemaVersion: 1,
			CorrelationID: startCommandID, RecordID: startGrantID,
		}, Outcome: p.outcome, Feature: &identity.FeatureReceipt{Operation: op},
	}
	if p.outcome == identity.CommitOutcomeCommitted {
		r.AuditEventID = "approve-audit"
		r.Feature.BeforeVersion, r.Feature.AfterVersion = input.ExpectedVersion, input.ExpectedVersion+1
	}
	if p.outcome == identity.CommitOutcomeInProgress {
		r.RetryAfter = time.Second
	}
	if err := r.Validate(); err != nil {
		p.t.Fatal("invalid native Approve receipt fixture", err)
	}
	if p.changeReceipt != nil {
		p.changeReceipt(&r)
	}
	return r, p.err
}

type approveRate struct {
	configured bool
	calls      int
	facts      identityhttp.NetworkFacts
	actor      identity.UserID
	retry      time.Duration
	err        error
}

func (r *approveRate) Configured() bool { return r != nil && r.configured }

func (r *approveRate) AdmitImpersonationApprove(ctx context.Context, facts identityhttp.NetworkFacts, actor identity.UserID) (time.Duration, error) {
	r.calls++
	r.facts, r.actor = facts, actor
	if _, bounded := ctx.Deadline(); !bounded {
		return 0, errors.New("private unbounded quota diagnostic")
	}
	return r.retry, r.err
}

func approveFixture(t testing.TB) (*approvePort, *approveRate) {
	t.Helper()
	return &approvePort{t: t, quorum: 2, admissionCalls: 1, actor: "independent-admin", outcome: identity.CommitOutcomeCommitted}, &approveRate{configured: true}
}

func approveConfig(p *approvePort, rate *approveRate) impersonationhttp.ApproveConfig {
	start := startConfig(nil)
	return impersonationhttp.ApproveConfig{
		Network: start.Network, TrustedOrigins: start.TrustedOrigins, OriginalCookieName: start.OriginalCookieName,
		Native: p, Rate: rate, MaximumDuration: start.MaximumDuration,
	}
}

func approveHandler(t testing.TB, p *approvePort, rate *approveRate, required int) http.Handler {
	t.Helper()
	p.quorum = required
	feature, err := impersonationhttp.NewApproveFeature(approveConfig(p, rate), required)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := identityhttp.NewSelectedHandler(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	return handler
}

func approveHTTP(body string) *http.Request {
	r := startRequest(body)
	r.URL.Path = "/v1/impersonation/approve"
	r.RequestURI = r.URL.RequestURI()
	return r
}

func serveApprove(t testing.TB, handler http.Handler, request *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, request)
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Error("Approve omitted private-response protections")
	}
	if len(w.Header().Values("Set-Cookie")) != 0 {
		t.Error("Approve changed browser credentials")
	}
	for _, secret := range []string{approveReason, startKey, startToken(2), startToken(3), "imp1." + startToken(4), startToken(5), "private backend diagnostic", "private unbounded quota diagnostic"} {
		if strings.Contains(w.Body.String()+w.Header().Get("Location"), secret) {
			t.Error("Approve disclosed private reason, credentials, retry key, or backend details")
		}
	}
	return w
}

func TestApproveReturnsExactOriginalDecisionAtEveryQuorumOrdinal(t *testing.T) {
	for _, required := range []int{1, 2, 32} {
		for version := 1; version <= required; version++ {
			t.Run(strconv.Itoa(required)+"-"+strconv.Itoa(version), func(t *testing.T) {
				p, rate := approveFixture(t)
				h := approveHandler(t, p, rate, required)
				body := strings.Replace(approveBody, `"expectedVersion":1`, `"expectedVersion":`+strconv.Itoa(version), 1)
				for _, key := range []string{"x", startKey, strings.Repeat("x", 256)} {
					for range 2 {
						r := approveHTTP(body)
						r.Header.Set("Idempotency-Key", key)
						w := serveApprove(t, h, r)
						var out struct {
							Outcome   string `json:"commitOutcome"`
							CommandID string `json:"commandID"`
							Grant     struct {
								GrantID           string `json:"grantID"`
								Status            string `json:"status"`
								Version           uint64 `json:"version"`
								RequiredApprovals int    `json:"requiredApprovals"`
							} `json:"grant"`
						}
						var fields map[string]json.RawMessage
						wantStatus := "pending_approval"
						if version == required {
							wantStatus = "approved"
						}
						if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &out) != nil || json.Unmarshal(w.Body.Bytes(), &fields) != nil || len(fields) != 3 ||
							out.Outcome != "committed" || out.CommandID != startCommandID || out.Grant.GrantID != startGrantID || out.Grant.Status != wantStatus || out.Grant.Version != uint64(version+1) || out.Grant.RequiredApprovals != required {
							t.Fatal("Approve did not project only its exact original quorum decision", w.Code, w.Body.String())
						}
						if p.csrf != startToken(2) || p.input.Authentication.Bearer.Token() != startToken(3) || p.input.Authentication.Tenant != "tenant-a" ||
							string(p.input.GrantID) != startGrantID || p.input.ExpectedVersion != uint64(version) || p.input.Reason.StorageText() != approveReason || p.input.Network != "198.51.100.7" {
							t.Fatal("Approve substituted original custody or exact decision intent")
						}
						want, err := identity.NewIdempotencyKey([]byte(key))
						if err != nil {
							t.Fatal(err)
						}
						authority := [32]byte{1}
						gotDigest, gotErr := p.input.Key.Digest(authority)
						wantDigest, _ := want.Digest(authority)
						if gotErr != nil || gotDigest != wantDigest {
							t.Fatal("Approve changed its opaque retry key")
						}
					}
				}
				if p.calls != 6 || rate.calls != 6 || rate.actor != "independent-admin" || rate.facts.TenantID() != "tenant-a" || rate.facts.ClientIP().String() != "198.51.100.7" {
					t.Fatal("Approve cached native replay or bypassed shared authenticated-actor admission")
				}
			})
		}
	}
}

func TestApproveRejectsMalformedClosedDecisionBeforeNative(t *testing.T) {
	for _, body := range []string{
		"", `null`, `[]`, `{}`, approveBody + `{}`,
		strings.Replace(approveBody, startGrantID, "invalid", 1),
		strings.Replace(approveBody, startGrantID, "AAAAAAAAAAAAAAAAAAAAAA", 1),
		strings.Replace(approveBody, `"grantID"`, `"grantId"`, 1),
		strings.Replace(approveBody, `"expectedVersion":1`, `"expectedVersion":0`, 1),
		strings.Replace(approveBody, `"expectedVersion":1`, `"expectedVersion":3`, 1),
		strings.Replace(approveBody, `"expectedVersion":1`, `"expectedVersion":1.0`, 1),
		strings.Replace(approveBody, `"expectedVersion":1`, `"expectedVersion":1e0`, 1),
		strings.Replace(approveBody, `"expectedVersion":1`, `"expectedVersion":"1"`, 1),
		strings.Replace(approveBody, `"expectedVersion":1`, `"expectedVersion":1,"expectedVersion":1`, 1),
		strings.Replace(approveBody, approveReason, " ", 1),
		strings.Replace(approveBody, `"reason":"`+approveReason+`"`, `"reason":null`, 1),
		strings.Replace(approveBody, `"reason":`, `"actorID":"other","reason":`, 1),
		strings.Replace(approveBody, `"reason":`, `"csrf_token":"body-token","reason":`, 1),
	} {
		t.Run(body, func(t *testing.T) {
			p, rate := approveFixture(t)
			w := serveApprove(t, approveHandler(t, p, rate, 2), approveHTTP(body))
			if w.Code != http.StatusBadRequest || p.calls != 0 || rate.calls != 0 {
				t.Fatal("malformed approval reached native or quota", w.Code)
			}
		})
	}
}

func TestApproveRejectsAlternateChannelsAndAmbiguousOriginalCustody(t *testing.T) {
	for name, change := range map[string]func(*http.Request){
		"query":          func(r *http.Request) { r.URL.RawQuery = "grantID=other" },
		"empty-query":    func(r *http.Request) { r.URL.ForceQuery = true },
		"trailer":        func(r *http.Request) { r.Trailer = http.Header{"X-CSRF-Token": {startToken(2)}} },
		"missing-key":    func(r *http.Request) { r.Header.Del("Idempotency-Key") },
		"duplicate-key":  func(r *http.Request) { r.Header.Add("Idempotency-Key", startKey) },
		"blank-key":      func(r *http.Request) { r.Header.Set("Idempotency-Key", " ") },
		"missing-cookie": func(r *http.Request) { r.Header.Del("Cookie") },
		"duplicate-cookie": func(r *http.Request) {
			r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: startToken(3)})
		},
		"missing-origin":   func(r *http.Request) { r.Header.Del("Origin") },
		"foreign-origin":   func(r *http.Request) { r.Header.Set("Origin", "https://other.example") },
		"duplicate-origin": func(r *http.Request) { r.Header.Add("Origin", "https://tenant.example") },
		"missing-csrf":     func(r *http.Request) { r.Header.Del("X-CSRF-Token") },
		"duplicate-csrf":   func(r *http.Request) { r.Header.Add("X-CSRF-Token", startToken(2)) },
		"malformed-csrf":   func(r *http.Request) { r.Header.Set("X-CSRF-Token", "not-a-token") },
		"wrong-host":       func(r *http.Request) { r.Host = "other.example" },
		"insecure":         func(r *http.Request) { r.TLS = nil },
		"authorization":    func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+startToken(3)) },
		"child-only": func(r *http.Request) {
			r.Header.Del("Cookie")
			r.AddCookie(&http.Cookie{Name: impersonationhttp.ChildCookieName, Value: "imp1." + startToken(4)})
		},
	} {
		t.Run(name, func(t *testing.T) {
			p, rate := approveFixture(t)
			r := approveHTTP(approveBody)
			change(r)
			w := serveApprove(t, approveHandler(t, p, rate, 2), r)
			if w.Code < 400 || p.calls != 0 || rate.calls != 0 {
				t.Fatal("alternate decision or ambiguous custody reached native Approve")
			}
		})
	}
	for _, csrf := range []string{startToken(2), startToken(5)} {
		p, rate := approveFixture(t)
		r := approveHTTP(approveBody)
		r.AddCookie(&http.Cookie{Name: impersonationhttp.ChildCookieName, Value: "imp1." + startToken(4)})
		r.AddCookie(&http.Cookie{Name: impersonationhttp.ChildCSRFCookieName, Value: startToken(5)})
		r.Header.Set("X-CSRF-Token", csrf)
		w := serveApprove(t, approveHandler(t, p, rate, 2), r)
		if csrf == startToken(2) && w.Code != http.StatusOK || csrf != startToken(2) && (w.Code != http.StatusForbidden || rate.calls != 0) {
			t.Fatal("Approve substituted child authority or denied original custody")
		}
	}
}

func TestApproveRequiresOwnersAndBoundedApprovalProfile(t *testing.T) {
	for _, required := range []int{0, 33} {
		p, rate := approveFixture(t)
		if _, err := impersonationhttp.NewApproveFeature(approveConfig(p, rate), required); err == nil {
			t.Fatal("Approve selected an invalid approval profile")
		}
	}
	for _, missing := range []string{"native", "rate", "unconfigured-rate"} {
		p, rate := approveFixture(t)
		c := approveConfig(p, rate)
		switch missing {
		case "native":
			c.Native = (*approvePort)(nil)
		case "rate":
			c.Rate = (*approveRate)(nil)
		case "unconfigured-rate":
			rate.configured = false
		}
		if _, err := impersonationhttp.NewApproveFeature(c, 2); err == nil {
			t.Fatal("Approve selected an absent native or quota owner", missing)
		}
	}
}

func TestApproveRejectsQuorumDifferentFromNativeOwner(t *testing.T) {
	for _, mismatch := range [][2]int{{1, 2}, {2, 1}, {0, 1}} {
		p, rate := approveFixture(t)
		p.quorum = mismatch[0]
		if _, err := impersonationhttp.NewApproveFeature(approveConfig(p, rate), mismatch[1]); err == nil {
			t.Fatal("transport selected a quorum differing from the native approval policy", mismatch)
		}
	}
}

func TestApproveDispatchesOnlyItsExactPostRoute(t *testing.T) {
	p, rate := approveFixture(t)
	h := approveHandler(t, p, rate, 2)
	for _, path := range []string{"/v1/impersonation/approve/", "/v1/impersonation/request", "/v1/impersonation/revoke"} {
		r := approveHTTP(approveBody)
		r.URL.Path = path
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusNotFound || p.calls != 0 || rate.calls != 0 || len(w.Header().Values("Set-Cookie")) != 0 {
			t.Fatal("unselected route reached native approval or changed cookies", path)
		}
	}
	r := approveHTTP(approveBody)
	r.Method = http.MethodGet
	w := serveApprove(t, h, r)
	if w.Code != http.StatusMethodNotAllowed || p.calls != 0 || rate.calls != 0 {
		t.Fatal("non-POST approval reached native or quota work")
	}
}

func FuzzApproveClosedBody(f *testing.F) {
	for _, body := range []string{approveBody, `{}`, approveBody + `{}`, strings.Replace(approveBody, `"expectedVersion":1`, `"expectedVersion":2`, 1)} {
		f.Add(body)
	}
	f.Fuzz(func(t *testing.T, body string) {
		if len(body) > 1025 {
			return
		}
		p, rate := approveFixture(t)
		w := serveApprove(t, approveHandler(t, p, rate, 2), approveHTTP(body))
		if p.calls == 0 {
			if w.Code == http.StatusOK || rate.calls != 0 {
				t.Fatal("rejected approval reported success or charged quota")
			}
			return
		}
		var fields map[string]json.RawMessage
		var grant, reason string
		var version uint64
		if json.Unmarshal([]byte(body), &fields) != nil || len(fields) != 3 || json.Unmarshal(fields["grantID"], &grant) != nil ||
			json.Unmarshal(fields["reason"], &reason) != nil || json.Unmarshal(fields["expectedVersion"], &version) != nil || version < 1 || version > 2 ||
			grant != string(p.input.GrantID) || reason != p.input.Reason.StorageText() || version != p.input.ExpectedVersion || p.calls != 1 || rate.calls != 1 {
			t.Fatal("invalid or changed closed approval intent reached native")
		}
	})
}
