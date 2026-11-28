package impersonationhttp_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	impersonationhttp "github.com/faustbrian/go-identity/http/impersonation"
	impersonationpg "github.com/faustbrian/go-identity/impersonation/postgres"
	"github.com/faustbrian/go-identity/session"
)

const directStartBody = `{"targetID":"target-user","reason":"private direct support reason","scope":["profile.read","address.read"],"durationSeconds":900}`

// This deliberate native seam proves transport admission and metadata custody.
// Real one-shot bearer issuance remains the native/Reference consumer's proof.
type directStartPort struct {
	start              *startPort
	input              impersonationpg.KeyedDirectStartInput
	allowed            bool
	admissionCalls     int
	actor              identity.UserID
	ignoreAdmissionErr bool
	change             func(*identity.CommandResult)
	csrfKey            session.CSRFKey
	csrfState          session.CSRFState
	csrfBinding        session.CSRFBinding
}

func (p *directStartPort) AllowsDirectActivation() bool { return p != nil && p.allowed }

func (p *directStartPort) StartWithoutApprovalWithAdmission(ctx context.Context, input impersonationpg.KeyedDirectStartInput, admit func(context.Context, identity.UserID) error) (impersonationpg.StoppableActivationResult, error) {
	p.input = input
	if p.csrfState.Check(p.csrfBinding, input.Authentication.CSRF, p.csrfKey) != nil {
		return impersonationpg.StoppableActivationResult{}, session.ErrCSRFDenied
	}
	for range p.admissionCalls {
		if err := admit(ctx, p.actor); err != nil && !p.ignoreAdmissionErr {
			return impersonationpg.StoppableActivationResult{}, err
		}
	}
	p.start.changeReceipt = func(r *identity.CommandResult) {
		if r.Outcome == identity.CommitOutcomeCommitted {
			r.Feature.BeforeVersion, r.Feature.AfterVersion = 0, 1
		}
		if p.change != nil {
			p.change(r)
		}
	}
	return p.start.Start(ctx, impersonationpg.KeyedStartInput{Authentication: input.Authentication, Network: input.Network, Key: input.Key})
}

type directStartRate struct{ requestRate }

func (r *directStartRate) AdmitImpersonationStart(ctx context.Context, facts identityhttp.NetworkFacts, actor identity.UserID) (time.Duration, error) {
	return r.AdmitImpersonationRequest(ctx, facts, actor)
}

func directStartFixture(t testing.TB) (*directStartPort, *directStartRate) {
	t.Helper()
	key, err := session.NewCSRFKey(1, []byte(strings.Repeat("x", 32)))
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.ParseCSRFToken(startToken(2))
	if err != nil {
		t.Fatal(err)
	}
	binding := session.CSRFBinding{TenantID: "tenant-a", SessionID: "ordinary-parent", SessionVersion: 1}
	state, err := token.Digest(key, binding)
	if err != nil {
		t.Fatal(err)
	}
	return &directStartPort{start: &startPort{t: t, outcome: identity.CommitOutcomeCommitted}, allowed: true, admissionCalls: 1, actor: "request-admin",
			csrfKey: key, csrfState: state, csrfBinding: binding},
		&directStartRate{requestRate{configured: true}}
}

func directStartConfig(p *directStartPort, rate *directStartRate) impersonationhttp.DirectStartConfig {
	c := startConfig(nil)
	return impersonationhttp.DirectStartConfig{Network: c.Network, TrustedOrigins: c.TrustedOrigins, OriginalCookieName: c.OriginalCookieName,
		Native: p, Rate: rate, MaximumDuration: c.MaximumDuration}
}

func directStartHandler(t testing.TB, p *directStartPort, rate *directStartRate) http.Handler {
	t.Helper()
	f, err := impersonationhttp.NewDirectStartFeature(directStartConfig(p, rate))
	if err != nil {
		t.Fatal(err)
	}
	h, err := identityhttp.NewSelectedHandler(identityhttp.FeatureServices{Features: []identityhttp.Feature{f}})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestDirectStartMetadataReplayPreservesOrdinaryCustodyAndExactIntent(t *testing.T) {
	p, rate := directStartFixture(t)
	h := directStartHandler(t, p, rate)
	for range 2 {
		w := serveStart(t, h, startRequest(directStartBody))
		var out map[string]json.RawMessage
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &out) != nil || len(out) != 7 ||
			string(out["started"]) != "true" || string(out["credentialIssued"]) != "false" ||
			string(out["commandID"]) != `"`+startCommandID+`"` || string(out["grantID"]) != `"`+startGrantID+`"` ||
			string(out["actorID"]) != `"request-admin"` || string(out["targetID"]) != `"target-user"` || string(out["commitOutcome"]) != `"committed"` {
			t.Fatal("direct Start lost original metadata or claimed a replay credential", w.Code, w.Body.String())
		}
	}
	if p.start.csrf != startToken(2) || p.input.Authentication.Bearer.Token() != startToken(3) || p.input.Authentication.Tenant != "tenant-a" ||
		p.input.Target != "target-user" || p.input.Reason.StorageText() != "private direct support reason" || p.input.Duration != 900*time.Second ||
		p.input.Network != "198.51.100.7" || !reflect.DeepEqual(p.input.Scope.Permissions(), []string{"address.read", "profile.read"}) ||
		p.start.calls != 2 || rate.calls != 2 || rate.actor != "request-admin" || rate.facts.TenantID() != "tenant-a" || rate.facts.ClientIP().String() != "198.51.100.7" {
		t.Fatal("direct Start changed exact intent, original custody, or authenticated shared quota")
	}
	want, _ := identity.NewIdempotencyKey([]byte(startKey))
	gotDigest, gotErr := p.input.Key.Digest([32]byte{1})
	wantDigest, _ := want.Digest([32]byte{1})
	if gotErr != nil || gotDigest != wantDigest {
		t.Fatal("direct Start replaced the opaque retry key")
	}
}

func TestDirectStartRejectsClosedIntentBeforeNativeAndQuota(t *testing.T) {
	for _, body := range []string{
		"", `null`, `[]`, `{}`, directStartBody + `{}`,
		strings.Replace(directStartBody, `"target-user"`, `"bad target"`, 1),
		strings.Replace(directStartBody, `"targetID"`, `"targetId"`, 1),
		strings.Replace(directStartBody, `"private direct support reason"`, `null`, 1),
		strings.Replace(directStartBody, `"private direct support reason"`, `" "`, 1),
		strings.Replace(directStartBody, `["profile.read","address.read"]`, `[]`, 1),
		strings.Replace(directStartBody, `["profile.read","address.read"]`, `["profile.read","profile.read"]`, 1),
		strings.Replace(directStartBody, `900`, `0`, 1), strings.Replace(directStartBody, `900`, `901`, 1),
		strings.Replace(directStartBody, `900`, `1.0`, 1), strings.Replace(directStartBody, `900`, `1e2`, 1),
		strings.Replace(directStartBody, `900`, `null`, 1),
		strings.Replace(directStartBody, `900`, `900,"durationSeconds":900`, 1),
		strings.Replace(directStartBody, `900`, `900,"grantID":"`+startGrantID+`"`, 1),
		strings.Replace(directStartBody, `900`, `900,"expectedVersion":0`, 1),
		strings.Replace(directStartBody, `900`, `900,"requiredApprovals":0`, 1),
	} {
		t.Run(body, func(t *testing.T) {
			p, rate := directStartFixture(t)
			w := serveStart(t, directStartHandler(t, p, rate), startRequest(body))
			if w.Code != http.StatusBadRequest || p.start.calls != 0 || rate.calls != 0 {
				t.Fatal("closed direct Start intent reached native or quota", w.Code)
			}
		})
	}
	for _, seconds := range []string{"1", "900"} {
		p, rate := directStartFixture(t)
		if w := serveStart(t, directStartHandler(t, p, rate), startRequest(strings.Replace(directStartBody, "900", seconds, 1))); w.Code != http.StatusOK {
			t.Fatal("direct Start rejected a supported duration boundary", seconds, w.Code)
		}
	}
}

func TestDirectStartRejectsAlternateChannelsAndInvalidOrdinaryCustody(t *testing.T) {
	for name, change := range map[string]func(*http.Request){
		"query":          func(r *http.Request) { r.URL.RawQuery = "targetID=other" },
		"empty-query":    func(r *http.Request) { r.URL.ForceQuery = true },
		"trailer":        func(r *http.Request) { r.Trailer = http.Header{"Idempotency-Key": {startKey}} },
		"authorization":  func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+startToken(3)) },
		"missing-key":    func(r *http.Request) { r.Header.Del("Idempotency-Key") },
		"duplicate-key":  func(r *http.Request) { r.Header.Add("Idempotency-Key", startKey) },
		"missing-cookie": func(r *http.Request) { r.Header.Del("Cookie") },
		"duplicate-cookie": func(r *http.Request) {
			r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: startToken(3)})
		},
		"missing-csrf":   func(r *http.Request) { r.Header.Del("X-CSRF-Token") },
		"duplicate-csrf": func(r *http.Request) { r.Header.Add("X-CSRF-Token", startToken(2)) },
		"missing-origin": func(r *http.Request) { r.Header.Del("Origin") },
		"foreign-origin": func(r *http.Request) { r.Header.Set("Origin", "https://other.example") },
		"wrong-host":     func(r *http.Request) { r.Host = "other.example" },
		"http":           func(r *http.Request) { r.TLS = nil },
		"child-not-parent": func(r *http.Request) {
			r.Header.Del("Cookie")
			r.AddCookie(&http.Cookie{Name: impersonationhttp.ChildCookieName, Value: "imp1." + startToken(4)})
		},
	} {
		t.Run(name, func(t *testing.T) {
			p, rate := directStartFixture(t)
			r := startRequest(directStartBody)
			change(r)
			w := serveStart(t, directStartHandler(t, p, rate), r)
			if w.Code < 400 || p.start.calls != 0 || rate.calls != 0 {
				t.Fatal("invalid direct Start ingress reached native or quota", w.Code)
			}
		})
	}
}

func TestDirectStartCannotBypassAuthenticatedAdmission(t *testing.T) {
	for _, tc := range []struct {
		name          string
		attempts      int
		actor         identity.UserID
		retry         time.Duration
		err           error
		status, calls int
		wantRetry     string
	}{
		{"absent", 0, "request-admin", 0, nil, 503, 0, ""},
		{"repeated", 2, "request-admin", 0, nil, 503, 1, ""},
		{"invalid-actor", 1, "bad actor", 0, nil, 503, 0, ""},
		{"self-target", 1, "target-user", 0, nil, 503, 0, ""},
		{"audited-limit", 1, "request-admin", 7 * time.Second, identityhttp.ErrRateLimited, 429, 1, "7"},
		{"absent-hint", 1, "request-admin", 0, identityhttp.ErrRateLimited, 503, 1, ""},
		{"fractional-hint", 1, "request-admin", 1500 * time.Millisecond, identityhttp.ErrRateLimited, 503, 1, ""},
		{"excessive-hint", 1, "request-admin", 61 * time.Second, identityhttp.ErrRateLimited, 503, 1, ""},
		{"success-hint", 1, "request-admin", time.Second, nil, 503, 1, ""},
		{"unavailable", 1, "request-admin", 0, errors.New("private backend diagnostic"), 503, 1, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, rate := directStartFixture(t)
			p.admissionCalls, p.actor, p.ignoreAdmissionErr = tc.attempts, tc.actor, true
			rate.retry, rate.err = tc.retry, tc.err
			w := serveStart(t, directStartHandler(t, p, rate), startRequest(directStartBody))
			if w.Code != tc.status || rate.calls != tc.calls || w.Header().Get("Retry-After") != tc.wantRetry {
				t.Fatal("direct Start bypassed or misreported shared admission", w.Code, rate.calls, w.Header().Get("Retry-After"))
			}
			assertDirectStartWithheld(t, w, "none", "")
		})
	}
}

func TestDirectStartRejectsForeignAndNonInitialNativeReceipts(t *testing.T) {
	for name, change := range map[string]func(*identity.CommandResult){
		"foreign-actor":     func(r *identity.CommandResult) { r.Binding.ActorID = "another-admin" },
		"foreign-target":    func(r *identity.CommandResult) { r.Binding.UserID = "another-target" },
		"foreign-tenant":    func(r *identity.CommandResult) { r.Binding.TenantID = "tenant-other" },
		"non-user":          func(r *identity.CommandResult) { r.Binding.ActorKind = authorization.SubjectServiceAccount },
		"wrong-operation":   func(r *identity.CommandResult) { r.Binding.OperationID = "identity.impersonation.request" },
		"wrong-correlation": func(r *identity.CommandResult) { r.Binding.CorrelationID = startGrantID },
		"command-is-grant":  func(r *identity.CommandResult) { r.Binding.RecordID = startCommandID },
		"missing-feature":   func(r *identity.CommandResult) { r.Feature = nil },
		"missing-audit":     func(r *identity.CommandResult) { r.AuditEventID = "" },
		"approved-start":    func(r *identity.CommandResult) { r.Feature.BeforeVersion, r.Feature.AfterVersion = 2, 3 },
	} {
		t.Run(name, func(t *testing.T) {
			p, rate := directStartFixture(t)
			p.change = change
			w := serveStart(t, directStartHandler(t, p, rate), startRequest(directStartBody))
			if w.Code != http.StatusServiceUnavailable {
				t.Fatal("foreign or noninitial native receipt became usable", w.Code)
			}
			assertDirectStartWithheld(t, w, "none", "")
		})
	}
}

func TestDirectStartWithholdsSuccessForErrorsAndUncertainOutcomes(t *testing.T) {
	for _, tc := range []struct {
		outcome identity.CommitOutcome
		err     error
		status  int
		wire    string
	}{
		{identity.CommitOutcomeUnknown, identity.UnavailableError{}, 503, "unknown"},
		{identity.CommitOutcomeNotCommitted, nil, 409, "not_committed"},
		{identity.CommitOutcomeConflict, nil, 409, "conflict"},
		{identity.CommitOutcomeInProgress, nil, 409, "in_progress"},
		{identity.CommitOutcomeCommitted, errors.New("private backend diagnostic"), 503, "committed"},
		{identity.CommitOutcomeCommitted, identity.ForbiddenError{}, 403, "committed"},
	} {
		p, rate := directStartFixture(t)
		p.start.outcome, p.start.err = tc.outcome, tc.err
		w := serveStart(t, directStartHandler(t, p, rate), startRequest(directStartBody))
		if w.Code != tc.status {
			t.Fatal("direct Start promoted failed or uncertain commit", w.Code)
		}
		assertDirectStartWithheld(t, w, tc.wire, startCommandID)
	}
}

func TestDirectStartRequiresExplicitDirectNativeAndConfiguredQuota(t *testing.T) {
	for _, missing := range []string{"native", "rate", "unconfigured", "positive-policy"} {
		p, rate := directStartFixture(t)
		c := directStartConfig(p, rate)
		switch missing {
		case "native":
			c.Native = (*directStartPort)(nil)
		case "rate":
			c.Rate = (*directStartRate)(nil)
		case "unconfigured":
			rate.configured = false
		case "positive-policy":
			p.allowed = false
		}
		if _, err := impersonationhttp.NewDirectStartFeature(c); err == nil {
			t.Fatal("direct Start selected without explicit direct native and configured quota", missing)
		}
	}
}

func TestDirectStartWireDescribesOnlyDirectIntentAndPairedCredentialRules(t *testing.T) {
	p, rate := directStartFixture(t)
	f, err := impersonationhttp.NewDirectStartFeature(directStartConfig(p, rate))
	if err != nil {
		t.Fatal(err)
	}
	_, document, err := identityhttp.NewDocumentedHandler(context.Background(), identityhttp.DocumentConfig{Title: "Direct impersonation", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{f}})
	if err != nil {
		t.Fatal("direct Start wire did not form a validated document", err)
	}
	var doc struct {
		Paths map[string]map[string]struct {
			RequestBody struct {
				Content map[string]struct {
					Schema struct {
						AdditionalProperties bool
						Required             []string
						Properties           map[string]json.RawMessage
					}
				}
			}
			Responses map[string]struct {
				Description string
				Headers     map[string]json.RawMessage
			}
		}
	}
	if json.Unmarshal(document.JSON(), &doc) != nil || len(doc.Paths) != 1 || len(doc.Paths["/v1/impersonation/start"]) != 1 {
		t.Fatal("direct Start document selected an alternate surface")
	}
	op := doc.Paths["/v1/impersonation/start"]["post"]
	body := op.RequestBody.Content["application/json"].Schema
	if body.AdditionalProperties || len(body.Required) != 4 || len(body.Properties) != 4 {
		t.Fatal("direct Start wire admits extra or optional intent")
	}
	for _, field := range []string{"targetID", "reason", "scope", "durationSeconds"} {
		if body.Properties[field] == nil {
			t.Fatal("direct Start wire omitted exact intent", field)
		}
	}
	for _, status := range []string{"200", "400", "403", "409", "421", "429", "503"} {
		if op.Responses[status].Description == "" {
			t.Fatal("direct Start wire omitted response", status)
		}
	}
	if op.Responses["429"].Headers["Retry-After"] == nil || op.Responses["200"].Headers["Set-Cookie"] == nil ||
		!strings.Contains(op.Responses["200"].Description, "credentialIssued=false") {
		t.Fatal("direct Start wire omitted bounded retry or paired first-delivery/replay semantics")
	}
}

func FuzzDirectStartClosedBody(f *testing.F) {
	for _, body := range []string{
		directStartBody, `{}`, `null`, `{`, directStartBody + `{}`,
		strings.Replace(directStartBody, `900`, `900,"targetID":"target-user"`, 1),
		strings.Replace(directStartBody, `900`, `900,"requiredApprovals":0`, 1),
		strings.Replace(directStartBody, `900`, `1`, 1), strings.Replace(directStartBody, `900`, `0`, 1),
		strings.Replace(directStartBody, `900`, `901`, 1), strings.Replace(directStartBody, `900`, `1.0`, 1),
	} {
		f.Add(body)
	}
	f.Fuzz(func(t *testing.T, body string) {
		if len(body) > 1025 {
			return
		}
		p, rate := directStartFixture(t)
		w := serveStart(t, directStartHandler(t, p, rate), startRequest(body))
		if p.start.calls == 0 {
			if w.Code < 400 || rate.calls != 0 {
				t.Fatal("rejected direct Start body reported success or charged quota")
			}
			return
		}
		// Independently retain every top-level key; map unmarshalling alone
		// would silently hide a duplicate accepted by a weakened decoder.
		decoder := json.NewDecoder(strings.NewReader(body))
		if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
			t.Fatal("non-object direct Start reached native")
		}
		fields := map[string]json.RawMessage{}
		for decoder.More() {
			token, err := decoder.Token()
			name, text := token.(string)
			if err != nil || !text || fields[name] != nil {
				t.Fatal("ambiguous direct Start body reached native")
			}
			var raw json.RawMessage
			if decoder.Decode(&raw) != nil {
				t.Fatal("malformed direct Start field reached native")
			}
			fields[name] = raw
		}
		var trailing any
		if token, err := decoder.Token(); err != nil || token != json.Delim('}') || decoder.Decode(&trailing) != io.EOF || len(fields) != 4 {
			t.Fatal("open or trailing direct Start intent reached native")
		}
		var target, reason string
		var permissions []string
		var seconds int
		if json.Unmarshal(fields["targetID"], &target) != nil || json.Unmarshal(fields["reason"], &reason) != nil ||
			json.Unmarshal(fields["scope"], &permissions) != nil || json.Unmarshal(fields["durationSeconds"], &seconds) != nil ||
			seconds < 1 || seconds > 900 || len(target) < 1 || len(target) > 128 || !utf8.ValidString(target) ||
			len(reason) < 1 || len(reason) > 1024 || !utf8.ValidString(reason) || strings.TrimSpace(reason) == "" || len(permissions) < 1 || len(permissions) > 64 {
			t.Fatal("invalid closed direct Start intent reached native")
		}
		for _, r := range target {
			if r <= ' ' || r == 0x7f {
				t.Fatal("invalid exact target reached native")
			}
		}
		slices.Sort(permissions)
		for i, permission := range permissions {
			if len(permission) < 1 || len(permission) > 128 || i > 0 && permissions[i-1] == permission {
				t.Fatal("invalid or duplicate scope reached native")
			}
			for _, r := range permission {
				if r < '!' || r > '~' {
					t.Fatal("non-ASCII or spaced permission reached native")
				}
			}
		}
		if target != string(p.input.Target) || reason != p.input.Reason.StorageText() || p.input.Duration != time.Duration(seconds)*time.Second ||
			!reflect.DeepEqual(permissions, p.input.Scope.Permissions()) || p.start.calls != 1 || rate.calls != 1 ||
			rate.actor != "request-admin" || rate.facts.TenantID() != "tenant-a" || p.start.csrf != startToken(2) {
			t.Fatal("direct Start altered literal intent or bypassed authenticated admission")
		}
	})
}

func assertDirectStartWithheld(t testing.TB, w *httptest.ResponseRecorder, outcome, command string) {
	t.Helper()
	var out struct {
		Started, CredentialIssued                                   bool
		CommitOutcome, CommandID, GrantID, ActorID, TargetID, Error string
	}
	if json.Unmarshal(w.Body.Bytes(), &out) != nil || out.Started || out.CredentialIssued || out.CommitOutcome != outcome || out.CommandID != command ||
		out.GrantID != "" || out.ActorID != "" || out.TargetID != "" || out.Error == "" {
		t.Fatal("direct Start disclosed success, metadata, or unverified correlation", w.Body.String())
	}
}
