package scimhttp_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	scimhttp "github.com/faustbrian/go-identity/http/scim"
	"github.com/faustbrian/go-identity/session"
	jsonschema "github.com/faustbrian/go-json-schema/v2"
	organization "github.com/faustbrian/go-organization"
	scim "github.com/faustbrian/go-scim"
)

const reconcilePath = "/v1/scim/connection-reconcile"
const reconcileBody = `{"connectionID":"` + managedConnection + `","expectedVersion":7,"mode":"dry-run","limit":5}`
const reconcileCookie = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCA"
const reconcileCSRF = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

// This observes only transport custody and supplied native observations. It
// does not classify drift, authenticate a real session, or simulate a journal.
type reconcileTransportOwner struct {
	rate func(context.Context, organization.Authentication, session.CSRFToken) (identity.UserID, error)
	run  func(context.Context, organization.Authentication, session.CSRFToken, identity.IdempotencyKey, scim.ConnectionReconcileRequest) (scim.ConnectionReconcileResult, error)
}

func (o *reconcileTransportOwner) ConnectionReconcileCookieRateActor(ctx context.Context, auth organization.Authentication, token session.CSRFToken) (identity.UserID, error) {
	return o.rate(ctx, auth, token)
}

func (o *reconcileTransportOwner) ConnectionReconcileCookie(ctx context.Context, auth organization.Authentication, token session.CSRFToken, key identity.IdempotencyKey, selector scim.ConnectionReconcileRequest) (scim.ConnectionReconcileResult, error) {
	return o.run(ctx, auth, token, key, selector)
}

var _ scimhttp.ManagedConnectionCookieReconciler = (*reconcileTransportOwner)(nil)

type reconcileTransportFixture struct {
	base        *managedCreateFixture
	config      scimhttp.ManagedConnectionReconcileConfig
	owner       *reconcileTransportOwner
	result      scim.ConnectionReconcileResult
	nativeError error
	rateCalls   int
	requests    []scim.ConnectionReconcileRequest
	keys        []identity.IdempotencyKey
	actor       identity.UserID
	rateContext context.Context
}

func newReconcileTransportFixture(t *testing.T) *reconcileTransportFixture {
	t.Helper()
	f := &reconcileTransportFixture{base: newManagedCreateFixture(t), owner: &reconcileTransportOwner{}, actor: managedActor}
	cookie, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-reconcile_session", SameSite: http.SameSiteStrictMode})
	if err != nil {
		t.Fatal(err)
	}
	csrfKey, err := session.NewCSRFKey(1, []byte(strings.Repeat("r", 32)))
	if err != nil {
		t.Fatal(err)
	}
	binding := session.CSRFBinding{TenantID: managedTenant, SessionID: "reconcile-session", SessionVersion: 1}
	token, err := session.ParseCSRFToken(reconcileCSRF)
	if err != nil {
		t.Fatal(err)
	}
	state, err := token.Digest(csrfKey, binding)
	if err != nil {
		t.Fatal(err)
	}
	checkCredentials := func(ctx context.Context, auth organization.Authentication, token session.CSRFToken) error {
		t.Helper()
		deadline, bounded := ctx.Deadline()
		if !bounded || ctx.Err() != nil || time.Until(deadline) > time.Second || auth.TenantID != managedTenant || auth.Bearer.Token() != reconcileCookie {
			t.Fatal("transport lost the original tenant/cookie or bounded native call")
		}
		if state.Check(binding, token, csrfKey) != nil {
			return identity.ForbiddenError{}
		}
		return nil
	}
	f.owner.rate = func(ctx context.Context, auth organization.Authentication, token session.CSRFToken) (identity.UserID, error) {
		f.rateCalls++
		f.rateContext = ctx
		if err := checkCredentials(ctx, auth, token); err != nil {
			return "", err
		}
		return f.actor, nil
	}
	f.owner.run = func(ctx context.Context, auth organization.Authentication, token session.CSRFToken, key identity.IdempotencyKey, selector scim.ConnectionReconcileRequest) (scim.ConnectionReconcileResult, error) {
		if ctx != f.rateContext || f.rateCalls != len(f.requests)+1 || len(f.base.backend.requests) != f.rateCalls {
			t.Fatal("native call preceded current actor and shared rate admission")
		}
		if err := checkCredentials(ctx, auth, token); err != nil {
			t.Fatal("native call lost original synchronizer")
		}
		f.requests = append(f.requests, selector)
		f.keys = append(f.keys, key)
		return f.result, f.nativeError
	}
	f.result = scim.ConnectionReconcileResult{
		Scope:             scim.ConnectionScope{TenantID: managedTenant, OrganizationID: managedOrganization, ProviderID: "managed-provider", ProviderConnectionID: managedConnection},
		ConnectionVersion: 7, Mode: scim.ConnectionReconcileDryRun, Examined: 5,
		Counts: scim.ConnectionReconcileCounts{Create: 1, Update: 1, Suspend: 1, Remove: 1, Conflict: 1},
	}
	f.config = scimhttp.ManagedConnectionReconcileConfig{
		Network: f.base.config.Network, Cookie: cookie, TrustedOrigins: []identityhttp.Origin{"https://tenant.example"},
		Reconciler: f.owner, AdminRate: f.base.config.AdminRate, Limits: scim.DefaultLimits(), MaximumDuration: time.Second,
	}
	return f
}

func (f *reconcileTransportFixture) handler(t *testing.T, middleware []identityhttp.MiddlewareDescriptor) http.Handler {
	t.Helper()
	feature, err := scimhttp.NewManagedConnectionReconcileFeatureWithMiddleware(f.config, middleware)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := identityhttp.NewSelectedHandler(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	return handler
}

func (f *reconcileTransportFixture) request(body string) *http.Request {
	r := f.base.request(body)
	r.URL.Path, r.RequestURI = reconcilePath, reconcilePath
	r.Header.Del("Authorization")
	r.Header.Set("Origin", "https://tenant.example")
	r.Header.Set("Idempotency-Key", "original-reconcile-key")
	r.Header.Set("X-CSRF-Token", reconcileCSRF)
	r.AddCookie(&http.Cookie{Name: "__Host-reconcile_session", Value: reconcileCookie})
	return r
}

func TestManagedConnectionReconcilePreservesOriginalCustodyAndNativeContinuations(t *testing.T) {
	for _, continuation := range []string{"complete", "next", "unknown"} {
		t.Run(continuation, func(t *testing.T) {
			f := newReconcileTransportFixture(t)
			if continuation == "next" {
				f.result.NextCursor = "native-next-page"
			}
			if continuation == "unknown" {
				f.result.ReconciliationCursor = "native-original-recovery"
			}
			middleware := []identityhttp.MiddlewareDescriptor{{Owner: "scim", Middleware: identityhttp.Middleware{
				Name: "detached-reconcile-metadata", Phase: identityhttp.MiddlewareBeforeAuth, Order: 1,
				Handler: func(next http.Handler) http.Handler {
					return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						r.Header.Set("Cookie", "__Host-reconcile_session=replacement")
						r.Header.Set("X-CSRF-Token", "replacement")
						r.Header.Set("Idempotency-Key", "replacement")
						next.ServeHTTP(w, r)
					})
				},
			}}}
			handler := f.handler(t, middleware)
			for range 2 {
				w := managedServe(handler, f.request(reconcileBody))
				if w.Code != http.StatusOK {
					t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
				}
				var response struct {
					Result struct {
						TenantID             string            `json:"tenantID"`
						OrganizationID       string            `json:"organizationID"`
						ProviderID           string            `json:"providerID"`
						ConnectionID         string            `json:"connectionID"`
						ConnectionVersion    uint64            `json:"connectionVersion"`
						Mode                 string            `json:"mode"`
						Examined             uint32            `json:"examined"`
						Counts               map[string]uint32 `json:"counts"`
						NextCursor           string            `json:"nextCursor"`
						ReconciliationCursor string            `json:"reconciliationCursor"`
					} `json:"result"`
				}
				if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
					t.Fatal(err)
				}
				got := response.Result
				if got.TenantID != managedTenant || got.OrganizationID != managedOrganization || got.ProviderID != "managed-provider" || got.ConnectionID != managedConnection || got.ConnectionVersion != 7 || got.Mode != "dry-run" || got.Examined != 5 || len(got.Counts) != 5 || got.NextCursor != f.result.NextCursor || got.ReconciliationCursor != f.result.ReconciliationCursor {
					t.Fatal("transport changed native attribution, classification or continuation kind")
				}
				for _, name := range []string{"create", "update", "suspend", "remove", "conflict"} {
					if got.Counts[name] != 1 {
						t.Fatal("native count changed")
					}
				}
				if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" || w.Header().Get("Set-Cookie") != "" || strings.Contains(w.Body.String(), reconcileCookie) || strings.Contains(w.Body.String(), reconcileCSRF) || strings.Contains(w.Body.String(), "original-reconcile-key") {
					t.Fatal("protected response disclosed credentials or permitted caching")
				}
			}
			key, err := identity.NewIdempotencyKey([]byte("original-reconcile-key"))
			if err != nil {
				t.Fatal(err)
			}
			wantDigest, _ := key.Digest([32]byte{9})
			for i, selector := range f.requests {
				gotDigest, err := f.keys[i].Digest([32]byte{9})
				if err != nil || gotDigest != wantDigest || selector.ConnectionID != managedConnection || selector.ExpectedVersion != 7 || selector.Mode != scim.ConnectionReconcileDryRun || selector.Cursor != "" || selector.Limit != 5 {
					t.Fatal("transport replaced original keyed selector")
				}
			}
		})
	}
}

func TestManagedConnectionReconcileRejectsClosedInputBeforeNativeAdmission(t *testing.T) {
	for name, body := range map[string]string{
		"apply":        strings.Replace(reconcileBody, "dry-run", "apply", 1),
		"unknown-mode": strings.Replace(reconcileBody, "dry-run", "inspect", 1),
		"authority":    strings.TrimSuffix(reconcileBody, "}") + `,"actor":"` + managedActor + `"}`,
		"duplicate":    strings.TrimSuffix(reconcileBody, "}") + `,"limit":5}`,
		"wrong-case":   strings.Replace(reconcileBody, "connectionID", "ConnectionID", 1),
		"zero-version": strings.Replace(reconcileBody, `"expectedVersion":7`, `"expectedVersion":0`, 1),
		"zero-limit":   strings.Replace(reconcileBody, `"limit":5`, `"limit":0`, 1),
		"over-limit":   strings.Replace(reconcileBody, `"limit":5`, `"limit":501`, 1),
		"overflow":     strings.Replace(reconcileBody, `"limit":5`, `"limit":65536`, 1),
		"null-cursor":  strings.TrimSuffix(reconcileBody, "}") + `,"cursor":null}`,
		"long-cursor":  strings.TrimSuffix(reconcileBody, "}") + `,"cursor":"` + strings.Repeat("x", 513) + `"}`,
		"trailing":     reconcileBody + `{}`,
	} {
		t.Run(name, func(t *testing.T) {
			f := newReconcileTransportFixture(t)
			w := managedServe(f.handler(t, nil), f.request(body))
			if w.Code != http.StatusBadRequest || f.rateCalls != 0 || len(f.requests) != 0 || len(f.base.backend.requests) != 0 {
				t.Fatal("invalid dry-run input reached native or quota admission")
			}
		})
	}
}

func TestManagedConnectionReconcileFailsClosedOnNativeErrorsAndMalformedResults(t *testing.T) {
	for _, mode := range []string{"unknown-error", "forbidden", "wrong-tenant", "wrong-connection", "wrong-version", "apply-result", "over-count", "over-examined", "dual-cursor", "over-cursor"} {
		t.Run(mode, func(t *testing.T) {
			f := newReconcileTransportFixture(t)
			want := http.StatusServiceUnavailable
			switch mode {
			case "unknown-error":
				f.nativeError = identity.UnknownCommitError{}
				f.result.ReconciliationCursor = "unconfirmed-do-not-project"
			case "forbidden":
				f.nativeError = identity.ForbiddenError{}
				want = http.StatusForbidden
			case "wrong-tenant":
				f.result.Scope.TenantID = managedActor
			case "wrong-connection":
				f.result.Scope.ProviderConnectionID = managedActor
			case "wrong-version":
				f.result.ConnectionVersion++
			case "apply-result":
				f.result.Mode = scim.ConnectionReconcileApply
			case "over-count":
				f.result.Counts.Create++
			case "over-examined":
				f.result.Examined = 6
			case "dual-cursor":
				f.result.NextCursor, f.result.ReconciliationCursor = "next", "unknown"
			case "over-cursor":
				f.result.NextCursor = strings.Repeat("c", 513)
			}
			w := managedServe(f.handler(t, nil), f.request(reconcileBody))
			if w.Code != want || len(f.requests) != 1 || strings.Contains(w.Body.String(), "result") || strings.Contains(w.Body.String(), "Cursor") {
				t.Fatal("uncertain or invalid native result disclosed a projection")
			}
		})
	}
}

func TestManagedConnectionReconcileRequiresBrowserProofAndSharedRate(t *testing.T) {
	for _, mode := range []string{"origin", "cookie", "csrf", "duplicate-key", "missing-key", "bearer", "limited", "rate-unavailable", "invalid-actor"} {
		t.Run(mode, func(t *testing.T) {
			f := newReconcileTransportFixture(t)
			r := f.request(reconcileBody)
			want := http.StatusBadRequest
			switch mode {
			case "origin":
				r.Header.Set("Origin", "https://other.example")
				want = http.StatusForbidden
			case "cookie":
				r.Header.Del("Cookie")
				want = http.StatusUnauthorized
			case "csrf":
				r.Header.Set("X-CSRF-Token", "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA")
				want = http.StatusForbidden
			case "duplicate-key":
				r.Header.Add("Idempotency-Key", "another")
			case "missing-key":
				r.Header.Del("Idempotency-Key")
			case "bearer":
				r.Header.Set("Authorization", "Bearer forbidden")
			case "limited":
				f.base.backend.mode = "limited"
				want = http.StatusTooManyRequests
			case "rate-unavailable":
				f.base.backend.mode = "unavailable"
				want = http.StatusServiceUnavailable
			case "invalid-actor":
				f.actor = "invalid"
				want = http.StatusServiceUnavailable
			}
			w := managedServe(f.handler(t, nil), r)
			if w.Code != want || len(f.requests) != 0 || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("WWW-Authenticate") != "" {
				t.Fatalf("proof/rate rejection status=%d want=%d", w.Code, want)
			}
			if mode == "limited" && w.Header().Get("Retry-After") != "2" {
				t.Fatal("known shared denial lost bounded retry guidance")
			}
			if mode == "rate-unavailable" && w.Header().Get("Retry-After") != "" {
				t.Fatal("unknown rate outcome fabricated retry guidance")
			}
		})
	}
}

func TestManagedConnectionReconcileUsesEffectiveBudgetsAndExactOpaqueCursor(t *testing.T) {
	for _, mode := range []string{"bounded-page", "bounded-string", "exact-cursor", "maximum-version"} {
		t.Run(mode, func(t *testing.T) {
			f := newReconcileTransportFixture(t)
			body := reconcileBody
			want := http.StatusBadRequest
			switch mode {
			case "bounded-page":
				f.config.Limits.PageDefault, f.config.Limits.PageMax = 1, 4
			case "bounded-string":
				f.config.Limits.StringBytes = 3
				body = strings.TrimSuffix(body, "}") + `,"cursor":"four"}`
			case "exact-cursor":
				body = strings.TrimSuffix(body, "}") + `,"cursor":"native-exact-opaque-page"}`
				want = http.StatusOK
			case "maximum-version":
				body = strings.Replace(body, `"expectedVersion":7`, `"expectedVersion":18446744073709551615`, 1)
				f.result.ConnectionVersion = ^uint64(0)
				want = http.StatusOK
			}
			w := managedServe(f.handler(t, nil), f.request(body))
			if w.Code != want {
				t.Fatalf("status=%d want=%d body=%s", w.Code, want, w.Body.String())
			}
			if want == http.StatusBadRequest && (f.rateCalls != 0 || len(f.requests) != 0 || len(f.base.backend.requests) != 0) {
				t.Fatal("effective budget rejection followed native admission")
			}
			if mode == "exact-cursor" && (len(f.requests) != 1 || f.requests[0].Cursor != "native-exact-opaque-page") {
				t.Fatal("transport interpreted or replaced the opaque selector")
			}
		})
	}
}

func TestManagedConnectionReconcileWireMatchesSelectedDryRunAndContinuationKinds(t *testing.T) {
	f := newReconcileTransportFixture(t)
	f.config.Limits.PageDefault, f.config.Limits.PageMax = 1, 128
	feature, err := scimhttp.NewManagedConnectionReconcileFeature(f.config)
	if err != nil {
		t.Fatal(err)
	}
	operations, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	handler, document := protocolRouter(t, f.config.Network, operations)
	var wire struct {
		Paths map[string]map[string]struct {
			RequestBody struct {
				Content map[string]struct {
					Schema json.RawMessage `json:"schema"`
				} `json:"content"`
			} `json:"requestBody"`
			Responses map[string]struct {
				Content map[string]struct {
					Schema json.RawMessage `json:"schema"`
				} `json:"content"`
			} `json:"responses"`
		} `json:"paths"`
	}
	if err := json.Unmarshal(document.JSON(), &wire); err != nil {
		t.Fatal(err)
	}
	op := wire.Paths[reconcilePath]["post"]
	compiler, err := jsonschema.NewCompiler()
	if err != nil {
		t.Fatal(err)
	}
	validate := func(definition json.RawMessage, body string, want bool) {
		t.Helper()
		schema, err := compiler.Compile(t.Context(), definition)
		if err != nil {
			t.Fatal(err)
		}
		result, err := schema.Validate(t.Context(), []byte(body))
		if err != nil || result.Valid != want {
			t.Fatalf("wire validity=%t want=%t err=%v", result.Valid, want, err)
		}
	}
	request := op.RequestBody.Content["application/json"].Schema
	validate(request, reconcileBody, true)
	validate(request, strings.Replace(reconcileBody, "dry-run", "apply", 1), false)
	validate(request, strings.Replace(reconcileBody, `"limit":5`, `"limit":129`, 1), false)
	validate(request, strings.TrimSuffix(reconcileBody, "}")+`,"cursor":null}`, false)
	validate(request, strings.TrimSuffix(reconcileBody, "}")+`,"actor":"`+managedActor+`"}`, false)
	for _, continuation := range []string{"complete", "next", "unknown"} {
		f.result.NextCursor, f.result.ReconciliationCursor = "", ""
		if continuation == "next" {
			f.result.NextCursor = "native-next"
		}
		if continuation == "unknown" {
			f.result.ReconciliationCursor = "native-recovery"
		}
		w := managedServe(handler, f.request(reconcileBody))
		if w.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
		}
		response := op.Responses["200"].Content["application/json"].Schema
		validate(response, w.Body.String(), true)
		validate(response, strings.Replace(w.Body.String(), `"mode":"dry-run"`, `"mode":"apply"`, 1), false)
		if continuation == "next" {
			validate(response, strings.Replace(w.Body.String(), `"nextCursor":"native-next"`, `"nextCursor":"native-next","reconciliationCursor":"another"`, 1), false)
		}
	}
}

func FuzzManagedConnectionReconcileClosedBody(f *testing.F) {
	for _, body := range []string{
		reconcileBody, "", "null", `{}`, reconcileBody + `{}`,
		strings.Replace(reconcileBody, "dry-run", "apply", 1),
		strings.TrimSuffix(reconcileBody, "}") + `,"tenantID":"` + managedTenant + `"}`,
		strings.TrimSuffix(reconcileBody, "}") + `,"actor":"` + managedActor + `"}`,
		strings.TrimSuffix(reconcileBody, "}") + `,"limit":5}`,
		strings.TrimSuffix(reconcileBody, "}") + `,"cursor":"synthetic-native-page"}`,
		strings.TrimSuffix(reconcileBody, "}") + `,"cursor":null}`,
		strings.Replace(reconcileBody, `"limit":5`, `"limit":501`, 1),
	} {
		f.Add(body)
	}
	f.Fuzz(func(t *testing.T, body string) {
		if len(body) > 4097 {
			return
		}
		fixture := newReconcileTransportFixture(t)
		w := managedServe(fixture.handler(t, nil), fixture.request(body))
		if len(fixture.requests) == 0 {
			if w.Code == http.StatusOK || len(fixture.base.backend.requests) != 0 {
				t.Fatal("rejected selector produced native success or consumed quota")
			}
			return
		}
		if len(fixture.requests) != 1 || fixture.rateCalls != 1 || len(fixture.base.backend.requests) != 1 {
			t.Fatal("one bounded body produced more than one native invocation or admission")
		}

		// Decode members independently so escaped duplicate names and unknown
		// owner fields cannot disappear into encoding/json's map overwrite.
		decoder := json.NewDecoder(strings.NewReader(body))
		opening, err := decoder.Token()
		if err != nil || opening != json.Delim('{') || len(body) > 4096 {
			t.Fatal("native invocation accepted a non-object or over-budget body")
		}
		members := make(map[string]json.RawMessage)
		for decoder.More() {
			token, err := decoder.Token()
			if err != nil {
				t.Fatal("native invocation accepted malformed JSON members")
			}
			name, ok := token.(string)
			if !ok {
				t.Fatal("native invocation accepted a non-string member name")
			}
			if _, duplicate := members[name]; duplicate {
				t.Fatal("native invocation accepted duplicate selector members")
			}
			switch name {
			case "connectionID", "expectedVersion", "mode", "limit", "cursor":
			default:
				t.Fatal("native invocation accepted an undeclared field or owner authority")
			}
			var value json.RawMessage
			if err := decoder.Decode(&value); err != nil {
				t.Fatal("native invocation accepted an invalid member value")
			}
			members[name] = value
		}
		closing, err := decoder.Token()
		if err != nil || closing != json.Delim('}') {
			t.Fatal("native invocation accepted an incomplete body")
		}
		if _, err := decoder.Token(); err != io.EOF {
			t.Fatal("native invocation accepted trailing JSON")
		}
		var selector scim.ConnectionReconcileRequest
		var mode string
		if json.Unmarshal(members["connectionID"], &selector.ConnectionID) != nil ||
			json.Unmarshal(members["expectedVersion"], &selector.ExpectedVersion) != nil ||
			json.Unmarshal(members["limit"], &selector.Limit) != nil ||
			json.Unmarshal(members["mode"], &mode) != nil || mode != "dry-run" {
			t.Fatal("native invocation accepted missing or ill-typed required selector values")
		}
		if raw, present := members["cursor"]; present {
			var cursor *string
			if json.Unmarshal(raw, &cursor) != nil || cursor == nil {
				t.Fatal("native invocation accepted a non-string cursor")
			}
			selector.Cursor = *cursor
		}
		selector.Mode = scim.ConnectionReconcileDryRun
		if selector.Validate(fixture.config.Limits) != nil || selector.Limit > 500 || len(selector.Cursor) > 512 || fixture.requests[0] != selector {
			t.Fatal("native invocation changed closed selector values or exceeded their effective budget")
		}
		if fixture.result.Validate(selector, fixture.config.Limits) != nil {
			if w.Code != http.StatusServiceUnavailable || w.Body.String() != `{"error":"unavailable"}` {
				t.Fatal("mismatched synthetic native observation became successful reconciliation")
			}
			return
		}
		want := `{"result":{"tenantID":"` + managedTenant + `","organizationID":"` + managedOrganization + `","providerID":"managed-provider","connectionID":"` + managedConnection + `","connectionVersion":7,"mode":"dry-run","examined":5,"counts":{"create":1,"update":1,"suspend":1,"remove":1,"conflict":1}}}`
		if w.Code != http.StatusOK || w.Body.String() != want || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("accepted selector did not preserve the exact credential-free dry-run observation")
		}
	})
}
