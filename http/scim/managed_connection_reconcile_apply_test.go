package scimhttp_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	scimhttp "github.com/faustbrian/go-identity/http/scim"
	"github.com/faustbrian/go-identity/session"
	jsonschema "github.com/faustbrian/go-json-schema/v2"
	scim "github.com/faustbrian/go-scim"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
)

const reconcileApplyBody = `{"connectionID":"` + managedConnection + `","expectedVersion":7,"mode":"apply","limit":1}`

// Positive compile-time binding to the actual published native selection.
// Native execution/authority acceptance belongs to the PostgreSQL/Reference tests.
var _ scimhttp.ManagedConnectionCookieReconciler = (*scimpostgres.ManagedConnectionCookieReconciler)(nil)
var _ func(*scimpostgres.ManagedConnectionService, []session.CSRFKey) (*scimpostgres.ManagedConnectionCookieReconciler, error) = scimpostgres.NewManagedConnectionCookieMembershipWithdrawalReconciler

func newReconcileApplyFixture(t *testing.T) *reconcileTransportFixture {
	t.Helper()
	f := newReconcileTransportFixture(t)
	f.config.MembershipWithdrawal = true
	f.result.Mode, f.result.Examined = scim.ConnectionReconcileApply, 1
	f.result.Counts = scim.ConnectionReconcileCounts{Remove: 1}
	return f
}

// This is an HTTP custody test, not a substitute for the native PostgreSQL
// commit/recovery acceptance. The supplied native observation is projected only.
func TestManagedConnectionReconcileApplyPreservesOriginalCookieAndKey(t *testing.T) {
	f := newReconcileApplyFixture(t)
	middleware := []identityhttp.MiddlewareDescriptor{{Owner: "scim", Middleware: identityhttp.Middleware{
		Name: "detached-apply-metadata", Phase: identityhttp.MiddlewareBeforeAuth, Order: 1,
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
	var first string
	for attempt := range 2 {
		w := managedServe(handler, f.request(reconcileApplyBody))
		if w.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
		}
		var body struct {
			Result struct {
				Mode                 string            `json:"mode"`
				Examined             uint32            `json:"examined"`
				Counts               map[string]uint32 `json:"counts"`
				NextCursor           string            `json:"nextCursor"`
				ReconciliationCursor string            `json:"reconciliationCursor"`
			} `json:"result"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if body.Result.Mode != "apply" || body.Result.Examined != 1 || len(body.Result.Counts) != 5 || body.Result.Counts["remove"] != 1 ||
			body.Result.Counts["create"] != 0 || body.Result.Counts["update"] != 0 || body.Result.Counts["suspend"] != 0 || body.Result.Counts["conflict"] != 0 || body.Result.NextCursor != "" || body.Result.ReconciliationCursor != "" {
			t.Fatal("transport changed the exact native committed-withdrawal observation")
		}
		if attempt == 0 {
			first = w.Body.String()
		} else if w.Body.String() != first {
			t.Fatal("same-key native observation changed on replay")
		}
		if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Set-Cookie") != "" || w.Header().Get("WWW-Authenticate") != "" ||
			strings.Contains(w.Body.String(), reconcileCookie) || strings.Contains(w.Body.String(), reconcileCSRF) || strings.Contains(w.Body.String(), "original-reconcile-key") {
			t.Fatal("Apply disclosed credentials/key or permitted caching")
		}
	}
	key, err := identity.NewIdempotencyKey([]byte("original-reconcile-key"))
	if err != nil {
		t.Fatal(err)
	}
	want, _ := key.Digest([32]byte{9})
	if f.rateCalls != 2 || len(f.requests) != 2 {
		t.Fatal("Apply bypassed shared rate or duplicated native invocation")
	}
	for i, selector := range f.requests {
		got, err := f.keys[i].Digest([32]byte{9})
		if err != nil || got != want || selector.Mode != scim.ConnectionReconcileApply || selector.Limit != 1 || selector.Cursor != "" || selector.ConnectionID != managedConnection || selector.ExpectedVersion != 7 {
			t.Fatal("Apply replaced the original selected request/key")
		}
	}
}

func TestManagedConnectionReconcileApplyRejectsUnselectedAndUnsupportedInput(t *testing.T) {
	for name, body := range map[string]string{
		"dry-run":      strings.Replace(reconcileApplyBody, "apply", "dry-run", 1),
		"larger-page":  strings.Replace(reconcileApplyBody, `"limit":1`, `"limit":2`, 1),
		"continuation": strings.TrimSuffix(reconcileApplyBody, "}") + `,"cursor":"not-an-original"}`,
		"authority":    strings.TrimSuffix(reconcileApplyBody, "}") + `,"actor":"` + managedActor + `"}`,
	} {
		t.Run(name, func(t *testing.T) {
			f := newReconcileApplyFixture(t)
			w := managedServe(f.handler(t, nil), f.request(body))
			if w.Code != http.StatusBadRequest || f.rateCalls != 0 || len(f.requests) != 0 || len(f.base.backend.requests) != 0 {
				t.Fatal("unsupported Apply reached native or quota admission")
			}
		})
	}
	f := newReconcileTransportFixture(t)
	w := managedServe(f.handler(t, nil), f.request(reconcileApplyBody))
	if w.Code != http.StatusBadRequest || f.rateCalls != 0 || len(f.requests) != 0 {
		t.Fatal("default DryRun profile enabled Apply")
	}
}

func TestManagedConnectionReconcileApplyPreservesNativeFailureAndNoResult(t *testing.T) {
	for _, kind := range []string{"unknown", "conflict", "forbidden", "wrong-mode", "empty-result", "unproved-count", "cursor"} {
		t.Run(kind, func(t *testing.T) {
			f := newReconcileApplyFixture(t)
			want := http.StatusServiceUnavailable
			switch kind {
			case "unknown":
				f.nativeError = identity.UnknownCommitError{}
			case "conflict":
				f.nativeError = identity.ConflictError{}
				want = http.StatusConflict
			case "forbidden":
				f.nativeError = identity.ForbiddenError{}
				want = http.StatusForbidden
			case "wrong-mode":
				f.result.Mode = scim.ConnectionReconcileDryRun
			case "empty-result":
				f.result.Examined = 0
				f.result.Counts = scim.ConnectionReconcileCounts{}
			case "unproved-count":
				f.result.Counts = scim.ConnectionReconcileCounts{Conflict: 1}
			case "cursor":
				f.result.ReconciliationCursor = "unconfirmed-do-not-return"
			}
			handler := f.handler(t, nil)
			for range 2 {
				w := managedServe(handler, f.request(reconcileApplyBody))
				if w.Code != want || strings.Contains(w.Body.String(), "result") || strings.Contains(w.Body.String(), "Cursor") || strings.Contains(w.Body.String(), "unconfirmed") {
					t.Fatal("native failure looked like a confirmed withdrawal", w.Code, w.Body.String())
				}
			}
			if len(f.keys) != 2 {
				t.Fatal("native failure was not retried through original owner")
			}
			a, _ := f.keys[0].Digest([32]byte{9})
			b, _ := f.keys[1].Digest([32]byte{9})
			if a != b {
				t.Fatal("unknown/error changed the original native key")
			}
		})
	}
}

func TestManagedConnectionReconcileApplyRetainsBrowserProofAndSharedRate(t *testing.T) {
	for _, kind := range []string{"origin", "cookie", "csrf", "bearer", "missing-key", "duplicate-key", "limited", "rate-unavailable", "invalid-actor"} {
		t.Run(kind, func(t *testing.T) {
			f := newReconcileApplyFixture(t)
			r := f.request(reconcileApplyBody)
			want := http.StatusBadRequest
			switch kind {
			case "origin":
				r.Header.Set("Origin", "https://other.example")
				want = http.StatusForbidden
			case "cookie":
				r.Header.Del("Cookie")
				want = http.StatusUnauthorized
			case "csrf":
				r.Header.Set("X-CSRF-Token", "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA")
				want = http.StatusForbidden
			case "bearer":
				r.Header.Set("Authorization", "Bearer forbidden")
			case "missing-key":
				r.Header.Del("Idempotency-Key")
			case "duplicate-key":
				r.Header.Add("Idempotency-Key", "replacement")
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
			if w.Code != want || len(f.requests) != 0 || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("WWW-Authenticate") != "" || strings.Contains(w.Body.String(), "result") {
				t.Fatal("selected Apply weakened original proof or quota admission", w.Code, want)
			}
			if kind == "limited" && w.Header().Get("Retry-After") != "2" {
				t.Fatal("shared rate limit lost bounded retry")
			}
			if kind == "rate-unavailable" && w.Header().Get("Retry-After") != "" {
				t.Fatal("unknown rate outcome fabricated retry")
			}
		})
	}
}

func TestManagedConnectionReconcileApplyWireIsExactSelectedProfile(t *testing.T) {
	f := newReconcileApplyFixture(t)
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
	validate(request, reconcileApplyBody, true)
	validate(request, strings.Replace(reconcileApplyBody, "apply", "dry-run", 1), false)
	validate(request, strings.Replace(reconcileApplyBody, `"limit":1`, `"limit":2`, 1), false)
	validate(request, strings.TrimSuffix(reconcileApplyBody, "}")+`,"cursor":"next"}`, false)
	w := managedServe(handler, f.request(reconcileApplyBody))
	if w.Code != http.StatusOK {
		t.Fatal(w.Code, w.Body.String())
	}
	response := op.Responses["200"].Content["application/json"].Schema
	validate(response, w.Body.String(), true)
	validate(response, strings.Replace(w.Body.String(), `"remove":1`, `"remove":0`, 1), false)
	validate(response, strings.TrimSuffix(w.Body.String(), "}}")+`,"reconciliationCursor":"fake"}}`, false)
}
