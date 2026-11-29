package scimhttp_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
	scimpostgres "github.com/faustbrian/go-scim/postgres"
)

const managedConnectionDeletePath = "/v1/scim/connection-delete"
const managedConnectionDeleteBody = `{"connectionID":"` + managedConnection + `","expectedVersion":7}`
const managedConnectionDeleteCookie = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCA"
const managedConnectionDeleteCSRF = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
const managedConnectionDeleteCascade = "AAAAAAAAAAAAAAAAAAAABg"
const managedConnectionDeleteCommand = "AAAAAAAAAAAAAAAAAAAABw"
const managedConnectionDeletePending = `{"deletion":{"localAuthorityDenied":true,"cascade":{"cascadeID":"` + managedConnectionDeleteCascade + `","generation":3,"status":"deletion-pending","externalLimitations":[]}}}`

var _ = scimhttp.ManagedConnectionDeleteConfig{Deleter: (*scimpostgres.ManagedConnectionCookieDeleter)(nil)}

// This seam observes transport custody, not native transactional authority or
// durable retry recovery, which the real PostgreSQL owner proves separately.
type managedConnectionDeleteOwner struct {
	rate   func(context.Context, organization.Authentication, session.CSRFToken) (identity.UserID, error)
	remove func(context.Context, scimpostgres.ConnectionDeleteRequest, session.CSRFToken) (scim.ConnectionDeleteResult, error)
}

func (o *managedConnectionDeleteOwner) ConnectionDeleteCookieRateActor(ctx context.Context, auth organization.Authentication, token session.CSRFToken) (identity.UserID, error) {
	return o.rate(ctx, auth, token)
}

func (o *managedConnectionDeleteOwner) ConnectionDeleteCookie(ctx context.Context, request scimpostgres.ConnectionDeleteRequest, token session.CSRFToken) (scim.ConnectionDeleteResult, error) {
	return o.remove(ctx, request, token)
}

type managedConnectionDeleteFixture struct {
	base        *managedCreateFixture
	config      scimhttp.ManagedConnectionDeleteConfig
	owner       *managedConnectionDeleteOwner
	rateCalls   int
	contexts    []context.Context
	requests    []scimpostgres.ConnectionDeleteRequest
	result      scim.ConnectionDeleteResult
	nativeError error
}

func newManagedConnectionDeleteFixture(t *testing.T) *managedConnectionDeleteFixture {
	t.Helper()
	f := &managedConnectionDeleteFixture{base: newManagedCreateFixture(t), owner: &managedConnectionDeleteOwner{}}
	cookie, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-delete_session", SameSite: http.SameSiteStrictMode})
	if err != nil {
		t.Fatal(err)
	}
	key, err := session.NewCSRFKey(1, []byte(strings.Repeat("d", 32)))
	if err != nil {
		t.Fatal(err)
	}
	binding := session.CSRFBinding{TenantID: managedTenant, SessionID: "delete-session", SessionVersion: 1}
	original, err := session.ParseCSRFToken(managedConnectionDeleteCSRF)
	if err != nil {
		t.Fatal(err)
	}
	state, err := original.Digest(key, binding)
	if err != nil {
		t.Fatal(err)
	}
	checkCustody := func(ctx context.Context, auth organization.Authentication, token session.CSRFToken) error {
		t.Helper()
		deadline, ok := ctx.Deadline()
		if !ok || ctx.Err() != nil || time.Until(deadline) > time.Second {
			t.Fatal("native deletion did not receive a live bounded request context")
		}
		if auth.TenantID != managedTenant || auth.Bearer.Token() != managedConnectionDeleteCookie {
			t.Fatal("native deletion lost the original tenant or session cookie")
		}
		if state.Check(binding, token, key) != nil {
			return identity.ForbiddenError{}
		}
		return nil
	}
	f.owner.rate = func(ctx context.Context, auth organization.Authentication, token session.CSRFToken) (identity.UserID, error) {
		f.rateCalls++
		f.contexts = append(f.contexts, ctx)
		if err := checkCustody(ctx, auth, token); err != nil {
			return "", err
		}
		return managedActor, nil
	}
	f.owner.remove = func(ctx context.Context, request scimpostgres.ConnectionDeleteRequest, token session.CSRFToken) (scim.ConnectionDeleteResult, error) {
		if f.rateCalls != len(f.requests)+1 || len(f.base.backend.requests) < f.rateCalls {
			t.Fatal("native deletion preceded current cookie actor and shared quota admission")
		}
		if ctx != f.contexts[len(f.contexts)-1] {
			t.Fatal("native deletion escaped the authenticated bounded request lifetime")
		}
		if err := checkCustody(ctx, request.Authentication, token); err != nil {
			t.Fatal("native deletion lost the raw stored synchronizer")
		}
		f.requests = append(f.requests, request)
		return f.result, f.nativeError
	}
	f.result = scim.ConnectionDeleteResult{Deletion: scim.ConnectionDeletion{
		LocalAuthorityDenied: true,
		Cascade:              organization.LifecycleCascadeResult{CascadeID: managedConnectionDeleteCascade, Generation: 3, Status: organization.CascadeDeletionPending},
	}}
	f.config = scimhttp.ManagedConnectionDeleteConfig{
		Network: f.base.config.Network, Cookie: cookie, TrustedOrigins: []identityhttp.Origin{"https://tenant.example"},
		Deleter: f.owner, AdminRate: f.base.config.AdminRate, MaximumDuration: time.Second,
	}
	return f
}

func (f *managedConnectionDeleteFixture) router(t *testing.T) (http.Handler, identityhttp.OpenAPIDocument) {
	t.Helper()
	feature, err := scimhttp.NewManagedConnectionDeleteFeature(f.config)
	if err != nil {
		t.Fatal(err)
	}
	operations, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	return protocolRouter(t, f.config.Network, operations)
}

func (f *managedConnectionDeleteFixture) request(body string) *http.Request {
	r := f.base.request(body)
	r.URL.Path, r.RequestURI = managedConnectionDeletePath, managedConnectionDeletePath
	r.Header.Del("Authorization")
	r.Header.Del("Idempotency-Key")
	r.Header.Set("Origin", "https://tenant.example")
	r.Header.Set("X-CSRF-Token", managedConnectionDeleteCSRF)
	r.AddCookie(&http.Cookie{Name: "__Host-delete_session", Value: managedConnectionDeleteCookie})
	return r
}

func TestManagedConnectionDeletePreservesNativeSelectorAndPendingProjection(t *testing.T) {
	f := newManagedConnectionDeleteFixture(t)
	handler, _ := f.router(t)
	w := managedServe(handler, f.request(managedConnectionDeleteBody))
	if w.Code != http.StatusOK || w.Body.String() != managedConnectionDeletePending {
		t.Fatalf("native local denial was not projected as exact pending deletion: status %d, body %s", w.Code, w.Body.String())
	}
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" || w.Header().Get("Set-Cookie") != "" {
		t.Fatal("deletion response lost safe headers or changed the session")
	}
	if f.rateCalls != 1 || len(f.requests) != 1 || len(f.base.backend.requests) != 1 {
		t.Fatal("deletion did not use one current actor check, one shared debit and one native mutation")
	}
	if f.requests[0].Selector != (scim.ConnectionDeleteRequest{ConnectionID: managedConnection, ExpectedVersion: 7}) {
		t.Fatal("native deletion did not receive the exact connection/version selector")
	}
}

func TestManagedConnectionDeleteRejectsMalformedSelectionBeforeProtectedEffects(t *testing.T) {
	for _, body := range []string{
		"", `{`, `null`, `{}`, `[]`, managedConnectionDeleteBody + `{}`,
		strings.Replace(managedConnectionDeleteBody, `"connectionID":`, `"ConnectionID":`, 1),
		strings.Replace(managedConnectionDeleteBody, `"connectionID":`, `"connectionID":"`+managedConnection+`","connectionID":`, 1),
		strings.Replace(managedConnectionDeleteBody, `"connectionID":`, `"connection\u0049D":"`+managedConnection+`","connectionID":`, 1),
		strings.Replace(managedConnectionDeleteBody, `"connectionID":`, `"actor":"override","connectionID":`, 1),
		strings.Replace(managedConnectionDeleteBody, managedConnection, "not-an-id", 1),
		strings.Replace(managedConnectionDeleteBody, `"expectedVersion":7`, `"expectedVersion":7,"expectedVersion":7`, 1),
		strings.Replace(managedConnectionDeleteBody, `"expectedVersion":7`, `"expectedVersion":0`, 1),
		strings.Replace(managedConnectionDeleteBody, `"expectedVersion":7`, `"expectedVersion":-1`, 1),
		strings.Replace(managedConnectionDeleteBody, `"expectedVersion":7`, `"expectedVersion":7.0`, 1),
		strings.Replace(managedConnectionDeleteBody, `"expectedVersion":7`, `"expectedVersion":"7"`, 1),
		strings.Replace(managedConnectionDeleteBody, `"expectedVersion":7`, `"expectedVersion":null`, 1),
		strings.Replace(managedConnectionDeleteBody, `"expectedVersion":7`, `"expectedVersion":18446744073709551615`, 1),
		strings.Replace(managedConnectionDeleteBody, `"expectedVersion":7`, `"expectedVersion":18446744073709551616`, 1),
	} {
		t.Run(body, func(t *testing.T) {
			f := newManagedConnectionDeleteFixture(t)
			handler, _ := f.router(t)
			w := managedServe(handler, f.request(body))
			if w.Code != http.StatusBadRequest || f.rateCalls != 0 || len(f.base.backend.requests) != 0 || len(f.requests) != 0 {
				t.Fatalf("malformed selector reached authentication, quota or mutation: status %d", w.Code)
			}
		})
	}
}

func TestManagedConnectionDeleteRejectsAlternateChannelsBeforeProtectedEffects(t *testing.T) {
	for _, mode := range []string{"query", "empty-query", "caller-key", "empty-caller-key", "bearer", "empty-bearer", "trailer", "missing-cookie", "duplicate-cookie", "missing-origin", "wrong-origin", "duplicate-origin", "referer-only", "plaintext", "missing-csrf", "malformed-csrf", "duplicate-csrf"} {
		t.Run(mode, func(t *testing.T) {
			f := newManagedConnectionDeleteFixture(t)
			r := f.request(managedConnectionDeleteBody)
			want := http.StatusBadRequest
			switch mode {
			case "query":
				r.URL.RawQuery = "connectionID=" + managedConnection
				r.RequestURI = r.URL.RequestURI()
			case "empty-query":
				r.URL.ForceQuery = true
				r.RequestURI = r.URL.RequestURI()
			case "caller-key":
				r.Header.Set("Idempotency-Key", "must-not-create-another-owner")
			case "empty-caller-key":
				r.Header["Idempotency-Key"] = []string{""}
			case "bearer":
				r.Header.Set("Authorization", "Bearer "+f.base.base.token)
			case "empty-bearer":
				r.Header["Authorization"] = []string{""}
			case "trailer":
				r.Trailer = http.Header{"X-CSRF-Token": []string{managedConnectionDeleteCSRF}}
			case "missing-cookie":
				r.Header.Del("Cookie")
				want = http.StatusUnauthorized
			case "duplicate-cookie":
				r.AddCookie(&http.Cookie{Name: "__Host-delete_session", Value: managedConnectionDeleteCookie})
				want = http.StatusUnauthorized
			case "missing-origin", "referer-only":
				r.Header.Del("Origin")
				if mode == "referer-only" {
					r.Header.Set("Referer", "https://tenant.example/settings")
				}
				want = http.StatusForbidden
			case "wrong-origin":
				r.Header.Set("Origin", "https://attacker.example")
				want = http.StatusForbidden
			case "duplicate-origin":
				r.Header.Add("Origin", "https://tenant.example")
				want = http.StatusBadRequest
			case "plaintext":
				r.TLS = nil
				want = http.StatusForbidden
			case "missing-csrf":
				r.Header.Del("X-CSRF-Token")
				want = http.StatusForbidden
			case "malformed-csrf":
				r.Header.Set("X-CSRF-Token", "not-a-stored-synchronizer")
				want = http.StatusForbidden
			case "duplicate-csrf":
				r.Header.Add("X-CSRF-Token", managedConnectionDeleteCSRF)
				want = http.StatusBadRequest
			}
			handler, _ := f.router(t)
			w := managedServe(handler, r)
			if w.Code != want || f.rateCalls != 0 || len(f.base.backend.requests) != 0 || len(f.requests) != 0 {
				t.Fatalf("forbidden channel reached native authority, quota or mutation: status %d want %d", w.Code, want)
			}
			if w.Header().Get("WWW-Authenticate") != "" {
				t.Fatal("cookie-only route advertised bearer fallback")
			}
		})
	}
}

func TestManagedConnectionDeleteChecksStoredSynchronizerBeforeQuota(t *testing.T) {
	f := newManagedConnectionDeleteFixture(t)
	r := f.request(managedConnectionDeleteBody)
	r.Header.Set("X-CSRF-Token", "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA")
	handler, _ := f.router(t)
	w := managedServe(handler, r)
	if w.Code != http.StatusForbidden || f.rateCalls != 1 || len(f.base.backend.requests) != 0 || len(f.requests) != 0 {
		t.Fatal("unmatched stored synchronizer reached quota or native deletion")
	}
}

func TestManagedConnectionDeleteRechecksCurrentNativeRateActorBeforeQuota(t *testing.T) {
	for _, tc := range []struct {
		name  string
		actor identity.UserID
		err   error
		code  int
	}{
		{"inactive cookie session", "", identity.ForbiddenError{}, http.StatusForbidden},
		{"unavailable session", "", identity.UnavailableError{}, http.StatusServiceUnavailable},
		{"malformed actor", "not-an-actor", nil, http.StatusServiceUnavailable},
		{"missing actor", "", nil, http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newManagedConnectionDeleteFixture(t)
			f.owner.rate = func(context.Context, organization.Authentication, session.CSRFToken) (identity.UserID, error) {
				f.rateCalls++
				return tc.actor, tc.err
			}
			handler, _ := f.router(t)
			w := managedServe(handler, f.request(managedConnectionDeleteBody))
			if w.Code != tc.code || f.rateCalls != 1 || len(f.base.backend.requests) != 0 || len(f.requests) != 0 {
				t.Fatal("missing current authenticated cookie actor reached quota or mutation")
			}
		})
	}
}

func TestManagedConnectionDeleteWithholdsSuccessAfterRequestCancellation(t *testing.T) {
	f := newManagedConnectionDeleteFixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	remove := f.owner.remove
	f.owner.remove = func(ctx context.Context, request scimpostgres.ConnectionDeleteRequest, token session.CSRFToken) (scim.ConnectionDeleteResult, error) {
		result, err := remove(ctx, request, token)
		cancel()
		return result, err
	}
	handler, _ := f.router(t)
	w := managedServe(handler, f.request(managedConnectionDeleteBody).WithContext(ctx))
	if w.Code != http.StatusServiceUnavailable || w.Body.String() != `{"error":"unavailable"}` || len(f.requests) != 1 {
		t.Fatal("cancelled request disclosed deletion success")
	}
}

func TestManagedConnectionDeleteRetriesUseOneFreshSharedAdminDebit(t *testing.T) {
	f := newManagedConnectionDeleteFixture(t)
	createHandler, _ := f.base.router(t)
	if w := managedServe(createHandler, f.base.request(managedCreateBody)); w.Code != http.StatusOK {
		t.Fatal("shared quota comparison create failed")
	}
	handler, _ := f.router(t)
	for range 2 {
		w := managedServe(handler, f.request(managedConnectionDeleteBody))
		if w.Code != http.StatusOK || w.Body.String() != managedConnectionDeletePending {
			t.Fatal("exact deletion repeat lost the original pending cascade")
		}
	}
	if len(f.requests) != 2 || f.requests[0].Selector != f.requests[1].Selector || len(f.base.backend.requests) != 3 {
		t.Fatal("retry bypassed native ownership or duplicated shared quota admission")
	}
	first := f.base.backend.requests[0]
	if len(first.Requests) != 3 {
		t.Fatal("comparison create did not use the canonical three-bucket atomic admission")
	}
	for i, admission := range f.base.backend.requests[1:] {
		if admission.CommandID == "" || admission.CommandID == first.CommandID || len(admission.Requests) != 3 {
			t.Fatal("deletion did not use a fresh single three-bucket atomic admission")
		}
		if i == 1 && admission.CommandID == f.base.backend.requests[1].CommandID {
			t.Fatal("exact retry reused its earlier quota debit")
		}
		for j, bucket := range admission.Requests {
			before := first.Requests[j]
			if bucket.Key != before.Key || bucket.Cost != 1 || bucket.Policy.ID() != before.Policy.ID() || bucket.Policy.Capacity() != before.Policy.Capacity() || bucket.Policy.Period() != before.Policy.Period() {
				t.Fatal("deletion split from the shared create actor, tenant or IP budget")
			}
		}
	}
}

func TestManagedConnectionDeleteQuotaFailuresNeverReachMutation(t *testing.T) {
	for _, mode := range []string{"limited", "unavailable", "unknown", "audit-failed"} {
		t.Run(mode, func(t *testing.T) {
			f := newManagedConnectionDeleteFixture(t)
			f.base.backend.mode = mode
			wantStatus, wantBody := http.StatusServiceUnavailable, `{"error":"unavailable"}`
			if mode == "limited" {
				wantStatus, wantBody = http.StatusTooManyRequests, `{"error":"rate_limited"}`
			}
			if mode == "audit-failed" {
				f.base.backend.mode, f.base.auditFailure = "limited", true
			}
			handler, _ := f.router(t)
			w := managedServe(handler, f.request(managedConnectionDeleteBody))
			if w.Code != wantStatus || w.Body.String() != wantBody || f.rateCalls != 1 || len(f.base.backend.requests) != 1 || len(f.requests) != 0 {
				t.Fatalf("quota failure became a mutation or unredacted response: status %d", w.Code)
			}
			if mode == "limited" && w.Header().Get("Retry-After") != "2" {
				t.Fatal("audited shared quota denial lost bounded ceiling Retry-After")
			}
		})
	}
}

func TestManagedConnectionDeleteMapsTypedNativeFailuresWithoutSuccess(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		code int
		body string
	}{
		{"conflict", identity.ConflictError{CommandID: managedConnectionDeleteCommand}, 409, `{"error":"conflict","commandID":"` + managedConnectionDeleteCommand + `"}`},
		{"wrapped conflict", fmt.Errorf("private native detail: %w", identity.ConflictError{CommandID: managedConnectionDeleteCommand}), 409, `{"error":"conflict","commandID":"` + managedConnectionDeleteCommand + `"}`},
		{"unknown commit", identity.UnknownCommitError{CommandID: managedConnectionDeleteCommand}, 503, `{"error":"outcome_unknown","commandID":"` + managedConnectionDeleteCommand + `"}`},
		{"wrapped unknown", fmt.Errorf("private native detail: %w", identity.UnknownCommitError{CommandID: managedConnectionDeleteCommand}), 503, `{"error":"outcome_unknown","commandID":"` + managedConnectionDeleteCommand + `"}`},
		{"invalid conflict ID", identity.ConflictError{CommandID: "private-invalid-id"}, 503, `{"error":"unavailable"}`},
		{"conflict before admission", identity.ConflictError{}, 409, `{"error":"conflict"}`},
		{"invalid unknown ID", identity.UnknownCommitError{CommandID: "private-invalid-id"}, 503, `{"error":"unavailable"}`},
		{"missing unknown ID", identity.UnknownCommitError{}, 503, `{"error":"unavailable"}`},
		{"untyped diagnostic", errors.New("private native detail"), 503, `{"error":"unavailable"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newManagedConnectionDeleteFixture(t)
			f.nativeError = tc.err
			handler, _ := f.router(t)
			w := managedServe(handler, f.request(managedConnectionDeleteBody))
			if w.Code != tc.code || w.Body.String() != tc.body || len(f.requests) != 1 {
				t.Fatalf("native failure lost typed redacted mapping or became success: status %d, body %s", w.Code, w.Body.String())
			}
		})
	}
}

func TestManagedConnectionDeleteRejectsInvalidDetachedNativeResults(t *testing.T) {
	for _, mode := range []string{"zero", "authority-not-denied", "invalid-id", "zero-generation", "invalid-status", "unrelated-status", "unregistered-consumer", "unregistered-code"} {
		t.Run(mode, func(t *testing.T) {
			f := newManagedConnectionDeleteFixture(t)
			switch mode {
			case "zero":
				f.result = scim.ConnectionDeleteResult{}
			case "authority-not-denied":
				f.result.Deletion.LocalAuthorityDenied = false
			case "invalid-id":
				f.result.Deletion.Cascade.CascadeID = "private-native-id"
			case "zero-generation":
				f.result.Deletion.Cascade.Generation = 0
			case "invalid-status":
				f.result.Deletion.Cascade.Status = organization.LifecycleCascadeStatus(255)
			case "unrelated-status":
				f.result.Deletion.Cascade.Status = organization.CascadeActive
			case "unregistered-consumer":
				f.result.Deletion.Cascade.ExternalLimitations = []organization.CascadeExternalLimitation{{ConsumerID: "private-provider-detail", Code: organization.CascadeExternalOutcomeUnknown}}
			case "unregistered-code":
				f.result.Deletion.Cascade.ExternalLimitations = []organization.CascadeExternalLimitation{{ConsumerID: "scim", Code: organization.CascadeExternalLimitationCode(255)}}
			}
			handler, _ := f.router(t)
			w := managedServe(handler, f.request(managedConnectionDeleteBody))
			if w.Code != http.StatusServiceUnavailable || w.Body.String() != `{"error":"unavailable"}` {
				t.Fatal("invalid detached result disclosed deletion success or private native data")
			}
		})
	}
}

func TestManagedConnectionDeleteDistinguishesUnknownCleanupFromUnknownCommit(t *testing.T) {
	f := newManagedConnectionDeleteFixture(t)
	f.result.Deletion.Cascade.Status = organization.CascadeUnknown
	handler, _ := f.router(t)
	w := managedServe(handler, f.request(managedConnectionDeleteBody))
	want := strings.Replace(managedConnectionDeletePending, `"deletion-pending"`, `"outcome-unknown"`, 1)
	if w.Code != http.StatusOK || w.Body.String() != want {
		t.Fatalf("confirmed local denial with unknown cleanup was misrepresented: status %d, body %s", w.Code, w.Body.String())
	}
}

func TestManagedConnectionDeleteSelectedOpenAPIIsClosedAndCookieOnly(t *testing.T) {
	f := newManagedConnectionDeleteFixture(t)
	handler, document := f.router(t)
	var wire struct {
		Paths map[string]map[string]struct {
			OperationID string `json:"operationId"`
			Parameters  []struct {
				Name     string `json:"name"`
				In       string `json:"in"`
				Required bool   `json:"required"`
			} `json:"parameters"`
			Security    []map[string][]string `json:"security"`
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
		Components struct {
			SecuritySchemes map[string]struct {
				Type string `json:"type"`
				In   string `json:"in"`
				Name string `json:"name"`
			} `json:"securitySchemes"`
		} `json:"components"`
	}
	if err := json.Unmarshal(document.JSON(), &wire); err != nil {
		t.Fatal(err)
	}
	op := wire.Paths[managedConnectionDeletePath]["post"]
	if len(wire.Paths) != 1 || len(wire.Paths[managedConnectionDeletePath]) != 1 || op.OperationID != "identity.scim.connection-delete" {
		t.Fatal("selected deletion advertised another operation or omitted its exact POST")
	}
	if len(op.Security) != 1 || len(op.Security[0]) != 1 {
		t.Fatal("deletion advertised alternate authentication")
	}
	for name := range op.Security[0] {
		scheme := wire.Components.SecuritySchemes[name]
		if scheme.Type != "apiKey" || scheme.In != "cookie" || scheme.Name != "__Host-delete_session" {
			t.Fatal("deletion did not advertise the configured session cookie")
		}
	}
	requiredHeaders := map[string]bool{"Origin": false, "X-CSRF-Token": false}
	for _, parameter := range op.Parameters {
		if _, ok := requiredHeaders[parameter.Name]; !ok || parameter.In != "header" || !parameter.Required {
			t.Fatal("deletion advertised caller idempotency, query or alternate authentication input")
		}
		requiredHeaders[parameter.Name] = true
	}
	if len(op.Parameters) != 2 || !requiredHeaders["Origin"] || !requiredHeaders["X-CSRF-Token"] {
		t.Fatal("deletion omitted exact Origin or stored synchronizer header")
	}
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
			t.Fatalf("selected deletion schema accepted=%t, want=%t: %v", result.Valid, want, err)
		}
	}
	requestSchema := op.RequestBody.Content["application/json"].Schema
	validate(requestSchema, managedConnectionDeleteBody, true)
	validate(requestSchema, strings.Replace(managedConnectionDeleteBody, `"connectionID":`, `"actor":"override","connectionID":`, 1), false)
	w := managedServe(handler, f.request(managedConnectionDeleteBody))
	if w.Code != http.StatusOK {
		t.Fatal("selected deletion could not produce its documented success")
	}
	responseSchema := op.Responses["200"].Content["application/json"].Schema
	validate(responseSchema, w.Body.String(), true)
	validate(responseSchema, strings.Replace(managedConnectionDeletePending, `"localAuthorityDenied":true`, `"localAuthorityDenied":false`, 1), false)
	validate(responseSchema, strings.Replace(managedConnectionDeletePending, `"generation":3`, `"generation":0`, 1), false)
	validate(op.Responses["409"].Content["application/json"].Schema, `{"error":"conflict","commandID":"`+managedConnectionDeleteCommand+`"}`, true)
	validate(op.Responses["503"].Content["application/json"].Schema, `{"error":"outcome_unknown","commandID":"`+managedConnectionDeleteCommand+`"}`, true)
}
