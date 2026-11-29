package scimhttp_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	scimhttp "github.com/faustbrian/go-identity/http/scim"
	scim "github.com/faustbrian/go-scim"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
)

const managedUsersSearchPath = "/scim/v2/Users/.search"
const managedUsersSearchInput = `{"schemas":["urn:ietf:params:scim:api:messages:2.0:SearchRequest"],"filter":"userName eq \"list-person\"","sortBy":"userName","sortOrder":"descending","startIndex":1,"count":10,"attributes":["userName","meta"]}`

// The native execution port is the only protocol double. Native SearchRequest
// parsing, current authorization and the PostgreSQL snapshot have owner tests.
type managedUsersSearchExecutor struct{ *managedUsersExecutor }

func (e *managedUsersSearchExecutor) ExecuteManagedAdmittedUserSearch(ctx context.Context, tenant identity.TenantID, request scim.Request, admit scim.ProtocolAdmission) (scim.Response, error) {
	request.Body = bytes.Clone(request.Body)
	return e.ExecuteManagedAdmittedRead(ctx, tenant, request, admit)
}

var _ scimhttp.ManagedUsersSearchExecutor = (*scimpostgres.ManagedConnectionService)(nil)

type managedUsersSearchFixture struct {
	config   scimhttp.ManagedUsersSearchConfig
	executor *managedUsersSearchExecutor
	base     protocolFixture
}

func newManagedUsersSearchFixture() managedUsersSearchFixture {
	base := newProtocolFixture()
	executor := &managedUsersSearchExecutor{&managedUsersExecutor{client: base.executor.client, response: scim.Response{Status: 200, ContentType: "application/scim+json", Body: []byte(managedUsersListBody)}}}
	return managedUsersSearchFixture{base: base, executor: executor, config: scimhttp.ManagedUsersSearchConfig{Network: base.config.Network, Executor: executor, Rate: base.config.Rate, Limits: scim.DefaultLimits(), MaximumDuration: time.Second}}
}

func (f managedUsersSearchFixture) router(t *testing.T) (http.Handler, identityhttp.OpenAPIDocument) {
	t.Helper()
	feature, err := scimhttp.NewManagedUsersSearchFeature(f.config)
	if err != nil {
		t.Fatal(err)
	}
	operations, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	return protocolRouter(t, f.config.Network, operations)
}

func (f managedUsersSearchFixture) request(body string) *http.Request {
	return protocolRequest(http.MethodPost, managedUsersSearchPath, body)
}

func TestManagedUsersSearchTLSForwardsExactBodyAndReturnsNativeListResponse(t *testing.T) {
	f := newManagedUsersSearchFixture()
	handler, document := f.router(t)
	if f.executor.calls != 0 || f.base.backend.calls != 0 {
		t.Fatal("construction performed native or quota IO")
	}
	server := httptest.NewTLSServer(handler)
	defer server.Close()
	client := server.Client()
	defer client.CloseIdleConnections()
	r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL+managedUsersSearchPath, strings.NewReader(managedUsersSearchInput))
	if err != nil {
		t.Fatal(err)
	}
	r.Host = "directory.example"
	r.Header.Set("Authorization", "Bearer "+syntheticBearer)
	r.Header.Set("Content-Type", "application/scim+json; charset=utf-8")
	response, err := client.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	body, readErr := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	closeErr := response.Body.Close()
	if response.StatusCode != 200 || readErr != nil || closeErr != nil || string(body) != managedUsersListBody {
		t.Fatalf("native Search ListResponse did not survive TLS: status %d", response.StatusCode)
	}
	if response.Header.Get("Content-Type") != "application/scim+json" || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" || response.Header.Get("Set-Cookie") != "" || response.Header.Get("ETag") != "" || response.Header.Get("Location") != "" {
		t.Fatal("search response changed native media or emitted unrelated authority headers")
	}
	got := f.executor.request
	if got.Operation != scim.UserSearch || got.Credential.Token() != syntheticBearer || got.ResourceID != "" || got.IdempotencyKey != "" || got.IfMatch != "" || got.Query != (scim.Query{}) || got.ContentType != "application/scim+json; charset=utf-8" || got.ContentEncoding != "" || string(got.Body) != managedUsersSearchInput || f.executor.tenant != f.executor.client.TenantID {
		t.Fatal("search rewrote body semantics or manufactured request-selected scope")
	}
	if f.executor.calls != 1 || f.base.backend.calls != 1 || len(f.base.backend.last.Requests) != 3 {
		t.Fatal("search did not make one authorized shared atomic protocol admission")
	}
	for i, limit := range []uint64{120, 240, 600} {
		bucket := f.base.backend.last.Requests[i]
		if bucket.Policy.Limit() != limit || bucket.Policy.Period() != time.Minute || bucket.Cost != 1 {
			t.Fatalf("search protocol bucket %d changed the shared quota", i)
		}
	}
	operations := document.Operations()
	if len(operations) != 1 || operations[0].Record.OperationID != "identity.scim.user-search" || operations[0].Record.RatePolicy != "rate.protocol" || operations[0].Route.Method != http.MethodPost || operations[0].Route.Path != managedUsersSearchPath {
		t.Fatal("search metadata differs from executed route")
	}
	if strings.Contains(string(document.JSON()), syntheticBearer) || strings.Contains(string(body), syntheticBearer) {
		t.Fatal("bearer escaped to a public output")
	}
}

func TestManagedUsersSearchLeavesSearchRequestDecodingAndPaginationWithNativeOwner(t *testing.T) {
	for _, raw := range []string{
		`{"schemas":["urn:ietf:params:scim:api:messages:2.0:SearchRequest"]}`,
		`{"schemas":["urn:ietf:params:scim:api:messages:2.0:SearchRequest"],"count":0,"startIndex":-2}`,
		`{"schemas":["urn:ietf:params:scim:api:messages:2.0:SearchRequest"],"count":-3,"excludedAttributes":["displayName"]}`,
		`{"filter":"native owns schema and duplicate validation","Filter":"unchanged"}`,
		`{"filter":`,
	} {
		t.Run(raw, func(t *testing.T) {
			f := newManagedUsersSearchFixture()
			f.executor.err = scim.NewError(400, "invalidValue")
			h, _ := f.router(t)
			w := managedServe(h, f.request(raw))
			assertProtocolError(t, w, 400)
			if f.executor.calls != 1 || string(f.executor.request.Body) != raw || f.executor.request.Query != (scim.Query{}) || f.base.backend.calls != 0 {
				t.Fatal("transport decoded/replaced native SearchRequest or charged a native denial")
			}
		})
	}
}

func FuzzManagedUsersSearchBodyTransport(f *testing.F) {
	const maximum = 1024
	for _, seed := range [][]byte{[]byte(managedUsersSearchInput), []byte(`{"schemas":`), nil, bytes.Repeat([]byte("x"), maximum+1)} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, payload []byte) {
		fixture := newManagedUsersSearchFixture()
		fixture.config.Network.Limits.MaximumBodyBytes = maximum
		fixture.executor.err = scim.NewError(400, "invalidSyntax")
		handler, _ := fixture.router(t)
		response := managedServe(handler, fixture.request(string(payload)))
		if len(payload) > maximum {
			assertProtocolError(t, response, http.StatusRequestEntityTooLarge)
		} else {
			assertProtocolError(t, response, http.StatusBadRequest)
		}
		if len(payload) > 0 && len(payload) <= maximum {
			if fixture.executor.calls != 1 || !bytes.Equal(fixture.executor.request.Body, payload) {
				t.Fatal("bounded SearchRequest bytes changed before native parsing")
			}
		} else if fixture.executor.calls != 0 {
			t.Fatal("unbounded or empty SearchRequest reached native parsing")
		}
		if fixture.base.backend.calls != 0 {
			t.Fatal("transport or native syntax denial consumed protocol quota")
		}
	})
}

func TestManagedUsersSearchRejectsUnboundedAndAmbiguousTransportBeforeNativeWork(t *testing.T) {
	for _, mode := range []string{"empty", "oversized", "unknown-length-overflow", "query", "empty-query", "idempotency-key", "cookie", "cookie-only", "duplicate-bearer", "combined-bearer", "if-match", "range", "trailer", "trailer-header", "cleartext", "media", "missing-media", "duplicate-media", "charset", "encoding", "read-error", "no-progress"} {
		t.Run(mode, func(t *testing.T) {
			f := newManagedUsersSearchFixture()
			h, _ := f.router(t)
			r := f.request(managedUsersSearchInput)
			want := 400
			switch mode {
			case "empty":
				r = f.request("")
			case "oversized", "unknown-length-overflow":
				r = f.request(strings.Repeat("x", int(f.config.Network.Limits.MaximumBodyBytes)+1))
				if mode == "unknown-length-overflow" {
					r.ContentLength = -1
				}
				want = 413
			case "query":
				r.URL.RawQuery = "filter=userName&tenantID=override"
				r.RequestURI = r.URL.RequestURI()
			case "empty-query":
				r.URL.ForceQuery = true
				r.RequestURI = r.URL.RequestURI()
			case "idempotency-key":
				r.Header.Set("Idempotency-Key", "forbidden")
			case "cookie", "cookie-only":
				r.AddCookie(&http.Cookie{Name: "session", Value: syntheticBearer})
				if mode == "cookie-only" {
					r.Header.Del("Authorization")
				}
			case "duplicate-bearer":
				r.Header.Add("Authorization", "Bearer "+syntheticBearer)
			case "combined-bearer":
				r.Header.Set("Authorization", "Bearer "+syntheticBearer+", Bearer other")
				want = 401
			case "if-match":
				r.Header.Set("If-Match", `W/"1"`)
			case "range":
				r.Header.Set("Range", "bytes=0-1")
			case "trailer":
				r.Trailer = http.Header{"X-Trailer": []string{"forbidden"}}
			case "trailer-header":
				r.Header.Set("Trailer", "Authorization")
			case "cleartext":
				r.TLS = nil
				r.URL.Scheme = "http"
				want = 403
			case "media":
				r.Header.Set("Content-Type", "application/json")
				want = 415
			case "missing-media":
				r.Header.Del("Content-Type")
				want = 415
			case "duplicate-media":
				r.Header.Add("Content-Type", "application/scim+json")
			case "charset":
				r.Header.Set("Content-Type", "application/scim+json; charset=latin-1")
				want = 415
			case "encoding":
				r.Header.Set("Content-Encoding", "gzip")
				want = 415
			case "read-error":
				r.Body = io.NopCloser(managedUsersCreateBrokenReader{})
			case "no-progress":
				r.Body = io.NopCloser(managedUsersCreateStalledReader{})
			}
			w := managedServe(h, r)
			switch mode {
			case "duplicate-bearer", "duplicate-media", "trailer", "trailer-header", "cleartext":
				if w.Code != want {
					t.Fatalf("outer transport denial %s: status %d want %d", mode, w.Code, want)
				}
			default:
				assertProtocolError(t, w, want)
			}
			if f.executor.calls != 0 || f.base.backend.calls != 0 || w.Header().Get("ETag") != "" || w.Header().Get("Location") != "" || w.Header().Get("Set-Cookie") != "" {
				t.Fatalf("invalid search %s reached native authority or emitted resource headers", mode)
			}
			if strings.Contains(w.Body.String(), syntheticBearer) || strings.Contains(w.Body.String(), "private") {
				t.Fatal("search transport denial exposed a credential or diagnostic")
			}
		})
	}
}

func TestManagedUsersSearchRejectsTrailersRevealedAfterBodyRead(t *testing.T) {
	for _, profile := range []string{"direct", "router"} {
		t.Run(profile, func(t *testing.T) {
			f := newManagedUsersSearchFixture()
			var handler http.Handler
			if profile == "direct" {
				feature, err := scimhttp.NewManagedUsersSearchFeature(f.config)
				if err != nil {
					t.Fatal(err)
				}
				handler, err = identityhttp.NewSelectedHandler(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
				if err != nil {
					t.Fatal(err)
				}
			} else {
				handler, _ = f.router(t)
			}
			r := f.request(managedUsersSearchInput)
			r.ContentLength = -1
			r.TransferEncoding = []string{"chunked"}
			r.Body = io.NopCloser(managedSearchEOFTrailerReader{Reader: strings.NewReader(managedUsersSearchInput), request: r})
			response := managedServe(handler, r)
			assertProtocolError(t, response, http.StatusBadRequest)
			if f.executor.calls != 0 || f.base.backend.calls != 0 {
				t.Fatal("late trailers reached native authorization or quota")
			}
		})
	}
}

type managedSearchEOFTrailerReader struct {
	*strings.Reader
	request *http.Request
}

func (r managedSearchEOFTrailerReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if err == io.EOF {
		r.request.Trailer = http.Header{"X-Trailer": []string{"test"}}
	}
	return n, err
}

func TestManagedUsersSearchRequiresOneSuccessfulAuthorizedAdmissionAndCompleteNativeOutput(t *testing.T) {
	for _, mode := range []string{"auth", "policy", "wrong-tenant", "limited", "rate-unavailable", "skip", "double", "ignore", "late-error", "status", "media", "empty", "oversized", "bad-json", "wrong-schema", "inconsistent-page", "scalar", "etag", "location"} {
		t.Run(mode, func(t *testing.T) {
			f := newManagedUsersSearchFixture()
			want := 503
			switch mode {
			case "auth":
				f.executor.err = scim.NewError(401, "")
				want = 401
			case "policy":
				f.executor.err = scim.NewError(403, "")
				want = 403
			case "wrong-tenant":
				f.executor.client.TenantID = "other-tenant"
				want = 403
			case "limited":
				f.base.backend.limited = true
				want = 429
			case "rate-unavailable":
				f.base.backend.unavailable = true
			case "skip", "double", "late-error":
				f.executor.mode = mode
			case "ignore":
				f.executor.mode = mode
				f.base.backend.limited = true
			case "status":
				f.executor.response.Status = 201
			case "media":
				f.executor.response.ContentType = "application/json"
			case "empty":
				f.executor.response.Body = nil
			case "oversized":
				f.executor.response.Body = bytes.Repeat([]byte("x"), f.config.Limits.ResponseBytes+1)
			case "bad-json":
				f.executor.response.Body = []byte(`{"Resources":[`)
			case "wrong-schema":
				f.executor.response.Body = []byte(strings.Replace(managedUsersListBody, ":2.0:ListResponse", ":2.0:SearchRequest", 1))
			case "inconsistent-page":
				f.executor.response.Body = []byte(strings.Replace(managedUsersListBody, `"itemsPerPage":1`, `"itemsPerPage":0`, 1))
			case "scalar":
				f.executor.response.Body = []byte(`"not a ListResponse"`)
			case "etag":
				f.executor.response.ETag = `W/"1"`
			case "location":
				f.executor.response.Location = "https://directory.example/scim/v2/Users/source-user"
			}
			h, _ := f.router(t)
			w := managedServe(h, f.request(managedUsersSearchInput))
			assertProtocolError(t, w, want)
			if strings.Contains(w.Body.String(), "source-user") || strings.Contains(w.Body.String(), "private") || w.Header().Get("ETag") != "" || w.Header().Get("Location") != "" || w.Header().Get("Set-Cookie") != "" {
				t.Fatalf("search failure %s disclosed native success output", mode)
			}
			wantCharges := 1
			if mode == "auth" || mode == "policy" || mode == "wrong-tenant" || mode == "skip" {
				wantCharges = 0
			}
			if f.base.backend.calls != wantCharges {
				t.Fatalf("search %s charged %d attempts, want %d", mode, f.base.backend.calls, wantCharges)
			}
			if mode == "limited" && w.Header().Get("Retry-After") != "3" {
				t.Fatal("search lost ceiling-seconds protocol Retry-After")
			}
		})
	}
}

func TestManagedUsersSearchCancellationBeforeAndAfterAdmissionNeverDiscloses(t *testing.T) {
	for _, phase := range []string{"before", "after"} {
		t.Run(phase, func(t *testing.T) {
			f := newManagedUsersSearchFixture()
			r := f.request(managedUsersSearchInput)
			ctx, cancel := context.WithCancel(r.Context())
			defer cancel()
			r = r.WithContext(ctx)
			wantCharges := 0
			if phase == "before" {
				f.executor.before = cancel
			} else {
				f.executor.after = cancel
				wantCharges = 1
			}
			h, _ := f.router(t)
			w := managedServe(h, r)
			assertProtocolError(t, w, 503)
			if f.base.backend.calls != wantCharges || strings.Contains(w.Body.String(), "source-user") {
				t.Fatalf("cancelled search %s disclosed native data or changed admission custody", phase)
			}
		})
	}
}

func TestManagedUsersSearchExposesOnlyExactSelectedRouteAndComposesWithList(t *testing.T) {
	f := newManagedUsersSearchFixture()
	h, _ := f.router(t)
	for _, path := range []string{managedUsersPath, managedUsersSearchPath + "/", managedUsersPath + "/source-user/.search", "/scim/v2/.search", "/scim/v2/Groups/.search"} {
		w := managedServe(h, protocolRequest(http.MethodPost, path, managedUsersSearchInput))
		if w.Code != 404 || f.executor.calls != 0 || f.base.backend.calls != 0 {
			t.Fatalf("unselected search variant %s reached native owner: %d", path, w.Code)
		}
	}
	search, err := scimhttp.NewManagedUsersSearchFeature(f.config)
	if err != nil {
		t.Fatal(err)
	}
	listFixture := newManagedUsersFixture()
	list, err := scimhttp.NewManagedUsersListFeature(listFixture.config)
	if err != nil {
		t.Fatal(err)
	}
	combined, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "scim", Operations: append(search.Operations(), list.Operations()...)})
	if err != nil {
		t.Fatal(err)
	}
	operations, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{combined}})
	if err != nil {
		t.Fatal(err)
	}
	combinedHandler, document := protocolRouter(t, f.config.Network, operations)
	if w := managedServe(combinedHandler, f.request(managedUsersSearchInput)); w.Code != 200 || f.executor.calls != 1 || listFixture.executor.calls != 0 {
		t.Fatalf("search and List selection collided: %d", w.Code)
	}
	if w := managedServe(combinedHandler, listFixture.request("?count=0")); w.Code != 200 || listFixture.executor.calls != 1 || f.executor.calls != 1 {
		t.Fatalf("search composition changed retained List dispatch: %d", w.Code)
	}
	if len(document.Operations()) != 2 || !json.Valid(document.JSON()) {
		t.Fatal("composed search metadata is not an exportable two-operation document")
	}
	if _, err := scimhttp.NewManagedUsersSearchFeature(scimhttp.ManagedUsersSearchConfig{}); err == nil {
		t.Fatal("search accepted absent owners and bounds")
	}
}
