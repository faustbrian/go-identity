package identityhttp_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func TestRouterAppliesSCIMBodyEnvelopeOnlyToSelectedUserSearch(t *testing.T) {
	assertRouterSCIMSearchEnvelope(t, "/scim/v2/Users/.search", "identity.scim.user-search")
}

func TestRouterAppliesSCIMBodyEnvelopeOnlyToSelectedGroupSearch(t *testing.T) {
	assertRouterSCIMSearchEnvelope(t, "/scim/v2/Groups/.search", "identity.scim.group-search")
}

func TestRouterAppliesSCIMBodyEnvelopeOnlyToSelectedRootSearch(t *testing.T) {
	assertRouterSCIMSearchEnvelope(t, "/scim/v2/.search", "identity.scim.search")
}

func assertRouterSCIMSearchEnvelope(t *testing.T, path, operation string) {
	t.Helper()
	policy := routerPolicy()
	maximum := int(policy.Network.Limits.MaximumBodyBytes)
	search := scimUserOperation(t, operation, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/scim+json")
		if r.Header.Get("Content-Encoding") != "" {
			w.WriteHeader(http.StatusUnsupportedMediaType)
			return
		}
		if _, err := io.Copy(io.Discard, r.Body); err != nil {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	list := scimUserOperation(t, "identity.scim.user-list", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	selected, _, err := identityhttp.NewRouter(policy, []identityhttp.OperationDescriptor{list, search}, nil)
	if err != nil {
		t.Fatal(err)
	}
	unselected, _, err := identityhttp.NewRouter(policy, []identityhttp.OperationDescriptor{list}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, method, path string
		router             http.Handler
		encoding           string
		length, size, want int
	}{
		{"selected encoding denial", "POST", path, selected, "gzip", 1, 1, 415},
		{"selected stream overflow", "POST", path, selected, "", -1, maximum + 1, 413},
		{"unselected", "POST", path, unselected, "gzip", 1, 1, 400},
		{"wrong method", "PUT", path, selected, "gzip", 1, 1, 400},
		{"alias", "POST", strings.TrimSuffix(path, ".search") + "%2esearch", selected, "gzip", 1, 1, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := corsRequest(tc.method, tc.path, "")
			r.Body = io.NopCloser(strings.NewReader(strings.Repeat("x", tc.size)))
			r.ContentLength = int64(tc.length)
			if tc.encoding != "" {
				r.Header.Set("Content-Encoding", tc.encoding)
			}
			w := httptest.NewRecorder()
			tc.router.ServeHTTP(w, r)
			if w.Code != tc.want {
				t.Fatalf("status %d, want %d", w.Code, tc.want)
			}
			if tc.want != 400 && w.Header().Get("Content-Type") != "application/scim+json" {
				t.Fatal("Selected Search did not retain the SCIM error envelope")
			}
		})
	}
}

func TestRouterUserSearchRejectsTrailersObservedAtBodyEOF(t *testing.T) {
	assertRouterSCIMSearchTrailers(t, "/scim/v2/Users/.search", "identity.scim.user-search")
}

func TestRouterGroupSearchRejectsTrailersObservedAtBodyEOF(t *testing.T) {
	assertRouterSCIMSearchTrailers(t, "/scim/v2/Groups/.search", "identity.scim.group-search")
}

func TestRouterRootSearchRejectsTrailersObservedAtBodyEOF(t *testing.T) {
	assertRouterSCIMSearchTrailers(t, "/scim/v2/.search", "identity.scim.search")
}

func assertRouterSCIMSearchTrailers(t *testing.T, path, operation string) {
	t.Helper()
	search := scimUserOperation(t, operation, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.Copy(io.Discard, r.Body); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	handler, _, err := identityhttp.NewRouter(routerPolicy(), []identityhttp.OperationDescriptor{search}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		late bool
		want int
	}{{"trailer at EOF", true, http.StatusBadRequest}, {"trailer-free stream", false, http.StatusOK}} {
		t.Run(tc.name, func(t *testing.T) {
			r := corsRequest(http.MethodPost, path, "")
			r.ContentLength = -1
			r.TransferEncoding = []string{"chunked"}
			r.Body = io.NopCloser(searchEOFTrailerReader{Reader: strings.NewReader("{}"), request: r, late: tc.late})
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			if w.Code != tc.want {
				t.Fatalf("status %d, want %d", w.Code, tc.want)
			}
		})
	}
}

type searchEOFTrailerReader struct {
	*strings.Reader
	request *http.Request
	late    bool
}

func (r searchEOFTrailerReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if err == io.EOF && r.late {
		r.request.Trailer = http.Header{"X-Trailer": []string{"test"}}
	}
	return n, err
}
