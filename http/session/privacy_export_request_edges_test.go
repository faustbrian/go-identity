package sessionhttp_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

func TestPrivacyExportRequestOperationRefusesInvalidConfiguration(t *testing.T) {
	_, networkErr := identityhttp.NewNetworkResolver(identityhttp.NetworkConfig{})
	for name, tc := range map[string]struct {
		edit func(*sessionhttp.PrivacyExportRequestConfig)
		want error
	}{
		"no owner":          {func(c *sessionhttp.PrivacyExportRequestConfig) { c.Request = nil }, identityhttp.ErrInvalidInput},
		"no cookie":         {func(c *sessionhttp.PrivacyExportRequestConfig) { c.Cookie = session.CookiePolicy{} }, identityhttp.ErrInvalidInput},
		"network":           {func(c *sessionhttp.PrivacyExportRequestConfig) { c.Network = identityhttp.NetworkConfig{} }, networkErr},
		"noncanonical host": {func(c *sessionhttp.PrivacyExportRequestConfig) { c.Origin = "https://TENANT.example" }, identityhttp.ErrInvalidInput},
		"duration":          {func(c *sessionhttp.PrivacyExportRequestConfig) { c.MaximumDuration = 0 }, identityhttp.ErrInvalidInput},
	} {
		f := newPrivacyRequestFixture(t)
		tc.edit(&f.config)
		if op, err := sessionhttp.NewPrivacyExportRequestOperation(f.config); op.Handler != nil || err == nil || !errors.Is(err, tc.want) && err.Error() != tc.want.Error() {
			t.Fatalf("%s: err=%v", name, err)
		}
		if f.calls != 0 {
			t.Fatalf("%s: construction ran the owner", name)
		}
	}
}

func TestPrivacyExportRequestHTTPRefusesAMalformedCookieOrMissingURL(t *testing.T) {
	t.Run("malformed cookie", func(t *testing.T) {
		f := newPrivacyRequestFixture(t)
		h, _ := privacyRequestHTTP(t, f)
		r := privacyRequestHTTPMessage(f)
		r.Header.Del("Cookie")
		r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: "not-a-token"})
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		assertPrivacyRequestHTTPResponse(t, f, w)
		if w.Code != http.StatusBadRequest || w.Body.String() != `{"error":"invalid_request"}`+"\n" || f.calls != 0 {
			t.Fatalf("status=%d body=%s calls=%d", w.Code, w.Body, f.calls)
		}
	})
	t.Run("request without a URL", func(t *testing.T) {
		f := newPrivacyRequestFixture(t)
		op, err := sessionhttp.NewPrivacyExportRequestOperation(f.config)
		if err != nil {
			t.Fatal(err)
		}
		r := privacyRequestHTTPMessage(f)
		r.URL = nil
		w := httptest.NewRecorder()
		op.Handler.ServeHTTP(w, r)
		if w.Code != http.StatusBadRequest || w.Body.String() != `{"error":"invalid_request"}`+"\n" || f.calls != 0 {
			t.Fatalf("status=%d body=%s calls=%d", w.Code, w.Body, f.calls)
		}
	})
}

// Every commit outcome the owner reports is projected exactly, with its
// error mapped to its own status; an outcome or command the projection
// cannot represent answers unavailable with no outcome at all.
func TestPrivacyExportRequestHTTPProjectsEveryOutcomeAndRefusesUnrepresentableOnes(t *testing.T) {
	for _, tc := range []struct {
		name           string
		change         func(*privacyRequestFixture)
		status         int
		outcome, code  string
		keepsCommandID bool
	}{
		{"not committed and unauthenticated", func(f *privacyRequestFixture) {
			f.result.CommitOutcome, f.err = identity.CommitOutcomeNotCommitted, identity.UnauthenticatedError{}
		}, http.StatusUnauthorized, "not_committed", "unauthenticated", true},
		{"in progress and invalid", func(f *privacyRequestFixture) {
			f.result.CommitOutcome, f.err = identity.CommitOutcomeInProgress, identity.InvalidInputError{Field: "format"}
		}, http.StatusBadRequest, "in_progress", "invalid_request", true},
		{"undefined outcome", func(f *privacyRequestFixture) { f.result.CommitOutcome = identity.CommitOutcome(250) }, http.StatusServiceUnavailable, "none", "unavailable", false},
		{"malformed command", func(f *privacyRequestFixture) { f.result.CommandID = "not-a-command" }, http.StatusServiceUnavailable, "none", "unavailable", false},
		{"committed without a command", func(f *privacyRequestFixture) { f.result.CommandID = "" }, http.StatusServiceUnavailable, "none", "unavailable", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newPrivacyRequestFixture(t)
			tc.change(f)
			h, _ := privacyRequestHTTP(t, f)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, privacyRequestHTTPMessage(f))
			assertPrivacyRequestHTTPResponse(t, f, w)
			var got map[string]any
			if w.Code != tc.status || json.Unmarshal(w.Body.Bytes(), &got) != nil || got["commitOutcome"] != tc.outcome || got["error"] != tc.code || got["jobID"] != nil || got["status"] != nil || f.calls != 1 {
				t.Fatalf("status=%d body=%s calls=%d", w.Code, w.Body, f.calls)
			}
			if _, present := got["commandID"]; present != tc.keepsCommandID || tc.keepsCommandID && got["commandID"] != string(f.result.CommandID) {
				t.Fatalf("command projection wrong: %s", w.Body)
			}
		})
	}
}
