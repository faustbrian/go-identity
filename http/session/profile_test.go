package sessionhttp_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

type profileReader struct {
	t      *testing.T
	calls  int
	after  func()
	result *identity.ProfileGetResult
}

func (p *profileReader) ProfileGet(ctx context.Context, req identity.ProfileGetRequest) (identity.ProfileGetResult, error) {
	p.calls++
	if p.after != nil {
		p.after()
	}
	if p.result != nil {
		return *p.result, nil
	}
	if req.TenantID != "tenant-a" || req.Context.Request.Subject.ID != "user-a" || req.Context.Request.Resource.ID != "user-a" || req.Context.Request.Action != "identity.profile.get" {
		p.t.Fatal("profile target did not come from original session")
	}
	return identity.ProfileGetResult{User: identity.UserProfile{ID: "user-a", TenantID: "tenant-a", Name: "Ada", Version: 9007199254740993}, Version: 9007199254740993}, nil
}

func TestProfileGetHTTPUsesCurrentSessionSubject(t *testing.T) {
	f := newFixture(t, session.CredentialCookie)
	native := &profileReader{t: t}
	feature, err := sessionhttp.NewProfileGetFeature(sessionhttp.ProfileGetConfig{Network: f.config.Network, Sessions: f.config.Sessions, Profile: native, Rate: f.config.Rate, Cookie: f.config.Cookie, PolicyRevision: 1, Now: f.config.Now, MaximumDuration: f.config.MaximumDuration})
	if err != nil {
		t.Fatal(err)
	}
	for _, signedIn := range []bool{false, true} {
		req := request(f, signedIn)
		req.URL.Path = "/v1/profile/get"
		req.RequestURI = "/v1/profile/get"
		w := httptest.NewRecorder()
		feature.Operations()[0].Handler.ServeHTTP(w, req)
		if !signedIn {
			if w.Code != http.StatusForbidden {
				t.Fatalf("signed-out status=%d body=%s", w.Code, w.Body.String())
			}
			continue
		}
		var body struct {
			User struct {
				Name string `json:"name"`
			} `json:"user"`
			Version string `json:"version"`
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &body) != nil || body.User.Name != "Ada" || body.Version != "9007199254740993" || native.calls != 1 {
			t.Fatalf("profile status=%d body=%s", w.Code, w.Body.String())
		}
		if w.Header().Get("Cache-Control") != "no-store" || len(w.Header().Values("Set-Cookie")) != 0 {
			t.Fatal("profile read changed session transport")
		}
	}
}

func TestProfileGetHTTPRejectsTargetAndAlternateCredentials(t *testing.T) {
	for _, kind := range []string{"target", "authorization", "retry-key", "csrf", "body", "foreign-host"} {
		t.Run(kind, func(t *testing.T) {
			f := newFixture(t, session.CredentialCookie)
			native := &profileReader{t: t}
			feature, err := sessionhttp.NewProfileGetFeature(sessionhttp.ProfileGetConfig{Network: f.config.Network, Sessions: f.config.Sessions, Profile: native, Rate: f.config.Rate, Cookie: f.config.Cookie, PolicyRevision: 1, Now: f.config.Now, MaximumDuration: f.config.MaximumDuration})
			if err != nil {
				t.Fatal(err)
			}
			req := request(f, true)
			req.URL.Path = "/v1/profile/get"
			req.RequestURI = "/v1/profile/get"
			switch kind {
			case "target":
				req.URL.RawQuery = "userID=other"
			case "authorization":
				req.Header.Set("Authorization", "Bearer "+f.wire)
			case "retry-key":
				req.Header.Set("Idempotency-Key", "other")
			case "csrf":
				req.Header.Set("X-CSRF-Token", "other")
			case "body":
				req.Body = http.NoBody
				req.ContentLength = 1
			case "foreign-host":
				req.Host = "foreign.example"
			}
			w := httptest.NewRecorder()
			feature.Operations()[0].Handler.ServeHTTP(w, req)
			if w.Code == 200 || native.calls != 0 || f.calls.Load() != 0 {
				t.Fatalf("invalid profile envelope reached owners: %d", w.Code)
			}
		})
	}
}

func TestProfileGetHTTPPreservesLosslessAdditionalFieldsWithinFullBudget(t *testing.T) {
	f := newFixture(t, session.CredentialCookie)
	value := strings.Repeat("&", 4096)
	values := make([]identity.AttributeScalar, 64)
	for i := range values {
		values[i] = identity.AttributeScalar{Kind: identity.AttributeString, String: value}
	}
	result := identity.ProfileGetResult{User: identity.UserProfile{ID: "user-a", TenantID: "tenant-a", Version: 1, AdditionalFields: []identity.AttributeUpdate{{Name: "labels", Value: identity.AttributeValue{Kind: identity.AttributeStringList, List: values}}, {Name: "enabled", Value: identity.AttributeValue{Kind: identity.AttributeBool, Scalar: identity.AttributeScalar{Kind: identity.AttributeBool, Bool: false}}}}}, Version: 1}
	native := &profileReader{t: t, result: &result}
	feature, err := sessionhttp.NewProfileGetFeature(sessionhttp.ProfileGetConfig{Network: f.config.Network, Sessions: f.config.Sessions, Profile: native, Rate: f.config.Rate, Cookie: f.config.Cookie, PolicyRevision: 1, Now: f.config.Now, MaximumDuration: f.config.MaximumDuration})
	if err != nil {
		t.Fatal(err)
	}
	req := request(f, true)
	req.URL.Path = "/v1/profile/get"
	req.RequestURI = req.URL.Path
	w := httptest.NewRecorder()
	feature.Operations()[0].Handler.ServeHTTP(w, req)
	var body struct {
		User sessionhttp.ProfileView `json:"user"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &body) != nil || len(body.User.AdditionalFields) != 2 {
		t.Fatalf("full authorized field budget truncated: status=%d", w.Code)
	}
	var got []string
	if json.Unmarshal(body.User.AdditionalFields[0].Value, &got) != nil || len(got) != 64 || got[63] != value {
		t.Fatal("authorized list values changed")
	}
	result.User.AdditionalFields = []identity.AttributeUpdate{{Name: "counter", Value: identity.AttributeValue{Kind: identity.AttributeInt64, Scalar: identity.AttributeScalar{Kind: identity.AttributeInt64, Int64: 9007199254740993}}}}
	w = httptest.NewRecorder()
	feature.Operations()[0].Handler.ServeHTTP(w, req)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"value":"9007199254740993"`) {
		t.Fatal("large integer additional field lost precision")
	}
}

func TestProfileGetHTTPWithholdsProjectionAfterOriginalSessionLeaseExpires(t *testing.T) {
	f := newFixture(t, session.CredentialCookie)
	now := f.config.Now()
	native := &profileReader{t: t, after: func() { now = now.Add(time.Hour) }}
	feature, err := sessionhttp.NewProfileGetFeature(sessionhttp.ProfileGetConfig{Network: f.config.Network, Sessions: f.config.Sessions, Profile: native, Rate: f.config.Rate, Cookie: f.config.Cookie, PolicyRevision: 1, Now: func() time.Time { return now }, MaximumDuration: f.config.MaximumDuration})
	if err != nil {
		t.Fatal(err)
	}
	req := request(f, true)
	req.URL.Path = "/v1/profile/get"
	req.RequestURI = req.URL.Path
	w := httptest.NewRecorder()
	feature.Operations()[0].Handler.ServeHTTP(w, req)
	if w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), "Ada") || strings.Contains(w.Body.String(), "user-a") {
		t.Fatal("expired original session disclosed profile")
	}
}
