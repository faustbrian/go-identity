package ssohttp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
)

type enforcementExclusionTestOwner struct {
	calls        int
	browser      EnforcementUpdateBrowser
	organization organization.ID
	result       EnforcementRecoveryExclusion
	err          error
}

func (o *enforcementExclusionTestOwner) ObserveRecoveryExclusion(_ context.Context, b EnforcementUpdateBrowser, org organization.ID) (EnforcementRecoveryExclusion, error) {
	o.calls++
	o.browser, o.organization = b, org
	return o.result, o.err
}

const enforcementExclusionBody = `{"organizationID":"configured-organization"}`

func enforcementExclusionFixture(t *testing.T) (http.Handler, *enforcementExclusionTestOwner, *enforcementUpdateTestRate, func(string) *http.Request) {
	t.Helper()
	c, _, rate, request := enforcementUpdateFixture(t, "required")
	owner := &enforcementExclusionTestOwner{result: EnforcementRecoveryExclusion{UserID: "directory-owner", FactorID: enforcementTestFactor, EnrollmentVersion: 2, FactorAuthorityVersion: 5}}
	c.Exclusions = owner
	h, _ := enforcementUpdateRouter(t, c)
	read := func(body string) *http.Request {
		r := request(body)
		r.URL.Path = enforcementRecoveryExclusionPath
		r.RequestURI = enforcementRecoveryExclusionPath
		r.Header.Del("Idempotency-Key")
		return r
	}
	return h, owner, rate, read
}

func TestEnforcementRecoveryExclusionReturnsOnlyTheCallersOwnRecord(t *testing.T) {
	h, owner, rate, read := enforcementExclusionFixture(t)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, read(enforcementExclusionBody))
	var got map[string]any
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || len(got) != 4 || got["userID"] != "directory-owner" || got["factorID"] != enforcementTestFactor ||
		got["enrollmentVersion"] != float64(2) || got["factorAuthorityVersion"] != float64(5) {
		t.Fatalf("own exclusion not returned: %d %s", w.Code, w.Body.String())
	}
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Set-Cookie") != "" {
		t.Fatal("own exclusion was cacheable or issued credentials")
	}
	if owner.calls != 1 || owner.organization != "configured-organization" || owner.browser.TenantID != testTenant || owner.browser.CSRF == (session.CSRFToken{}) ||
		rate.operation != enforcementRecoveryExclusionOperation || rate.user != "directory-owner" {
		t.Fatal("read lost browser custody, organization or its admin quota identity")
	}
}

// Another user's exclusion can be neither selected nor inferred: the wire has
// no user selector, and an owner result for anyone but the authenticated
// caller is withheld with the same body as any other unavailability.
func TestEnforcementRecoveryExclusionNeverDisclosesAnotherUser(t *testing.T) {
	for _, selector := range []string{`"userID":"other-user"`, `"subjectID":"other-user"`, `"factorID":"` + enforcementTestFactor + `"`} {
		h, owner, _, read := enforcementExclusionFixture(t)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, read(`{"organizationID":"configured-organization",`+selector+`}`))
		if w.Code != 400 || owner.calls != 0 {
			t.Fatalf("a selector reached the owner: %d calls=%d", w.Code, owner.calls)
		}
	}
	h, owner, _, read := enforcementExclusionFixture(t)
	owner.result.UserID = "other-user"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, read(enforcementExclusionBody))
	foreign := w.Body.String()
	if w.Code != http.StatusServiceUnavailable || strings.Contains(foreign, "other-user") || strings.Contains(foreign, enforcementTestFactor) {
		t.Fatalf("another user's exclusion was disclosed: %d %s", w.Code, foreign)
	}
	h, owner, _, read = enforcementExclusionFixture(t)
	owner.err = errors.New("private")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, read(enforcementExclusionBody))
	if w.Code != http.StatusServiceUnavailable || w.Body.String() != foreign {
		t.Fatal("a withheld foreign record is distinguishable from ordinary unavailability")
	}
}

func TestEnforcementRecoveryExclusionRejectsBeforeNativeWork(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		mutate     func(*http.Request)
		status     int
	}{
		{"idempotency key", enforcementExclusionBody, func(r *http.Request) { r.Header.Set("Idempotency-Key", "k") }, 400},
		{"bearer", enforcementExclusionBody, func(r *http.Request) { r.Header.Set("Authorization", "Bearer other") }, 400},
		{"cookie", enforcementExclusionBody, func(r *http.Request) { r.Header.Del("Cookie") }, 403},
		{"origin", enforcementExclusionBody, func(r *http.Request) { r.Header.Set("Origin", "https://other.example") }, 403},
		{"csrf", enforcementExclusionBody, func(r *http.Request) { r.Header.Del("X-CSRF-Token") }, 403},
		{"query", enforcementExclusionBody, func(r *http.Request) { r.URL.RawQuery = "userID=other" }, 400},
		{"missing organization", `{}`, nil, 400},
		{"null organization", `{"organizationID":null}`, nil, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, owner, rate, read := enforcementExclusionFixture(t)
			r := read(tc.body)
			if tc.mutate != nil {
				tc.mutate(r)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.status || owner.calls != 0 || rate.operation != "" {
				t.Fatalf("status=%d native=%d rate=%s", w.Code, owner.calls, rate.operation)
			}
		})
	}
}

func TestEnforcementRecoveryExclusionQuotaAndOwnerFailures(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*enforcementExclusionTestOwner, *enforcementUpdateTestRate)
		status int
	}{
		{"quota", func(_ *enforcementExclusionTestOwner, r *enforcementUpdateTestRate) {
			r.err = identityhttp.ErrRateLimited
		}, 429},
		{"forbidden", func(o *enforcementExclusionTestOwner, _ *enforcementUpdateTestRate) { o.err = sso.ErrForbidden }, 403},
		{"invalid factor", func(o *enforcementExclusionTestOwner, _ *enforcementUpdateTestRate) { o.result.FactorID = "short" }, 503},
		{"zero version", func(o *enforcementExclusionTestOwner, _ *enforcementUpdateTestRate) {
			o.result.FactorAuthorityVersion = 0
		}, 503},
		{"empty", func(o *enforcementExclusionTestOwner, _ *enforcementUpdateTestRate) {
			o.result = EnforcementRecoveryExclusion{}
		}, 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, owner, rate, read := enforcementExclusionFixture(t)
			tc.mutate(owner, rate)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, read(enforcementExclusionBody))
			if w.Code != tc.status || strings.Contains(w.Body.String(), enforcementTestFactor) {
				t.Fatalf("status=%d: %s", w.Code, w.Body.String())
			}
		})
	}
}
