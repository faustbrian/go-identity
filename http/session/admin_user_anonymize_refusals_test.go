package sessionhttp_test

import (
	"errors"
	"net/http"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

// The anonymization constructor passes on the network resolver's and the
// origin guard's own refusals.
func TestAdminUserAnonymizeFeatureRefusesInvalidNetworkAndOrigins(t *testing.T) {
	for name, change := range map[string]func(*sessionhttp.AdminUserAnonymizeConfig){
		"invalid-network": func(c *sessionhttp.AdminUserAnonymizeConfig) { c.Network.Limits.MaximumHeaderBytes = 0 },
		"untrusted-origins": func(c *sessionhttp.AdminUserAnonymizeConfig) {
			c.TrustedOrigins = []identityhttp.Origin{"http://tenant.example"}
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, _, c := anonymizeFixture(t)
			change(&c)
			if _, err := sessionhttp.NewAdminUserAnonymizeFeature(c); !errors.Is(err, identityhttp.ErrInvalidInput) {
				t.Fatal("an invalid configuration was accepted", err)
			}
		})
	}
}

// An owner refusal before admission keeps its own status instead of an
// outage, and charges no quota.
func TestAdminUserAnonymizeMapsAnOwnerRefusalBeforeAdmission(t *testing.T) {
	n, rate, c := anonymizeFixture(t)
	n.admissions, n.err = 0, session.ErrInvalidInput
	h, _ := anonymizeHandler(t, c)
	w := serveAdminStatus(t, h, anonymizeRequest(anonymizeBody))
	if w.Code != http.StatusBadRequest || rate.calls != 0 || n.calls != 1 {
		t.Fatal("an owner refusal before admission was not classified", w.Code, w.Body.String(), rate.calls)
	}
}

// Refusals before the owner: an unreadable socket peer is an outage and a
// malformed body an invalid request.
func TestAdminUserAnonymizeRefusesBeforeTheOwner(t *testing.T) {
	for _, tc := range []struct {
		name   string
		body   string
		change func(*http.Request)
		status int
	}{
		{"unreadable-peer", anonymizeBody, func(r *http.Request) { r.RemoteAddr = "not-a-socket-address" }, http.StatusServiceUnavailable},
		{"malformed-json", `{"userID":`, nil, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n, rate, c := anonymizeFixture(t)
			h, _ := anonymizeHandler(t, c)
			r := anonymizeRequest(tc.body)
			if tc.change != nil {
				tc.change(r)
			}
			w := serveAdminStatus(t, h, r)
			if w.Code != tc.status || n.calls != 0 || rate.calls != 0 {
				t.Fatal("a refused request answered", w.Code, w.Body.String(), n.calls, rate.calls)
			}
		})
	}
}
