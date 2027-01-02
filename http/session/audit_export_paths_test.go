package sessionhttp_test

import (
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

// The export constructor refuses an incomplete or unsafe configuration, and
// passes on the network and origin guards' own refusals.
func TestAuditExportOperationRefusesInvalidConfiguration(t *testing.T) {
	for name, change := range map[string]func(*sessionhttp.AuditExportConfig){
		"no-native":         func(c *sessionhttp.AuditExportConfig) { c.Native = nil },
		"no-rate":           func(c *sessionhttp.AuditExportConfig) { c.Rate = nil },
		"short-duration":    func(c *sessionhttp.AuditExportConfig) { c.MaximumDuration = time.Microsecond },
		"long-duration":     func(c *sessionhttp.AuditExportConfig) { c.MaximumDuration = 31 * time.Second },
		"host-less-cookie":  func(c *sessionhttp.AuditExportConfig) { c.OriginalCookieName = "identity_session" },
		"impersonation":     func(c *sessionhttp.AuditExportConfig) { c.OriginalCookieName = "__Host-identity_impersonation" },
		"invalid-network":   func(c *sessionhttp.AuditExportConfig) { c.Network.Limits.MaximumHeaderBytes = 0 },
		"untrusted-origins": func(c *sessionhttp.AuditExportConfig) { c.TrustedOrigins = []identityhttp.Origin{"http://tenant.example"} },
	} {
		t.Run(name, func(t *testing.T) {
			_, _, c := auditExportFixture(t)
			change(&c)
			if _, err := sessionhttp.NewAuditExportOperation(c); !errors.Is(err, identityhttp.ErrInvalidInput) {
				t.Fatal("an invalid export configuration was accepted", err)
			}
		})
	}
}

// A native owner's session-level invalid-input refusal is a 400, not an
// outage, and charges no quota.
func TestAuditExportClassifiesNativeInvalidInputAsInvalidRequest(t *testing.T) {
	n, rate, c := auditExportFixture(t)
	n.admissions, n.err = 0, session.ErrInvalidInput
	w := serveAuditExport(t, auditExportHandler(t, c), auditExportRequest(auditExportJSON))
	if w.Code != http.StatusBadRequest || w.Body.String() != "{\"error\":\"invalid_request\"}\n" || rate.calls != 0 || !n.body.closed {
		t.Fatal("a native invalid-input refusal was not a 400", w.Code, w.Body.String(), rate.calls, n.body.closed)
	}
}

// The network resolver's refusals map before native work: an unknown host is
// misdirected and an unreadable socket peer is an outage.
func TestAuditExportMapsNetworkRefusalsBeforeNative(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*http.Request)
		status int
		body   string
	}{
		{"malformed-host", func(r *http.Request) { r.Host = "tenant.example:bad" }, http.StatusMisdirectedRequest, "{\"error\":\"misdirected_request\"}\n"},
		{"unreadable-peer", func(r *http.Request) { r.RemoteAddr = "not-a-socket-address" }, http.StatusServiceUnavailable, "{\"error\":\"unavailable\"}\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n, rate, c := auditExportFixture(t)
			r := auditExportRequest(auditExportJSON)
			tc.change(r)
			w := serveAuditExport(t, auditExportHandler(t, c), r)
			if w.Code != tc.status || w.Body.String() != tc.body || n.calls != 0 || rate.calls != 0 {
				t.Fatal("a network refusal answered", w.Code, w.Body.String(), n.calls, rate.calls)
			}
		})
	}
}

// Every named text field must be a JSON string, and the reason must be 1 to
// 512 bytes.
func TestAuditExportRefusesNonStringFieldsAndUnboundedReasons(t *testing.T) {
	for name, body := range map[string]string{
		"format-number":   strings.Replace(auditExportJSON, `"jsonl"`, `1`, 1),
		"reason-empty":    strings.Replace(auditExportJSON, "case_review", "", 1),
		"reason-too-long": strings.Replace(auditExportJSON, "case_review", strings.Repeat("a", 513), 1),
	} {
		t.Run(name, func(t *testing.T) {
			n, rate, c := auditExportFixture(t)
			w := serveAuditExport(t, auditExportHandler(t, c), auditExportRequest(body))
			if w.Code != http.StatusBadRequest || w.Body.String() != "{\"error\":\"invalid_request\"}\n" || n.calls != 0 || rate.calls != 0 {
				t.Fatal("a malformed field reached native", w.Code, w.Body.String())
			}
		})
	}
}
