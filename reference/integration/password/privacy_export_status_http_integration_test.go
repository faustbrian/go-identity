//go:build integration

package passwordintegration_test

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/reference"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

func proveSelectedPrivacyExportHTTPStatus(t *testing.T, ctx context.Context, policy identityhttp.TransportPolicy, config reference.PrivacyDownloadHTTPConfig, withoutStatus http.Handler, owner *sessionpg.PrivacyExportStatusReader, original sessionpg.PrivacyDownloadIssueRequest, cookieWire string, atomicCount func() int) {
	t.Helper()
	const path = "/v1/privacy-export/status"
	origin, err := url.Parse(original.Origin)
	if err != nil {
		t.Fatal(err)
	}
	send := func(h http.Handler, withCookie bool, originHeader string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, path+"?jobID="+url.QueryEscape(string(original.ExportID)), nil).WithContext(ctx)
		r.Host, r.RemoteAddr, r.TLS = origin.Host, "198.51.100.89:1234", &tls.ConnectionState{}
		if withCookie {
			r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: cookieWire})
		}
		if originHeader != "" {
			r.Header.Set("Origin", originHeader)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	if w := send(withoutStatus, true, ""); w.Code != http.StatusNotFound {
		t.Fatal("download selection unintentionally enabled the status route", w.Code)
	}
	statusConfig := reference.PrivacyExportStatusHTTPConfig{
		Network: config.Network, Origin: config.Origin, Cookie: config.Cookie, Rate: config.Rate,
		MaximumDuration: config.MaximumDuration, Owner: owner,
	}
	statusOnly, err := reference.NewPrivacyExportStatusHTTPFeature(statusConfig)
	if err != nil || len(statusOnly.Operations()) != 1 {
		t.Fatal("status must be selectable without downloads", err)
	}
	statusConfig.Origin = "https://another.example.test"
	if invalid, err := reference.NewPrivacyExportStatusHTTPFeature(statusConfig); err == nil || len(invalid.Operations()) != 0 {
		t.Fatal("mismatched primary origin advertised status", err)
	}
	config.Status = owner
	combined, err := reference.NewPrivacyDownloadHTTPFeature(config)
	if err != nil {
		t.Fatal("compose status and downloads in one selected contribution", err)
	}
	ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{combined}})
	if err != nil || len(ops) != 3 {
		t.Fatal("combined privacy selection requires exactly three operations", err)
	}
	h, doc, err := identityhttp.NewRouter(policy, ops, nil)
	if err != nil || len(doc.Operations()) != 3 {
		t.Fatal("compose documented combined privacy router", err)
	}
	before := atomicCount()
	got := send(h, true, "")
	if got.Code != http.StatusOK || got.Header().Get("Cache-Control") != "no-store" || len(got.Header().Values("Set-Cookie")) != 0 {
		t.Fatal("fresh owner status failed or returned ambient cookie state", got.Code)
	}
	var result struct {
		Status        identity.PrivacyExportStatus        `json:"status"`
		Version       uint64                              `json:"version"`
		ObjectState   string                              `json:"objectState"`
		Contributors  []json.RawMessage                   `json:"contributors"`
		ErasureStatus identity.PrivacyExportErasureStatus `json:"erasureStatus"`
	}
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(got.Body.Bytes(), &result); err != nil || result.Status != identity.PrivacyExportReady ||
		result.Version != original.PublicationGeneration || result.ObjectState != "published" ||
		len(result.Contributors) == 0 || result.ErasureStatus != identity.PrivacyExportErasureNotRequired {
		t.Fatal("HTTP status did not return the exact native ready observation", err)
	}
	if err := json.Unmarshal(got.Body.Bytes(), &keys); err != nil || len(keys) != 6 || keys["expiresAt"] == nil {
		t.Fatal("HTTP status returned unexpected publication metadata", err)
	}
	if after := atomicCount(); after-before != 2 {
		t.Fatal("HTTP status must admit the original IP and owner through the real shared store", after-before)
	}
	for _, row := range []struct {
		cookie bool
		origin string
		code   int
	}{{false, "", http.StatusUnauthorized}, {true, "https://another.example.test", http.StatusForbidden}} {
		got := send(h, row.cookie, row.origin)
		var wire map[string]string
		jsonFailure := json.Unmarshal(got.Body.Bytes(), &wire) == nil && len(wire) == 1 && wire["error"] != ""
		originDenial := row.code == http.StatusForbidden && got.Body.String() == "identity.http.origin_denied\n"
		if got.Code != row.code || (!jsonFailure && !originDenial) || len(got.Header().Values("Set-Cookie")) != 0 {
			t.Fatal("denied HTTP status disclosed publication metadata", got.Code)
		}
	}
}
