package identitytest_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

func TestReferenceOrganizationActiveSelectionLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_ORGANIZATION_ACTIVE_SELECTION_STDIN") != "1" {
		t.Skip("no isolated Reference organization selection fixture supplied")
	}
	var fixture struct {
		Origin, Certificate, FirstBearer, SecondBearer, FirstOrganization, SecondOrganization string
	}
	wire, err := io.ReadAll(io.LimitReader(os.Stdin, 16385))
	defer clear(wire)
	if err != nil || len(wire) > 16384 || json.Unmarshal(wire, &fixture) != nil || fixture.FirstBearer == "" || fixture.SecondBearer == "" || fixture.FirstBearer == fixture.SecondBearer || fixture.FirstOrganization == "" || fixture.SecondOrganization == "" || fixture.FirstOrganization == fixture.SecondOrganization {
		t.Fatal("invalid private organization selection fixture")
	}
	origin, err := canonicalReferenceDriverOrigin(fixture.Origin)
	trust := x509.NewCertPool()
	if err != nil || !trust.AppendCertsFromPEM([]byte(fixture.Certificate)) {
		t.Fatal("invalid organization selection loopback trust")
	}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: trust, MinVersion: tls.VersionTLS13},
		MaxConnsPerHost: 2, MaxIdleConns: 2, TLSHandshakeTimeout: 2 * time.Second, ResponseHeaderTimeout: 6 * time.Second,
	}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport, Timeout: 8 * time.Second}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	read := func(response *http.Response, err error, target any) {
		t.Helper()
		if response != nil && response.Body != nil {
			defer response.Body.Close()
		}
		if err != nil || response == nil || response.StatusCode != http.StatusOK || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || len(response.Cookies()) != 0 || readReferenceConsumerJSON(response, target) != nil {
			t.Fatal("organization selection lost verified native response or custody")
		}
	}
	expect := func(bearer, want string) {
		t.Helper()
		var result struct {
			Selected     bool `json:"selected"`
			Organization *struct {
				ID string `json:"id"`
			} `json:"organization"`
		}
		response, err := identitytest.IdentitytestOrganizationActiveGet(t, ctx, identitytest.OrganizationActiveGetRequest{Client: client, Origin: origin.String(), Bearer: bearer})
		read(response, err, &result)
		if want == "" && (result.Selected || result.Organization != nil) || want != "" && (!result.Selected || result.Organization == nil || result.Organization.ID != want) {
			t.Fatal("native read returned another session selection")
		}
	}
	type receipt struct {
		Committed     bool   `json:"committed"`
		CommandID     string `json:"commandID"`
		BeforeVersion uint64 `json:"beforeVersion"`
		AfterVersion  uint64 `json:"afterVersion"`
	}
	set := func(bearer, key string, selection identitytest.OrganizationActiveSelection) receipt {
		t.Helper()
		response, err := identitytest.IdentitytestOrganizationActiveSet(t, ctx, identitytest.OrganizationActiveSetRequest{
			Client: client, Origin: origin.String(), Bearer: bearer, Selection: selection, RequestKey: key,
		})
		var result receipt
		read(response, err, &result)
		if _, err := identity.ParseCommandID(result.CommandID); err != nil || !result.Committed || result.BeforeVersion == 0 || result.AfterVersion != result.BeforeVersion+1 {
			t.Fatal("native organization selection did not commit adjacent session versions")
		}
		return result
	}
	first, err := identitytest.NewOrganizationActiveSelection(fixture.FirstOrganization)
	if err != nil {
		t.Fatal("fixture first organization could not be selected")
	}
	second, err := identitytest.NewOrganizationActiveSelection(fixture.SecondOrganization)
	if err != nil {
		t.Fatal("fixture second organization could not be selected")
	}
	a, b := fixture.FirstBearer, fixture.SecondBearer
	expect(a, "")
	expect(b, "")
	original := set(a, "external-select-organization-a", first)
	expect(a, fixture.FirstOrganization)
	expect(b, "")
	set(b, "external-select-organization-b", first)
	switched := set(a, "external-switch-organization-a", second)
	if switched.BeforeVersion != original.AfterVersion || switched.CommandID == original.CommandID || set(a, "external-select-organization-a", first) != original {
		t.Fatal("switch or original-key replay lost the native command and version")
	}
	expect(a, fixture.SecondOrganization)
	cleared := set(a, "external-clear-organization-a", identitytest.ClearOrganizationActiveSelection())
	if cleared.BeforeVersion != switched.AfterVersion {
		t.Fatal("clear did not follow the current session version")
	}
	expect(a, "")
	expect(b, fixture.FirstOrganization)
	t.Log("identitytest organization active selection verified")
}
