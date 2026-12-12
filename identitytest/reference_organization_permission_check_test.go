package identitytest_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/identitytest"
)

func TestReferenceOrganizationPermissionCheckLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_ORGANIZATION_PERMISSION_CHECK_STDIN") != "1" {
		t.Skip("no isolated Reference organization permission fixture supplied")
	}
	var fixture struct {
		Origin, Certificate, MemberBearer, OrganizationID string
		Action, ResourceType, ResourceID, Decision        string
		OrganizationVersion                               uint64
	}
	const inputLimit = 16384
	wire, err := io.ReadAll(io.LimitReader(os.Stdin, inputLimit+1))
	defer clear(wire)
	if err != nil || len(wire) > inputLimit || json.Unmarshal(wire, &fixture) != nil ||
		fixture.MemberBearer == "" || fixture.OrganizationID == "" || fixture.OrganizationVersion == 0 ||
		fixture.Action != "document.read" || fixture.ResourceType != "document" || fixture.ResourceID != "one" ||
		fixture.Decision != "allow" && fixture.Decision != "deny" {
		t.Fatal("invalid private organization permission fixture")
	}
	origin, err := canonicalReferenceDriverOrigin(fixture.Origin)
	trust := x509.NewCertPool()
	if err != nil || !trust.AppendCertsFromPEM([]byte(fixture.Certificate)) {
		t.Fatal("invalid organization permission loopback trust")
	}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: trust, MinVersion: tls.VersionTLS13},
		MaxConnsPerHost: 2, MaxIdleConns: 2, TLSHandshakeTimeout: 2 * time.Second, ResponseHeaderTimeout: 6 * time.Second,
	}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport, Timeout: 8 * time.Second}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	read := func(bearer string, status int) map[string]json.RawMessage {
		t.Helper()
		response, err := identitytest.IdentitytestOrganizationPermissionCheck(t, ctx, identitytest.OrganizationPermissionCheckRequest{
			Client: client, Origin: origin.String(), Bearer: bearer,
			OrganizationID: fixture.OrganizationID, OrganizationVersion: fixture.OrganizationVersion,
			Action: fixture.Action, ResourceType: fixture.ResourceType, ResourceID: fixture.ResourceID,
		})
		if err != nil || response == nil || response.Body == nil {
			t.Fatal("native organization permission request failed")
		}
		defer response.Body.Close()
		query := url.Values{
			"organizationID": {fixture.OrganizationID}, "organizationVersion": {strconv.FormatUint(fixture.OrganizationVersion, 10)},
			"action": {fixture.Action}, "resourceType": {fixture.ResourceType}, "resourceID": {fixture.ResourceID},
		}
		request := response.Request
		if response.StatusCode != status || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || response.ProtoMajor != 1 ||
			request == nil || request.URL == nil || request.URL.String() != origin.String()+"/v1/organization/permission-check?"+query.Encode() ||
			request.Method != http.MethodGet || request.ContentLength != 0 || request.Body != nil && request.Body != http.NoBody ||
			len(request.TransferEncoding) != 0 || len(request.Trailer) != 0 || request.GetBody != nil || len(request.Cookies()) != 0 ||
			response.Header.Get("Cache-Control") != "no-store" || len(response.Header.Values("Set-Cookie")) != 0 || len(response.Header.Values("X-CSRF-Token")) != 0 {
			t.Fatalf("organization permission lost verified read-only request or native response custody (HTTP %d)", response.StatusCode)
		}
		for _, header := range []string{"Origin", "X-API-Key", "X-CSRF-Token", "Idempotency-Key", "Content-Type"} {
			if len(request.Header.Values(header)) != 0 {
				t.Fatal("organization permission introduced authority or metadata outside the native read contract")
			}
		}
		if bearer == "" && len(request.Header.Values("Authorization")) != 0 || bearer != "" &&
			(request.Header.Get("Authorization") != "Bearer "+bearer || len(request.Header.Values("Authorization")) != 1) {
			t.Fatal("organization permission substituted original bearer authority")
		}
		var body map[string]json.RawMessage
		if readReferenceConsumerJSON(response, &body) != nil || body == nil {
			t.Fatal("organization permission did not return bounded native JSON")
		}
		for _, value := range body {
			if bytes.Contains(value, []byte(fixture.MemberBearer)) {
				t.Fatal("organization permission disclosed original bearer custody")
			}
		}
		return body
	}
	decision := read(fixture.MemberBearer, http.StatusOK)
	var outcome string
	var epoch uint64
	if len(decision) != 2 || json.Unmarshal(decision["decision"], &outcome) != nil || outcome != fixture.Decision ||
		json.Unmarshal(decision["organizationVersion"], &epoch) != nil || epoch != fixture.OrganizationVersion {
		t.Fatal("organization permission changed the native exact-epoch allow/deny projection")
	}
	denial := read("", http.StatusBadRequest)
	var code string
	if len(denial) != 1 || json.Unmarshal(denial["error"], &code) != nil || code != "invalid_request" {
		t.Fatal("anonymous organization permission did not preserve the native safe rejection")
	}
	t.Log("identitytest organization permission verified")
}
