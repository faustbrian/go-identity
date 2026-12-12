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
	"testing"
	"time"

	"github.com/faustbrian/go-identity/identitytest"
)

func TestReferenceOrganizationGetLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_ORGANIZATION_GET_STDIN") != "1" {
		t.Skip("no isolated Reference organization get fixture supplied")
	}
	var fixture struct {
		Origin, Certificate, OwnerBearer, OutsiderBearer, FirstOrganizationID, SecondOrganizationID string
	}
	const inputLimit = 16384
	wire, err := io.ReadAll(io.LimitReader(os.Stdin, inputLimit+1))
	defer clear(wire)
	if err != nil || len(wire) > inputLimit || json.Unmarshal(wire, &fixture) != nil ||
		fixture.OwnerBearer == "" || fixture.OutsiderBearer == "" || fixture.OwnerBearer == fixture.OutsiderBearer ||
		fixture.FirstOrganizationID == "" || fixture.SecondOrganizationID == "" || fixture.FirstOrganizationID == fixture.SecondOrganizationID {
		t.Fatal("invalid private organization get fixture")
	}
	origin, err := canonicalReferenceDriverOrigin(fixture.Origin)
	trust := x509.NewCertPool()
	if err != nil || !trust.AppendCertsFromPEM([]byte(fixture.Certificate)) {
		t.Fatal("invalid organization get loopback trust")
	}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: trust, MinVersion: tls.VersionTLS13},
		MaxConnsPerHost: 2, MaxIdleConns: 2, TLSHandshakeTimeout: 2 * time.Second, ResponseHeaderTimeout: 6 * time.Second,
	}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport, Timeout: 8 * time.Second}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	read := func(bearer, organizationID string, status int) map[string]json.RawMessage {
		t.Helper()
		response, err := identitytest.IdentitytestOrganizationGet(t, ctx, identitytest.OrganizationGetRequest{
			Client: client, Origin: origin.String(), Bearer: bearer, OrganizationID: organizationID,
		})
		if err != nil || response == nil || response.Body == nil {
			t.Fatal("native organization get request failed")
		}
		defer response.Body.Close()
		query := url.Values{"organizationID": {organizationID}}
		request := response.Request
		if response.StatusCode != status || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || response.ProtoMajor != 1 ||
			request == nil || request.URL == nil || request.URL.String() != origin.String()+"/v1/organization/get?"+query.Encode() ||
			request.Method != http.MethodGet || request.ContentLength != 0 || request.Body != nil && request.Body != http.NoBody ||
			len(request.TransferEncoding) != 0 || len(request.Trailer) != 0 || request.GetBody != nil || len(request.Cookies()) != 0 ||
			len(response.Header.Values("Set-Cookie")) != 0 || len(response.Header.Values("X-CSRF-Token")) != 0 {
			t.Fatalf("organization get lost verified read-only request or native response custody (HTTP %d)", response.StatusCode)
		}
		for _, header := range []string{"Origin", "X-API-Key", "X-CSRF-Token", "Idempotency-Key", "Content-Type"} {
			if len(request.Header.Values(header)) != 0 {
				t.Fatal("organization get introduced authority or metadata outside the native read contract")
			}
		}
		if bearer == "" && len(request.Header.Values("Authorization")) != 0 || bearer != "" &&
			(request.Header.Get("Authorization") != "Bearer "+bearer || len(request.Header.Values("Authorization")) != 1) {
			t.Fatal("organization get substituted the original bearer authority")
		}
		var body map[string]json.RawMessage
		if readReferenceConsumerJSON(response, &body) != nil || body == nil {
			t.Fatal("organization get did not return bounded native JSON")
		}
		for _, value := range body {
			if bytes.Contains(value, []byte(fixture.OwnerBearer)) || bytes.Contains(value, []byte(fixture.OutsiderBearer)) {
				t.Fatal("organization get disclosed original bearer custody")
			}
		}
		return body
	}
	ownerID := ""
	for _, organizationID := range []string{fixture.FirstOrganizationID, fixture.SecondOrganizationID} {
		body := read(fixture.OwnerBearer, organizationID, http.StatusOK)
		var organization, membership map[string]json.RawMessage
		if len(body) != 2 || json.Unmarshal(body["organization"], &organization) != nil || len(organization) != 4 ||
			json.Unmarshal(body["membership"], &membership) != nil || len(membership) != 3 {
			t.Fatal("organization get disclosed fields outside its safe native projection")
		}
		var id, name, slug, userID, role string
		var version, membershipVersion uint64
		if json.Unmarshal(organization["id"], &id) != nil || id != organizationID ||
			json.Unmarshal(organization["name"], &name) != nil || name == "" ||
			json.Unmarshal(organization["slug"], &slug) != nil || slug == "" ||
			json.Unmarshal(organization["version"], &version) != nil || version == 0 ||
			json.Unmarshal(membership["userID"], &userID) != nil || userID == "" ||
			json.Unmarshal(membership["role"], &role) != nil || role != "owner" ||
			json.Unmarshal(membership["version"], &membershipVersion) != nil || membershipVersion == 0 {
			t.Fatal("owner read lost the exact committed organization or native current owner membership")
		}
		if ownerID != "" && userID != ownerID {
			t.Fatal("organization get substituted another subject across the original owner reads")
		}
		ownerID = userID
	}
	for _, scenario := range []struct {
		bearer string
		status int
		code   string
	}{
		{fixture.OutsiderBearer, http.StatusForbidden, "forbidden"},
		{"", http.StatusBadRequest, "invalid_request"},
	} {
		body := read(scenario.bearer, fixture.SecondOrganizationID, scenario.status)
		var code string
		if len(body) != 1 || json.Unmarshal(body["error"], &code) != nil || code != scenario.code {
			t.Fatal("outsider or anonymous get did not preserve the distinct native safe rejection")
		}
	}
	t.Log("identitytest organization get verified")
}
