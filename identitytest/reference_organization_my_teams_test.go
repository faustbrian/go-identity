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

func TestReferenceOrganizationMyTeamsLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_ORGANIZATION_MY_TEAMS_STDIN") != "1" {
		t.Skip("no isolated Reference current-user organization teams fixture supplied")
	}
	var fixture struct {
		Origin, Certificate, MemberBearer, OrganizationID, TeamID string
	}
	const inputLimit = 16384
	wire, err := io.ReadAll(io.LimitReader(os.Stdin, inputLimit+1))
	defer clear(wire)
	if err != nil || len(wire) > inputLimit || json.Unmarshal(wire, &fixture) != nil ||
		fixture.MemberBearer == "" || fixture.OrganizationID == "" || fixture.TeamID == "" {
		t.Fatal("invalid private current-user organization teams fixture")
	}
	origin, err := canonicalReferenceDriverOrigin(fixture.Origin)
	trust := x509.NewCertPool()
	if err != nil || !trust.AppendCertsFromPEM([]byte(fixture.Certificate)) {
		t.Fatal("invalid current-user organization teams loopback trust")
	}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: trust, MinVersion: tls.VersionTLS13},
		MaxConnsPerHost: 2, MaxIdleConns: 2, TLSHandshakeTimeout: 2 * time.Second, ResponseHeaderTimeout: 6 * time.Second,
	}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport, Timeout: 8 * time.Second}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	read := func(bearer, cursor string, status int) map[string]json.RawMessage {
		t.Helper()
		response, err := identitytest.IdentitytestOrganizationMyTeams(t, ctx, identitytest.OrganizationMyTeamsRequest{
			Client: client, Origin: origin.String(), Bearer: bearer, OrganizationID: fixture.OrganizationID, Limit: 1, Cursor: cursor,
		})
		if err != nil || response == nil || response.Body == nil {
			t.Fatal("native current-user organization teams request failed")
		}
		defer response.Body.Close()
		query := url.Values{"organizationID": {fixture.OrganizationID}, "limit": {"1"}}
		if cursor != "" {
			query.Set("cursor", cursor)
		}
		request := response.Request
		if response.StatusCode != status || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || response.ProtoMajor != 1 ||
			request == nil || request.URL == nil || request.URL.String() != origin.String()+"/v1/organization/team/list-mine?"+query.Encode() ||
			request.Method != http.MethodGet || request.ContentLength != 0 || request.Body != nil && request.Body != http.NoBody ||
			len(request.TransferEncoding) != 0 || len(request.Trailer) != 0 || request.GetBody != nil || len(request.Cookies()) != 0 ||
			response.Header.Get("Cache-Control") != "no-store" || len(response.Header.Values("Set-Cookie")) != 0 || len(response.Header.Values("X-CSRF-Token")) != 0 {
			t.Fatalf("current-user organization teams lost verified read-only request or native response custody (HTTP %d)", response.StatusCode)
		}
		for _, header := range []string{"Origin", "X-API-Key", "X-CSRF-Token", "Idempotency-Key", "Content-Type"} {
			if len(request.Header.Values(header)) != 0 {
				t.Fatal("current-user organization teams introduced authority or metadata outside the native read contract")
			}
		}
		if bearer == "" && len(request.Header.Values("Authorization")) != 0 || bearer != "" &&
			(request.Header.Get("Authorization") != "Bearer "+bearer || len(request.Header.Values("Authorization")) != 1) {
			t.Fatal("current-user organization teams substituted the original bearer authority")
		}
		var body map[string]json.RawMessage
		if readReferenceConsumerJSON(response, &body) != nil || body == nil {
			t.Fatal("current-user organization teams did not return bounded native JSON")
		}
		for _, value := range body {
			if bytes.Contains(value, []byte(fixture.MemberBearer)) {
				t.Fatal("current-user organization teams disclosed original bearer custody")
			}
		}
		return body
	}
	page := func(cursor string) ([]map[string]json.RawMessage, string, uint64) {
		t.Helper()
		body := read(fixture.MemberBearer, cursor, http.StatusOK)
		var organizationVersion uint64
		var teams []map[string]json.RawMessage
		if json.Unmarshal(body["organizationVersion"], &organizationVersion) != nil || organizationVersion == 0 ||
			json.Unmarshal(body["teams"], &teams) != nil || teams == nil || len(teams) > 1 {
			t.Fatal("current-user organization teams lost the bounded native team and organization-version projection")
		}
		var next string
		if raw, present := body["nextCursor"]; present {
			if len(body) != 3 || json.Unmarshal(raw, &next) != nil || next == "" || len(teams) != 1 {
				t.Fatal("current-user organization teams returned an invalid continuation projection")
			}
		} else if len(body) != 2 {
			t.Fatal("current-user organization teams disclosed fields outside its native page projection")
		}
		for _, team := range teams {
			var id, name string
			var version uint64
			// The native parent creates this team and commits the exact current
			// member's admission before handing the original bearer to this test.
			if len(team) != 3 || json.Unmarshal(team["id"], &id) != nil || id != fixture.TeamID ||
				json.Unmarshal(team["name"], &name) != nil || name != "Consumer team" ||
				json.Unmarshal(team["version"], &version) != nil || version == 0 {
				t.Fatal("current-user organization teams omitted or substituted the genuine admitted team")
			}
			if next != "" && next != id {
				t.Fatal("current-user organization teams changed the native exclusive team-ID cursor")
			}
		}
		return teams, next, organizationVersion
	}
	first, next, organizationVersion := page("")
	if len(first) != 1 {
		t.Fatal("current-user organization teams did not expose the genuine current team admission")
	}
	if next != "" {
		ended, finalCursor, finalVersion := page(next)
		if len(ended) != 0 || finalCursor != "" || finalVersion != organizationVersion {
			t.Fatal("explicit native team continuation did not preserve the current empty terminal page")
		}
	}
	denial := read("", "", http.StatusBadRequest)
	var code string
	if len(denial) != 1 || json.Unmarshal(denial["error"], &code) != nil || code != "invalid_request" {
		t.Fatal("anonymous current-user organization teams did not preserve the native safe rejection")
	}
	t.Log("identitytest organization teams verified")
}
