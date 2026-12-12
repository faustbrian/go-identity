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

func TestReferenceOrganizationAdminTeamListLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_ORGANIZATION_ADMIN_TEAM_LIST_STDIN") != "1" {
		t.Skip("no isolated Reference manager team inventory fixture supplied")
	}
	var fixture struct {
		Origin, Certificate, OwnerBearer, MemberBearer string
		OrganizationID, TeamID                         string
	}
	const inputLimit = 16384
	wire, err := io.ReadAll(io.LimitReader(os.Stdin, inputLimit+1))
	defer clear(wire)
	if err != nil || len(wire) > inputLimit || json.Unmarshal(wire, &fixture) != nil ||
		fixture.OwnerBearer == "" || fixture.MemberBearer == "" || fixture.OwnerBearer == fixture.MemberBearer ||
		fixture.OrganizationID == "" || fixture.TeamID == "" {
		t.Fatal("invalid private manager team inventory fixture")
	}
	origin, err := canonicalReferenceDriverOrigin(fixture.Origin)
	trust := x509.NewCertPool()
	if err != nil || !trust.AppendCertsFromPEM([]byte(fixture.Certificate)) {
		t.Fatal("invalid manager team inventory loopback trust")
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
		response, err := identitytest.IdentitytestOrganizationAdminTeamList(t, ctx, identitytest.OrganizationAdminTeamListRequest{
			Client: client, Origin: origin.String(), Bearer: bearer, OrganizationID: fixture.OrganizationID, Limit: 1, Cursor: cursor,
		})
		if err != nil || response == nil || response.Body == nil {
			t.Fatal("native manager team inventory request failed")
		}
		defer response.Body.Close()
		query := url.Values{"organizationID": {fixture.OrganizationID}, "limit": {"1"}}
		if cursor != "" {
			query.Set("cursor", cursor)
		}
		request := response.Request
		if response.StatusCode != status || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || response.ProtoMajor != 1 ||
			request == nil || request.URL == nil || request.URL.String() != origin.String()+"/v1/organization/team/list?"+query.Encode() ||
			request.Method != http.MethodGet || request.ContentLength != 0 || request.Body != nil && request.Body != http.NoBody ||
			len(request.TransferEncoding) != 0 || len(request.Trailer) != 0 || request.GetBody != nil || len(request.Cookies()) != 0 ||
			response.Header.Get("Cache-Control") != "no-store" || len(response.Header.Values("Set-Cookie")) != 0 || len(response.Header.Values("X-CSRF-Token")) != 0 {
			t.Fatalf("manager team inventory lost verified request or native response custody (HTTP %d)", response.StatusCode)
		}
		for _, header := range []string{"Origin", "X-API-Key", "X-CSRF-Token", "Idempotency-Key", "Content-Type"} {
			if len(request.Header.Values(header)) != 0 {
				t.Fatal("manager team inventory introduced authority or mutation metadata")
			}
		}
		if bearer == "" && len(request.Header.Values("Authorization")) != 0 || bearer != "" &&
			(request.Header.Get("Authorization") != "Bearer "+bearer || len(request.Header.Values("Authorization")) != 1) {
			t.Fatal("manager team inventory substituted original bearer authority")
		}
		var body map[string]json.RawMessage
		if readReferenceConsumerJSON(response, &body) != nil || body == nil {
			t.Fatal("manager team inventory did not return bounded native JSON")
		}
		for _, value := range body {
			if bytes.Contains(value, []byte(fixture.OwnerBearer)) || bytes.Contains(value, []byte(fixture.MemberBearer)) {
				t.Fatal("manager team inventory disclosed original bearer custody")
			}
		}
		return body
	}
	page := func(cursor string, count int) {
		t.Helper()
		body := read(fixture.OwnerBearer, cursor, http.StatusOK)
		var version uint64
		var teams []map[string]json.RawMessage
		if json.Unmarshal(body["organizationVersion"], &version) != nil || version != 5 ||
			json.Unmarshal(body["teams"], &teams) != nil || teams == nil || len(teams) != count {
			t.Fatal("manager team inventory lost genuine native organization epoch or bounded page")
		}
		if raw, present := body["nextCursor"]; present {
			var next string
			if len(body) != 3 || count != 1 || json.Unmarshal(raw, &next) != nil || next != fixture.TeamID {
				t.Fatal("manager team inventory changed native exclusive team-ID continuation")
			}
		} else if len(body) != 2 {
			t.Fatal("manager team inventory disclosed fields outside its safe native page")
		}
		for _, team := range teams {
			var id string
			var name string
			var version uint64
			if len(team) != 3 || json.Unmarshal(team["id"], &id) != nil || id != fixture.TeamID ||
				json.Unmarshal(team["name"], &name) != nil || name != "Renamed team" ||
				json.Unmarshal(team["version"], &version) != nil || version != 3 {
				t.Fatal("manager team inventory omitted or substituted the genuine renamed native team")
			}
		}
	}
	page("", 1)
	// This explicit exclusive-ID request proves the empty terminal page without
	// turning the helper into an automatic pagination owner.
	page(fixture.TeamID, 0)
	for _, scenario := range []struct {
		bearer string
		status int
		code   string
	}{
		{fixture.MemberBearer, http.StatusForbidden, "forbidden"},
		{"", http.StatusBadRequest, "invalid_request"},
	} {
		body := read(scenario.bearer, "", scenario.status)
		var code string
		if len(body) != 1 || json.Unmarshal(body["error"], &code) != nil || code != scenario.code {
			t.Fatal("ordinary member or anonymous inventory did not preserve native safe rejection")
		}
	}
	t.Log("identitytest organization admin team list verified")
}
