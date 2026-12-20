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

func TestReferenceOrganizationListLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_ORGANIZATION_LIST_STDIN") != "1" {
		t.Skip("no isolated Reference organization list fixture supplied")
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
		t.Fatal("invalid private organization list fixture")
	}
	origin, err := canonicalReferenceDriverOrigin(fixture.Origin)
	trust := x509.NewCertPool()
	if err != nil || !trust.AppendCertsFromPEM([]byte(fixture.Certificate)) {
		t.Fatal("invalid organization list loopback trust")
	}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: trust, MinVersion: tls.VersionTLS13},
		MaxConnsPerHost: 2, MaxIdleConns: 2, TLSHandshakeTimeout: 2 * time.Second, ResponseHeaderTimeout: 6 * time.Second,
	}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport, Timeout: 8 * time.Second}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	assertReferenceToolkitAuthHeaders(t, ctx, client, origin.String(), fixture.OwnerBearer)

	read := func(bearer, cursor string, status int) map[string]json.RawMessage {
		t.Helper()
		response, err := identitytest.IdentitytestOrganizationList(t, ctx, identitytest.OrganizationListRequest{
			Client: client, Origin: origin.String(), Bearer: bearer, Limit: 1, Cursor: cursor,
		})
		if err != nil || response == nil || response.Body == nil {
			t.Fatal("native organization list request failed")
		}
		defer response.Body.Close()
		query := url.Values{"limit": {"1"}}
		if cursor != "" {
			query.Set("cursor", cursor)
		}
		request := response.Request
		if response.StatusCode != status || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || response.ProtoMajor != 1 ||
			request == nil || request.URL == nil || request.URL.String() != origin.String()+"/v1/organization/list?"+query.Encode() ||
			request.Method != http.MethodGet || request.ContentLength != 0 || request.Body != nil && request.Body != http.NoBody ||
			len(request.TransferEncoding) != 0 || len(request.Trailer) != 0 || request.GetBody != nil || len(request.Cookies()) != 0 ||
			len(response.Header.Values("Set-Cookie")) != 0 || len(response.Header.Values("X-CSRF-Token")) != 0 {
			t.Fatalf("organization list lost verified read-only request or native response custody (HTTP %d)", response.StatusCode)
		}
		for _, header := range []string{"Origin", "X-API-Key", "X-CSRF-Token", "Idempotency-Key", "Content-Type"} {
			if len(request.Header.Values(header)) != 0 {
				t.Fatal("organization list introduced authority or metadata outside the native read contract")
			}
		}
		if bearer == "" && len(request.Header.Values("Authorization")) != 0 || bearer != "" &&
			(request.Header.Get("Authorization") != "Bearer "+bearer || len(request.Header.Values("Authorization")) != 1) {
			t.Fatal("organization list substituted the original bearer authority")
		}
		var body map[string]json.RawMessage
		if readReferenceConsumerJSON(response, &body) != nil || body == nil {
			t.Fatal("organization list did not return bounded native JSON")
		}
		for _, value := range body {
			if bytes.Contains(value, []byte(fixture.OwnerBearer)) || bytes.Contains(value, []byte(fixture.OutsiderBearer)) {
				t.Fatal("organization list disclosed original bearer custody")
			}
		}
		return body
	}
	page := func(bearer, cursor string) ([]string, string) {
		t.Helper()
		body := read(bearer, cursor, http.StatusOK)
		var rows []map[string]json.RawMessage
		if json.Unmarshal(body["organizations"], &rows) != nil || rows == nil || len(rows) > 1 {
			t.Fatal("organization list did not return a bounded native array")
		}
		var next string
		if raw, present := body["nextCursor"]; present {
			if len(body) != 2 || json.Unmarshal(raw, &next) != nil || next == "" || len(rows) == 0 {
				t.Fatal("organization list returned an invalid continuation projection")
			}
		} else if len(body) != 1 {
			t.Fatal("organization list disclosed fields outside its native page projection")
		}
		ids := make([]string, 0, len(rows))
		for _, row := range rows {
			var id, name, slug string
			var version uint64
			if len(row) != 4 || json.Unmarshal(row["id"], &id) != nil || id == "" ||
				json.Unmarshal(row["name"], &name) != nil || name == "" ||
				json.Unmarshal(row["slug"], &slug) != nil || slug == "" ||
				json.Unmarshal(row["version"], &version) != nil || version == 0 {
				t.Fatal("organization list lost safe current metadata or exposed private authority")
			}
			ids = append(ids, id)
		}
		return ids, next
	}
	first, ownerCursor := page(fixture.OwnerBearer, "")
	if len(first) != 1 || ownerCursor == "" {
		t.Fatal("owner first page did not return one organization and a native continuation")
	}
	second, finalCursor := page(fixture.OwnerBearer, ownerCursor)
	if len(second) != 1 || finalCursor != "" {
		t.Fatal("owner continuation did not return exactly the final organization")
	}
	seen := map[string]int{fixture.FirstOrganizationID: 0, fixture.SecondOrganizationID: 0}
	for _, id := range []string{first[0], second[0]} {
		count, expected := seen[id]
		if !expected || count != 0 {
			t.Fatal("owner pages returned duplicate or foreign organization membership")
		}
		seen[id] = count + 1
	}
	if seen[fixture.FirstOrganizationID] != 1 || seen[fixture.SecondOrganizationID] != 1 {
		t.Fatal("owner pages omitted a known organization membership")
	}
	outsider, outsiderCursor := page(fixture.OutsiderBearer, "")
	if len(outsider) != 0 || outsiderCursor != "" {
		t.Fatal("outsider gained organization inventory or continuation authority")
	}
	for _, denial := range []map[string]json.RawMessage{
		read(fixture.OutsiderBearer, ownerCursor, http.StatusBadRequest),
		read("", "", http.StatusBadRequest),
	} {
		var code string
		if len(denial) != 1 || json.Unmarshal(denial["error"], &code) != nil || code != "invalid_request" {
			t.Fatal("foreign cursor or anonymous request did not retain the native safe rejection")
		}
	}
	t.Log("identitytest organization list verified")
}
