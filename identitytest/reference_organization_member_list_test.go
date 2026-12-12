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

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

func TestReferenceOrganizationMemberListLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_ORGANIZATION_MEMBER_LIST_STDIN") != "1" {
		t.Skip("no isolated Reference organization member-list fixture supplied")
	}
	var fixture struct {
		Origin, Certificate, OwnerBearer, OrganizationID, OwnerUserID, MemberUserID string
	}
	const inputLimit = 16384
	wire, err := io.ReadAll(io.LimitReader(os.Stdin, inputLimit+1))
	defer clear(wire)
	if err != nil || len(wire) > inputLimit || json.Unmarshal(wire, &fixture) != nil ||
		fixture.OwnerBearer == "" || fixture.OrganizationID == "" || fixture.OwnerUserID == "" || fixture.MemberUserID == "" || fixture.OwnerUserID == fixture.MemberUserID {
		t.Fatal("invalid private organization member-list fixture")
	}
	origin, err := canonicalReferenceDriverOrigin(fixture.Origin)
	trust := x509.NewCertPool()
	if err != nil || !trust.AppendCertsFromPEM([]byte(fixture.Certificate)) {
		t.Fatal("invalid organization member-list loopback trust")
	}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: trust, MinVersion: tls.VersionTLS13},
		MaxConnsPerHost: 2, MaxIdleConns: 2, TLSHandshakeTimeout: 2 * time.Second, ResponseHeaderTimeout: 6 * time.Second,
	}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport, Timeout: 8 * time.Second}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	read := func(bearer string, limit uint16, cursor identity.UserID, status int) map[string]json.RawMessage {
		t.Helper()
		response, err := identitytest.IdentitytestOrganizationMemberList(t, ctx, identitytest.OrganizationMemberListRequest{
			Client: client, Origin: origin.String(), Bearer: bearer, OrganizationID: fixture.OrganizationID, Limit: limit, Cursor: cursor,
		})
		if err != nil || response == nil || response.Body == nil {
			t.Fatal("native organization member-list request failed")
		}
		defer response.Body.Close()
		query := url.Values{"organizationID": {fixture.OrganizationID}}
		if limit != 0 {
			query.Set("limit", strconv.FormatUint(uint64(limit), 10))
		}
		if cursor != "" {
			query.Set("cursor", string(cursor))
		}
		request := response.Request
		if response.StatusCode != status || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || response.ProtoMajor != 1 ||
			request == nil || request.URL == nil || request.URL.String() != origin.String()+"/v1/organization/member/list?"+query.Encode() ||
			request.Method != http.MethodGet || request.ContentLength != 0 || request.Body != nil && request.Body != http.NoBody ||
			len(request.TransferEncoding) != 0 || len(request.Trailer) != 0 || request.GetBody != nil || len(request.Cookies()) != 0 ||
			len(response.Header.Values("Set-Cookie")) != 0 || len(response.Header.Values("X-CSRF-Token")) != 0 {
			t.Fatalf("organization members lost verified read-only request or native response custody (HTTP %d)", response.StatusCode)
		}
		for _, header := range []string{"Origin", "X-API-Key", "X-CSRF-Token", "Idempotency-Key", "Content-Type"} {
			if len(request.Header.Values(header)) != 0 {
				t.Fatal("organization member-list introduced authority or metadata outside the native read contract")
			}
		}
		if bearer == "" && len(request.Header.Values("Authorization")) != 0 || bearer != "" &&
			(request.Header.Get("Authorization") != "Bearer "+bearer || len(request.Header.Values("Authorization")) != 1) {
			t.Fatal("organization member-list substituted the original bearer authority")
		}
		var body map[string]json.RawMessage
		if readReferenceConsumerJSON(response, &body) != nil || body == nil {
			t.Fatal("organization member-list did not return bounded native JSON")
		}
		for _, value := range body {
			if bytes.Contains(value, []byte(fixture.OwnerBearer)) {
				t.Fatal("organization member-list disclosed original bearer custody")
			}
		}
		return body
	}
	type member struct {
		userID string
		role   string
	}
	decodeMember := func(raw json.RawMessage) member {
		t.Helper()
		var fields map[string]json.RawMessage
		var entry member
		var version uint64
		if json.Unmarshal(raw, &fields) != nil || len(fields) != 3 ||
			json.Unmarshal(fields["userID"], &entry.userID) != nil || entry.userID == "" ||
			json.Unmarshal(fields["role"], &entry.role) != nil || entry.role == "" ||
			json.Unmarshal(fields["version"], &version) != nil || version == 0 {
			t.Fatal("organization member-list lost its closed current membership projection")
		}
		return entry
	}
	page := func(limit uint16, cursor identity.UserID) ([]member, identity.UserID) {
		t.Helper()
		body := read(fixture.OwnerBearer, limit, cursor, http.StatusOK)
		var organization map[string]json.RawMessage
		var id, name, slug string
		var version uint64
		if json.Unmarshal(body["organization"], &organization) != nil || len(organization) != 4 ||
			json.Unmarshal(organization["id"], &id) != nil || id != fixture.OrganizationID ||
			json.Unmarshal(organization["name"], &name) != nil || name == "" ||
			json.Unmarshal(organization["slug"], &slug) != nil || slug == "" ||
			json.Unmarshal(organization["version"], &version) != nil || version == 0 {
			t.Fatal("organization member-list lost the exact current organization projection")
		}
		actor := decodeMember(body["membership"])
		if actor.userID != fixture.OwnerUserID || actor.role != "owner" {
			t.Fatal("organization member-list substituted current owner membership")
		}
		var rows []json.RawMessage
		maximum := int(limit)
		if maximum == 0 {
			maximum = 100 // Native ListMembers default when the query is absent.
		}
		if json.Unmarshal(body["members"], &rows) != nil || rows == nil || len(rows) > maximum {
			t.Fatal("organization member-list lost its bounded native members array")
		}
		var next identity.UserID
		if raw, present := body["nextCursor"]; present {
			if len(body) != 4 || json.Unmarshal(raw, &next) != nil || next == "" || len(rows) == 0 {
				t.Fatal("organization member-list returned an invalid continuation projection")
			}
		} else if len(body) != 3 {
			t.Fatal("organization member-list disclosed fields outside its native page projection")
		}
		members := make([]member, 0, len(rows))
		for _, row := range rows {
			members = append(members, decodeMember(row))
		}
		if next != "" && string(next) != members[len(members)-1].userID {
			t.Fatal("organization member-list changed the native exclusive user-ID cursor")
		}
		return members, next
	}
	expectMembers := func(members []member) {
		t.Helper()
		seen := make(map[string]string, 2)
		for _, entry := range members {
			if _, duplicate := seen[entry.userID]; duplicate {
				t.Fatal("organization member-list repeated a genuine membership")
			}
			seen[entry.userID] = entry.role
		}
		if len(seen) != 2 || seen[fixture.OwnerUserID] != "owner" || seen[fixture.MemberUserID] != "member" {
			t.Fatal("organization member-list omitted or substituted genuine current owner/member roles")
		}
	}
	all, defaultCursor := page(0, "")
	if defaultCursor != "" {
		t.Fatal("native default member page did not contain both genuine memberships")
	}
	expectMembers(all)
	var paged []member
	cursor := identity.UserID("")
	seenCursors := make(map[identity.UserID]bool, 2)
	for pageIndex := 0; ; pageIndex++ {
		// Two genuine memberships need at most two nonempty size-one pages
		// plus a native empty terminal page; never follow an unbounded cursor.
		if pageIndex >= 3 {
			t.Fatal("organization member continuation did not reach its observed end")
		}
		members, next := page(1, cursor)
		paged = append(paged, members...)
		if next == "" {
			break
		}
		if seenCursors[next] {
			t.Fatal("organization member-list repeated a native continuation")
		}
		seenCursors[next] = true
		cursor = next
	}
	expectMembers(paged)
	denial := read("", 0, "", http.StatusBadRequest)
	var code string
	if len(denial) != 1 || json.Unmarshal(denial["error"], &code) != nil || code != "invalid_request" {
		t.Fatal("anonymous member-list did not preserve the native safe rejection")
	}
	t.Log("identitytest organization members verified")
}
