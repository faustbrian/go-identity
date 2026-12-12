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
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/identitytest"
)

func TestReferenceSCIMGroupReadLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_SCIM_GROUP_READ_STDIN") != "1" {
		t.Skip("no isolated Reference SCIM Group read fixture supplied")
	}
	var fixture struct {
		Origin, Certificate, Bearer, ResourceID, MemberID string
	}
	const inputLimit = 16384
	wire, err := io.ReadAll(io.LimitReader(os.Stdin, inputLimit+1))
	defer clear(wire)
	decoder := json.NewDecoder(bytes.NewReader(wire))
	decoder.DisallowUnknownFields()
	if err != nil || len(wire) > inputLimit || decoder.Decode(&fixture) != nil || decoder.Decode(new(any)) != io.EOF ||
		fixture.Bearer == "" || fixture.ResourceID == "" || fixture.MemberID == "" || fixture.ResourceID == fixture.MemberID {
		t.Fatal("invalid private SCIM Group read fixture")
	}
	origin, err := canonicalReferenceDriverOrigin(fixture.Origin)
	trust := x509.NewCertPool()
	if err != nil || !trust.AppendCertsFromPEM([]byte(fixture.Certificate)) {
		t.Fatal("invalid Reference SCIM Group loopback trust")
	}
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: trust, MinVersion: tls.VersionTLS13},
		Protocols:       protocols, DisableKeepAlives: true,
		MaxConnsPerHost: 2, MaxIdleConns: 2,
		TLSHandshakeTimeout: 2 * time.Second, ResponseHeaderTimeout: 6 * time.Second,
	}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport, Timeout: 8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	const collection = "/scim/v2/Groups"
	resourcePath := collection + "/" + fixture.ResourceID

	read := func(response *http.Response, requestErr error, path, bearer string, status int) (map[string]json.RawMessage, string) {
		t.Helper()
		if requestErr != nil || response == nil || response.Body == nil {
			t.Fatal("SCIM Group read did not complete over verified Reference HTTPS")
		}
		defer response.Body.Close()
		request := response.Request
		if response.StatusCode != status || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || response.ProtoMajor != 1 ||
			request == nil || request.URL == nil || request.URL.String() != origin.String()+path || request.Host != origin.Host || request.GetBody != nil ||
			response.Header.Get("Content-Type") != "application/scim+json" || response.Header.Get("Cache-Control") != "no-store" ||
			response.Header.Get("X-Content-Type-Options") != "nosniff" || len(response.Header.Values("Set-Cookie")) != 0 ||
			len(response.Header.Values("Location")) != 0 || len(response.Header.Values("X-CSRF-Token")) != 0 {
			t.Fatal("SCIM Group read changed verified request, native media or response custody")
		}
		assertSCIMGroupReadRequest(t, request, request.URL.Path, bearer, request.URL.Query())
		body, readErr := io.ReadAll(io.LimitReader(response.Body, (1<<20)+1))
		defer clear(body)
		closeErr := response.Body.Close()
		var document map[string]json.RawMessage
		if readErr != nil || closeErr != nil || len(body) > 1<<20 || json.Unmarshal(body, &document) != nil || document == nil || bytes.Contains(body, []byte(fixture.Bearer)) {
			t.Fatal("SCIM Group read lost bounded native JSON or disclosed bearer custody")
		}
		etag := response.Header.Get("ETag")
		if status != http.StatusOK {
			if len(response.Header.Values("ETag")) != 0 || bytes.Contains(body, []byte(fixture.ResourceID)) || bytes.Contains(body, []byte(fixture.MemberID)) || bytes.Contains(body, []byte("Selected Zulu")) {
				t.Fatal("anonymous Group read disclosed Group data or version")
			}
		} else if request.URL.Path == collection {
			if len(response.Header.Values("ETag")) != 0 {
				t.Fatal("Group List synthesized a resource ETag")
			}
		} else if len(response.Header.Values("ETag")) != 1 || len(etag) < 3 || len(etag) > 256 || etag[0] != '"' || etag[len(etag)-1] != '"' {
			t.Fatal("Group Get omitted its native strong ETag")
		}
		return document, etag
	}
	get := identitytest.SCIMGroupGetRequest{Client: client, Origin: origin.String(), Bearer: fixture.Bearer, ResourceID: fixture.ResourceID}
	response, err := identitytest.IdentitytestSCIMGroupGet(t, ctx, get)
	complete, etag := read(response, err, resourcePath, fixture.Bearer, http.StatusOK)
	var schemas []string
	var id, displayName string
	var members []struct{ Value, Type string }
	var metadata struct {
		ResourceType string    `json:"resourceType"`
		Created      time.Time `json:"created"`
		LastModified time.Time `json:"lastModified"`
		Location     string    `json:"location"`
		Version      string    `json:"version"`
	}
	if len(complete) != 5 || json.Unmarshal(complete["schemas"], &schemas) != nil || len(schemas) != 1 || schemas[0] != "urn:ietf:params:scim:schemas:core:2.0:Group" ||
		json.Unmarshal(complete["id"], &id) != nil || id != fixture.ResourceID || json.Unmarshal(complete["displayName"], &displayName) != nil || displayName != "Selected Zulu" ||
		json.Unmarshal(complete["members"], &members) != nil || len(members) != 1 || members[0].Value != fixture.MemberID || members[0].Type != "Group" ||
		json.Unmarshal(complete["meta"], &metadata) != nil || metadata.ResourceType != "Group" || metadata.Created.IsZero() || metadata.LastModified.Before(metadata.Created) || metadata.Version != etag {
		t.Fatal("Group Get did not return the existing native Group, member reference and metadata")
	}
	location, err := url.Parse(metadata.Location)
	if err != nil || location.Scheme != "https" || location.Host == "" || location.User != nil || location.RawQuery != "" || location.ForceQuery ||
		location.Fragment != "" || location.RawPath != "" || !strings.HasSuffix(location.Path, resourcePath) {
		t.Fatal("Group Get changed the native Group metadata location")
	}
	get.ExcludedAttributes = "members"
	response, err = identitytest.IdentitytestSCIMGroupGet(t, ctx, get)
	projection := url.Values{"excludedAttributes": {"members"}}
	narrowed, narrowedETag := read(response, err, resourcePath+"?"+projection.Encode(), fixture.Bearer, http.StatusOK)
	if len(narrowed) != 4 || narrowed["members"] != nil || narrowedETag != etag {
		t.Fatal("Group Get did not preserve the supported native member exclusion")
	}
	for _, key := range []string{"schemas", "id", "displayName", "meta"} {
		if !bytes.Equal(narrowed[key], complete[key]) {
			t.Fatal("Group Get projection changed retained native resource/version custody")
		}
	}
	start, count := 2, 1
	list := identitytest.SCIMGroupListRequest{
		Client: client, Origin: origin.String(), Bearer: fixture.Bearer,
		Filter: `displayName sw "Selected"`, SortBy: "displayName", SortOrder: "ascending",
		StartIndex: &start, Count: &count, Attributes: "displayName",
	}
	response, err = identitytest.IdentitytestSCIMGroupList(t, ctx, list)
	parameters := url.Values{"filter": {list.Filter}, "sortBy": {list.SortBy}, "sortOrder": {list.SortOrder}, "startIndex": {"2"}, "count": {"1"}, "attributes": {"displayName"}}
	page, _ := read(response, err, collection+"?"+parameters.Encode(), fixture.Bearer, http.StatusOK)
	var total, index, size int
	var resources []map[string]json.RawMessage
	if len(page) != 5 || json.Unmarshal(page["schemas"], &schemas) != nil || len(schemas) != 1 || schemas[0] != "urn:ietf:params:scim:api:messages:2.0:ListResponse" ||
		json.Unmarshal(page["totalResults"], &total) != nil || total != 2 || json.Unmarshal(page["startIndex"], &index) != nil || index != 2 ||
		json.Unmarshal(page["itemsPerPage"], &size) != nil || size != 1 || json.Unmarshal(page["Resources"], &resources) != nil || len(resources) != 1 || len(resources[0]) != 4 {
		t.Fatal("Group List changed native filter, sort, page, total or projection metadata")
	}
	for _, key := range []string{"schemas", "id", "displayName"} {
		if !bytes.Equal(resources[0][key], complete[key]) {
			t.Fatal("Group List did not select the existing Group with unchanged native version")
		}
	}
	// The native attributes=displayName projection retains only meta.version,
	// not the complete metadata returned by an unprojected Get.
	var projectedMetadata map[string]json.RawMessage
	var projectedVersion string
	if json.Unmarshal(resources[0]["meta"], &projectedMetadata) != nil || len(projectedMetadata) != 1 ||
		json.Unmarshal(projectedMetadata["version"], &projectedVersion) != nil || projectedVersion != etag {
		t.Fatal("Group List projection changed the retained native version or exposed unselected metadata")
	}
	get.Bearer, get.ExcludedAttributes = "", ""
	list.Bearer = ""
	for _, operation := range []string{"get", "list"} {
		path := resourcePath
		if operation == "get" {
			response, err = identitytest.IdentitytestSCIMGroupGet(t, ctx, get)
		} else {
			response, err = identitytest.IdentitytestSCIMGroupList(t, ctx, list)
			path = collection + "?" + parameters.Encode()
		}
		denial, _ := read(response, err, path, "", http.StatusUnauthorized)
		var status, detail string
		if len(denial) != 3 || json.Unmarshal(denial["schemas"], &schemas) != nil || len(schemas) != 1 || schemas[0] != "urn:ietf:params:scim:api:messages:2.0:Error" ||
			json.Unmarshal(denial["status"], &status) != nil || status != "401" || json.Unmarshal(denial["detail"], &detail) != nil {
			t.Fatal("anonymous Group read did not preserve its native safe SCIM denial")
		}
	}
	t.Log("identitytest SCIM Group GET/LIST verified")
}
