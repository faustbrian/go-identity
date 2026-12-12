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

func TestReferenceSCIMUserGetLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_SCIM_USER_GET_STDIN") != "1" {
		t.Skip("no isolated Reference SCIM User Get fixture supplied")
	}
	var fixture struct {
		Origin, Certificate, Bearer, ResourceID string
	}
	const inputLimit = 16384
	wire, err := io.ReadAll(io.LimitReader(os.Stdin, inputLimit+1))
	defer clear(wire)
	decoder := json.NewDecoder(bytes.NewReader(wire))
	decoder.DisallowUnknownFields()
	if err != nil || len(wire) > inputLimit || decoder.Decode(&fixture) != nil || decoder.Decode(new(any)) != io.EOF || fixture.Bearer == "" || fixture.ResourceID == "" {
		t.Fatal("invalid private SCIM User Get fixture")
	}
	origin, err := canonicalReferenceDriverOrigin(fixture.Origin)
	trust := x509.NewCertPool()
	if err != nil || !trust.AppendCertsFromPEM([]byte(fixture.Certificate)) {
		t.Fatal("invalid Reference SCIM User Get loopback trust")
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
	resourcePath := "/scim/v2/Users/" + fixture.ResourceID

	read := func(response *http.Response, requestErr error, path, bearer string, status int) (map[string]json.RawMessage, string) {
		t.Helper()
		if requestErr != nil || response == nil || response.Body == nil {
			t.Fatal("SCIM User Get did not complete over verified Reference HTTPS")
		}
		defer response.Body.Close()
		request := response.Request
		if response.StatusCode != status || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || response.ProtoMajor != 1 ||
			request == nil || request.URL == nil || request.URL.String() != origin.String()+path || request.URL.RawPath != "" || request.URL.EscapedPath() != request.URL.Path ||
			request.Method != http.MethodGet || request.Host != origin.Host || request.ContentLength != 0 || request.Body != nil && request.Body != http.NoBody ||
			request.GetBody != nil || len(request.TransferEncoding) != 0 || len(request.Trailer) != 0 || len(request.Cookies()) != 0 ||
			response.Header.Get("Content-Type") != "application/scim+json" || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" ||
			len(response.Header.Values("Set-Cookie")) != 0 || len(response.Header.Values("Location")) != 0 || len(response.Header.Values("X-CSRF-Token")) != 0 {
			t.Fatal("SCIM User Get changed verified request, native SCIM media or response custody")
		}
		for _, header := range []string{"Origin", "Cookie", "X-API-Key", "X-CSRF-Token", "Proxy-Authorization", "Idempotency-Key", "Content-Type", "Content-Encoding", "If-Match", "If-None-Match", "If-Modified-Since", "If-Unmodified-Since", "If-Range", "Range", "Forwarded", "X-Forwarded-Host", "X-Forwarded-For"} {
			if len(request.Header.Values(header)) != 0 {
				t.Fatal("SCIM User Get introduced an unselected authority or conditional header")
			}
		}
		if bearer == "" && len(request.Header.Values("Authorization")) != 0 || bearer != "" &&
			(len(request.Header.Values("Authorization")) != 1 || request.Header.Get("Authorization") != "Bearer "+bearer) {
			t.Fatal("SCIM User Get substituted the original managed bearer")
		}
		// Match the existing real Reference SCIM fixture's 1 MiB response cap.
		body, readErr := io.ReadAll(io.LimitReader(response.Body, (1<<20)+1))
		defer clear(body)
		closeErr := response.Body.Close()
		var document map[string]json.RawMessage
		if readErr != nil || closeErr != nil || len(body) > 1<<20 || json.Unmarshal(body, &document) != nil || document == nil || bytes.Contains(body, []byte(fixture.Bearer)) {
			t.Fatal("SCIM User Get lost bounded native JSON or disclosed bearer custody")
		}
		etag := response.Header.Get("ETag")
		if status == http.StatusOK {
			if len(response.Header.Values("ETag")) != 1 || len(etag) < 3 || len(etag) > 256 || etag[0] != '"' || etag[len(etag)-1] != '"' {
				t.Fatal("SCIM User Get omitted its native strong resource ETag")
			}
		} else if len(response.Header.Values("ETag")) != 0 || bytes.Contains(body, []byte(fixture.ResourceID)) || bytes.Contains(body, []byte("reference-managed-get-user")) {
			t.Fatal("anonymous SCIM User Get disclosed resource data or version")
		}
		return document, etag
	}
	request := identitytest.SCIMUserGetRequest{Client: client, Origin: origin.String(), Bearer: fixture.Bearer, ResourceID: fixture.ResourceID}
	response, err := identitytest.IdentitytestSCIMUserGet(t, ctx, request)
	complete, etag := read(response, err, resourcePath, fixture.Bearer, http.StatusOK)
	var user struct {
		Schemas  []string `json:"schemas"`
		ID       string   `json:"id"`
		UserName string   `json:"userName"`
	}
	var metadata struct {
		ResourceType string    `json:"resourceType"`
		Created      time.Time `json:"created"`
		LastModified time.Time `json:"lastModified"`
		Location     string    `json:"location"`
		Version      string    `json:"version"`
	}
	resource, err := json.Marshal(complete)
	if err != nil || len(complete) != 4 || json.Unmarshal(resource, &user) != nil || user.ID != fixture.ResourceID ||
		user.UserName != "reference-managed-get-user" || len(user.Schemas) != 1 || user.Schemas[0] != "urn:ietf:params:scim:schemas:core:2.0:User" ||
		json.Unmarshal(complete["meta"], &metadata) != nil || metadata.ResourceType != "User" || metadata.Created.IsZero() || metadata.LastModified.Before(metadata.Created) || metadata.Version != etag {
		t.Fatal("SCIM User Get did not return the exact complete native safe User projection")
	}
	var metadataFields map[string]json.RawMessage
	location, err := url.Parse(metadata.Location)
	if json.Unmarshal(complete["meta"], &metadataFields) != nil || len(metadataFields) != 5 || err != nil || location.Scheme != "https" || location.Host == "" ||
		location.User != nil || location.RawQuery != "" || location.ForceQuery || location.Fragment != "" || location.RawPath != "" || !strings.HasSuffix(location.Path, resourcePath) {
		t.Fatal("SCIM User Get changed native User metadata or disclosed unexpected fields")
	}
	request.ExcludedAttributes = "userName"
	response, err = identitytest.IdentitytestSCIMUserGet(t, ctx, request)
	query := url.Values{"excludedAttributes": {"userName"}}
	projected, projectedETag := read(response, err, resourcePath+"?"+query.Encode(), fixture.Bearer, http.StatusOK)
	if projectedETag != etag || len(projected) != 3 || projected["userName"] != nil {
		t.Fatal("SCIM User Get did not preserve the supported exact native exclusion")
	}
	for _, key := range []string{"schemas", "id", "meta"} {
		if !bytes.Equal(projected[key], complete[key]) {
			t.Fatal("SCIM User Get projection changed required native resource or version custody")
		}
	}

	// The typed helper requires bearer custody. Exercise the native missing-
	// bearer denial separately without inventing a credential or cookie fallback.
	anonymous, err := http.NewRequestWithContext(ctx, http.MethodGet, origin.String()+resourcePath, nil)
	if err != nil {
		t.Fatal("cannot prepare the native anonymous SCIM User Get request")
	}
	response, err = client.Do(anonymous)
	denial, _ := read(response, err, resourcePath, "", http.StatusUnauthorized)
	var schemas []string
	var status, detail string
	if len(denial) != 3 || json.Unmarshal(denial["schemas"], &schemas) != nil || len(schemas) != 1 || schemas[0] != "urn:ietf:params:scim:api:messages:2.0:Error" ||
		json.Unmarshal(denial["status"], &status) != nil || status != "401" || json.Unmarshal(denial["detail"], &detail) != nil {
		t.Fatal("anonymous SCIM User Get did not preserve its native safe SCIM denial")
	}
	t.Log("identitytest SCIM User GET verified")
}
