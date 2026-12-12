package identitytest_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/identitytest"
)

func TestReferenceOrganizationAPIKeyMetadataLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_ORGANIZATION_APIKEY_METADATA_STDIN") != "1" {
		t.Skip("no isolated Reference organization key metadata fixture supplied")
	}
	const inputLimit = 16384
	var fixture struct {
		Origin, Certificate, CurrentBearer, RemovedBearer, OrganizationID, KeyID string
	}
	wire, err := io.ReadAll(io.LimitReader(os.Stdin, inputLimit+1))
	defer clear(wire)
	if err != nil || len(wire) > inputLimit || json.Unmarshal(wire, &fixture) != nil || fixture.OrganizationID == "" || fixture.KeyID == "" ||
		fixture.CurrentBearer == "" || fixture.RemovedBearer == "" || fixture.CurrentBearer == fixture.RemovedBearer {
		t.Fatal("invalid private organization key metadata fixture")
	}
	origin, err := canonicalReferenceDriverOrigin(fixture.Origin)
	trust := x509.NewCertPool()
	if err != nil || !trust.AppendCertsFromPEM([]byte(fixture.Certificate)) {
		t.Fatal("invalid organization key metadata loopback trust")
	}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: trust, MinVersion: tls.VersionTLS13},
		MaxConnsPerHost: 2, MaxIdleConns: 2, TLSHandshakeTimeout: 2 * time.Second, ResponseHeaderTimeout: 6 * time.Second,
	}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport, Timeout: 8 * time.Second}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	type keyProjection struct {
		ID    string `json:"id"`
		Owner struct {
			Kind, UserID, OrganizationID string
		} `json:"owner"`
	}
	type metadata struct {
		Key        *keyProjection  `json:"key"`
		Keys       []keyProjection `json:"keys"`
		NextCursor string          `json:"nextCursor"`
	}
	read := func(response *http.Response, err error, status int) metadata {
		t.Helper()
		if err != nil || response == nil || response.Body == nil {
			t.Fatal("native organization metadata request failed")
		}
		const replyLimit = 131072
		wire, readErr := io.ReadAll(io.LimitReader(response.Body, replyLimit+1))
		closeErr := response.Body.Close()
		defer clear(wire)
		var result metadata
		if readErr != nil || closeErr != nil || response.StatusCode != status || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 ||
			len(response.Header.Values("Set-Cookie")) != 0 || response.Header.Get("Cache-Control") != "no-store" || len(wire) > replyLimit ||
			bytes.Contains(wire, []byte(fixture.CurrentBearer)) || bytes.Contains(wire, []byte(fixture.RemovedBearer)) ||
			bytes.Contains(wire, []byte(`"secret"`)) || bytes.Contains(wire, []byte(`"digest"`)) || json.Unmarshal(wire, &result) != nil {
			t.Fatalf("organization metadata lost native scope, trust or response custody (HTTP %d)", response.StatusCode)
		}
		return result
	}
	get := func(bearer string, status int) metadata {
		t.Helper()
		response, err := identitytest.IdentitytestOrganizationAPIKeyGet(t, ctx, identitytest.OrganizationAPIKeyGetRequest{
			Client: client, Origin: origin.String(), Bearer: bearer, OrganizationID: fixture.OrganizationID, KeyID: fixture.KeyID,
		})
		return read(response, err, status)
	}
	list := func(bearer string, status int) metadata {
		t.Helper()
		response, err := identitytest.IdentitytestOrganizationAPIKeyList(t, ctx, identitytest.OrganizationAPIKeyListRequest{
			Client: client, Origin: origin.String(), Bearer: bearer, OrganizationID: fixture.OrganizationID, Limit: 1,
		})
		return read(response, err, status)
	}
	ownerMatches := func(key keyProjection) bool {
		return key.ID == fixture.KeyID && key.Owner.Kind == "organization" && key.Owner.OrganizationID == fixture.OrganizationID && key.Owner.UserID == ""
	}
	current := get(fixture.CurrentBearer, http.StatusOK)
	page := list(fixture.CurrentBearer, http.StatusOK)
	if current.Key == nil || !ownerMatches(*current.Key) || len(page.Keys) != 1 || !ownerMatches(page.Keys[0]) || page.NextCursor != "" {
		t.Fatal("current member did not read the surviving organization's retained key")
	}
	for _, denial := range []metadata{get(fixture.RemovedBearer, http.StatusForbidden), list(fixture.RemovedBearer, http.StatusForbidden)} {
		if denial.Key != nil || len(denial.Keys) != 0 || denial.NextCursor != "" {
			t.Fatal("removed creator retained organization key metadata")
		}
	}
	t.Log("identitytest organization key metadata verified")
}
