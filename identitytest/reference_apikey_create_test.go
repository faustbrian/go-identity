package identitytest_test

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"slices"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

// TestReferenceAPIKeyCreateLoopback receives one current session bearer from
// the isolated Reference fixture. Neither that bearer nor the revealed key is
// reported to the parent process or persisted by this driver.
func TestReferenceAPIKeyCreateLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_APIKEY_STDIN") != "1" {
		t.Skip("no isolated Reference API-key fixture supplied")
	}
	var fixture struct {
		Origin, Certificate, Bearer string
		Revocation                  bool
	}
	wire, err := io.ReadAll(io.LimitReader(os.Stdin, 16385))
	defer clear(wire)
	if err != nil || len(wire) > 16384 || json.Unmarshal(wire, &fixture) != nil || fixture.Bearer == "" {
		t.Fatal("invalid isolated API-key fixture input")
	}
	origin, err := canonicalReferenceDriverOrigin(fixture.Origin)
	trust := x509.NewCertPool()
	if err != nil || !trust.AppendCertsFromPEM([]byte(fixture.Certificate)) {
		t.Fatal("invalid Reference loopback trust")
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: trust, MinVersion: tls.VersionTLS13},
		MaxConnsPerHost: 2, MaxIdleConns: 2, TLSHandshakeTimeout: 2 * time.Second, ResponseHeaderTimeout: 6 * time.Second}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport, Timeout: 8 * time.Second}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	var nonce [12]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatal("cannot generate isolated API-key request key")
	}
	request := identitytest.APIKeyCreateRequest{Client: client, Origin: origin.String(), Bearer: fixture.Bearer,
		Name: "Isolated key fixture", Permissions: []string{"invoice.read"}, ExpiresAt: time.Now().UTC().Add(48 * time.Hour).Truncate(time.Microsecond),
		RequestKey: "identitytest-api-key-" + hex.EncodeToString(nonce[:])}
	type outcome struct {
		Committed bool               `json:"committed"`
		CommandID identity.CommandID `json:"commandID"`
		Secret    string             `json:"secret"`
		Key       struct {
			ID          string    `json:"id"`
			ExpiresAt   time.Time `json:"expiresAt"`
			Permissions []string  `json:"permissions"`
		} `json:"key"`
	}
	create := func() outcome {
		t.Helper()
		response, err := identitytest.IdentitytestAPIKeyCreate(t, ctx, request)
		if err != nil {
			t.Fatal("native API-key create did not return a response")
		}
		var result outcome
		if readReferenceConsumerJSON(response, &result) != nil || response.StatusCode != http.StatusOK || response.Header.Get("Cache-Control") != "no-store" ||
			response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || len(response.Cookies()) != 0 || !result.Committed {
			t.Fatalf("native API-key create did not commit (HTTP %d)", response.StatusCode)
		}
		if _, err := identity.ParseCommandID(string(result.CommandID)); err != nil {
			t.Fatal("native command ID is not canonical")
		}
		return result
	}
	first := create()
	if first.Secret == "" || first.Key.ID == "" || !first.Key.ExpiresAt.Equal(request.ExpiresAt) || !slices.Equal(first.Key.Permissions, request.Permissions) {
		t.Fatal("first response did not contain the native issue result")
	}
	first.Secret = ""
	replay := create()
	if replay.CommandID != first.CommandID || replay.Secret != "" {
		t.Fatal("same-key retry did not recover the original command without revealing the key")
	}
	t.Log("identitytest API-key issue and reveal-once replay verified")
	if fixture.Revocation {
		proveReferenceAPIKeyToolkitRevocation(t, ctx, client, origin.String(), fixture.Bearer, first.Key.ID, request.RequestKey+"-revoke")
	}
}

func proveReferenceAPIKeyToolkitRevocation(t *testing.T, ctx context.Context, client *http.Client, origin, bearer, keyID, requestKey string) {
	t.Helper()
	consume := func(response *http.Response, err error, target any) {
		t.Helper()
		if err != nil || readReferenceConsumerJSON(response, target) != nil || response.StatusCode != http.StatusOK ||
			response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || len(response.Cookies()) != 0 {
			t.Fatal("unexpected external personal API-key management response")
		}
	}
	get := func(wantStatus string) uint64 {
		t.Helper()
		response, err := identitytest.IdentitytestAPIKeyGet(t, ctx, identitytest.APIKeyGetRequest{Client: client, Origin: origin, Bearer: bearer, KeyID: keyID})
		var result struct {
			Key struct {
				ID, Status string
				Version    uint64
			}
			Secret string
		}
		consume(response, err, &result)
		if result.Key.ID != keyID || result.Key.Status != wantStatus || result.Key.Version == 0 || result.Secret != "" {
			t.Fatal("native metadata did not disclose the expected key state without a secret")
		}
		return result.Key.Version
	}
	version := get("active")
	request := identitytest.APIKeyRevokeRequest{Client: client, Origin: origin, Bearer: bearer, KeyID: keyID, ExpectedVersion: version, RequestKey: requestKey}
	revoke := func() identity.CommandID {
		t.Helper()
		response, err := identitytest.IdentitytestAPIKeyRevoke(t, ctx, request)
		var result struct {
			Committed     bool
			CommitOutcome string
			CommandID     identity.CommandID
			Secret        string
			Recovery      *struct {
				CommandID             identity.CommandID
				OperationID, RecordID string
			}
		}
		consume(response, err, &result)
		if !result.Committed || result.CommitOutcome != "committed" || result.Secret != "" || result.Recovery == nil ||
			result.Recovery.CommandID != result.CommandID || result.Recovery.RecordID != keyID || result.Recovery.OperationID != "identity.apikey.delete" {
			t.Fatal("native revocation did not recover the exact committed key command")
		}
		if _, err := identity.ParseCommandID(string(result.CommandID)); err != nil {
			t.Fatal("native revocation command ID is not canonical")
		}
		return result.CommandID
	}
	first := revoke()
	if revoke() != first || get("revoked") != version+1 {
		t.Fatal("native exact retry did not retain the single revocation and terminal metadata")
	}
	t.Log("identitytest API-key revocation and terminal metadata verified")
}
