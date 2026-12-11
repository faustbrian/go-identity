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
		Update                      bool
		Rotation                    bool
		UserID                      string
		TerminalKeys                []string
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
			Version     uint64    `json:"version"`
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
	if len(fixture.TerminalKeys) != 0 {
		proveReferenceAPIKeyToolkitPaging(t, ctx, client, origin.String(), fixture.Bearer, fixture.UserID, first.Key.ID, fixture.TerminalKeys)
	}
	keyID, version, permissions := first.Key.ID, first.Key.Version, first.Key.Permissions
	if fixture.Update {
		proveReferenceAPIKeyToolkitUpdate(t, ctx, client, origin.String(), fixture.Bearer, keyID, version, request.RequestKey+"-update")
		version++
		permissions = []string{}
	}
	if fixture.Rotation {
		keyID = proveReferenceAPIKeyToolkitRotation(t, ctx, client, origin.String(), fixture.Bearer, keyID, version, permissions, first.Key.ExpiresAt, request.RequestKey+"-rotate")
	}
	if fixture.Revocation {
		proveReferenceAPIKeyToolkitRevocation(t, ctx, client, origin.String(), fixture.Bearer, keyID, request.RequestKey+"-revoke")
	}
}

func proveReferenceAPIKeyToolkitRotation(t *testing.T, ctx context.Context, client *http.Client, origin, bearer, keyID string, version uint64, permissions []string, expiry time.Time, requestKey string) string {
	t.Helper()
	request := identitytest.APIKeyRotateRequest{Client: client, Origin: origin, Bearer: bearer, KeyID: keyID, ExpectedVersion: version, RequestKey: requestKey}
	type projection struct {
		Committed     bool
		CommitOutcome string
		CommandID     identity.CommandID
		Secret        string
		Recovery      *struct {
			CommandID             identity.CommandID
			OperationID, RecordID string
		}
		Key *struct {
			ID          string
			Version     uint64
			Permissions []string
			ExpiresAt   time.Time
		}
	}
	rotate := func() projection {
		t.Helper()
		response, err := identitytest.IdentitytestAPIKeyRotate(t, ctx, request)
		var result projection
		if err != nil || readReferenceConsumerJSON(response, &result) != nil || response.StatusCode != http.StatusOK || response.Header.Get("Cache-Control") != "no-store" ||
			response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || len(response.Cookies()) != 0 || !result.Committed || result.CommitOutcome != "committed" ||
			result.Recovery == nil || result.Recovery.CommandID != result.CommandID || result.Recovery.OperationID != "identity.apikey.rotate" {
			t.Fatal("native API-key rotation did not retain the exact committed command")
		}
		if _, err := identity.ParseCommandID(string(result.CommandID)); err != nil {
			t.Fatal("native rotation command ID is not canonical")
		}
		return result
	}
	first := rotate()
	if first.Secret == "" || first.Key == nil || first.Key.ID == "" || first.Key.ID == keyID || first.Key.ID != first.Recovery.RecordID || first.Key.Version == 0 ||
		!slices.Equal(first.Key.Permissions, permissions) || !first.Key.ExpiresAt.Equal(expiry) {
		t.Fatal("original rotation did not reveal one successor with the original permission ceiling and expiry")
	}
	first.Secret = ""
	if retry := rotate(); retry.CommandID != first.CommandID || retry.Recovery.RecordID != first.Key.ID || retry.Secret != "" {
		t.Fatal("exact native rotation retry reissued a successor or disclosed its secret again")
	}
	for _, expected := range []struct {
		id, status, previous string
		version              uint64
	}{{keyID, "revoked", "", version + 1}, {first.Key.ID, "active", keyID, first.Key.Version}} {
		response, err := identitytest.IdentitytestAPIKeyGet(t, ctx, identitytest.APIKeyGetRequest{Client: client, Origin: origin, Bearer: bearer, KeyID: expected.id})
		var view struct {
			Key struct {
				ID, Status, PreviousID string
				Version                uint64
			}
			Secret string
		}
		if err != nil || readReferenceConsumerJSON(response, &view) != nil || response.StatusCode != http.StatusOK || view.Secret != "" ||
			view.Key.ID != expected.id || view.Key.Status != expected.status || view.Key.PreviousID != expected.previous || view.Key.Version != expected.version {
			t.Fatal("the native personal metadata did not retain exactly one predecessor and successor")
		}
	}
	t.Log("identitytest API-key rotation and reveal-once retry verified")
	return first.Key.ID
}

func proveReferenceAPIKeyToolkitUpdate(t *testing.T, ctx context.Context, client *http.Client, origin, bearer, keyID string, version uint64, requestKey string) {
	t.Helper()
	if version == 0 {
		t.Fatal("original issuance did not supply an update version")
	}
	request := identitytest.APIKeyUpdateRequest{Client: client, Origin: origin, Bearer: bearer, KeyID: keyID, ExpectedVersion: version,
		Name: "Isolated key after update", Permissions: []string{}, RequestKey: requestKey}
	type projection struct {
		Committed     bool
		CommitOutcome string
		CommandID     identity.CommandID
		Secret        string
		Key           struct {
			ID, Name, Status string
			Version          uint64
			Permissions      []string
		}
	}
	read := func(response *http.Response, err error) projection {
		t.Helper()
		var result projection
		if err != nil || readReferenceConsumerJSON(response, &result) != nil || response.StatusCode != http.StatusOK || response.Header.Get("Cache-Control") != "no-store" ||
			response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || len(response.Cookies()) != 0 || result.Secret != "" ||
			result.Key.ID != keyID || result.Key.Name != request.Name || result.Key.Status != "active" || result.Key.Version != version+1 || result.Key.Permissions == nil || len(result.Key.Permissions) != 0 {
			t.Fatal("native API-key update did not retain the exact narrowed metadata without a secret")
		}
		return result
	}
	change := func() identity.CommandID {
		t.Helper()
		result := read(identitytest.IdentitytestAPIKeyUpdate(t, ctx, request))
		if _, err := identity.ParseCommandID(string(result.CommandID)); err != nil || !result.Committed || result.CommitOutcome != "committed" {
			t.Fatal("native API-key update did not return the committed original command")
		}
		return result.CommandID
	}
	first := change()
	if retry := change(); retry != first {
		t.Fatal("exact native update retry did not retain the original command")
	}
	read(identitytest.IdentitytestAPIKeyGet(t, ctx, identitytest.APIKeyGetRequest{Client: client, Origin: origin, Bearer: bearer, KeyID: keyID}))
	t.Log("identitytest API-key update and original retry verified")
}

func proveReferenceAPIKeyToolkitPaging(t *testing.T, ctx context.Context, client *http.Client, origin, bearer, userID, activeID string, terminalKeys []string) {
	t.Helper()
	if userID == "" {
		t.Fatal("disposable metadata cohort has no known owner")
	}
	want := map[string]string{activeID: "active"}
	for _, key := range terminalKeys {
		if key == "" || want[key] != "" {
			t.Fatal("invalid disposable API-key metadata cohort")
		}
		want[key] = "revoked"
	}
	request := identitytest.APIKeyListRequest{Client: client, Origin: origin, Bearer: bearer, Limit: 1}
	cursors := make(map[string]bool, len(want))
	for range len(want) {
		var result struct {
			Keys []struct {
				ID, Status, Secret string
				Owner              struct{ Kind, UserID, OrganizationID string }
			}
			NextCursor, Secret string
		}
		response, err := identitytest.IdentitytestAPIKeyList(t, ctx, request)
		if err != nil || readReferenceConsumerJSON(response, &result) != nil || response.StatusCode != http.StatusOK || response.Header.Get("Cache-Control") != "no-store" ||
			response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || len(response.Cookies()) != 0 || len(result.Keys) != 1 || result.Secret != "" {
			t.Fatal("native personal metadata page did not return one verified HTTPS record")
		}
		key := result.Keys[0]
		if want[key.ID] == "" || key.Status != want[key.ID] || key.Secret != "" || key.Owner.Kind != "user" || key.Owner.UserID != userID || key.Owner.OrganizationID != "" {
			t.Fatal("native metadata page lost the expected personal key or exposed non-metadata custody")
		}
		delete(want, key.ID)
		if len(want) == 0 && result.NextCursor != "" || len(want) != 0 && (result.NextCursor == "" || cursors[result.NextCursor]) {
			t.Fatal("native continuation did not advance and exhaust the bounded cohort")
		}
		cursors[result.NextCursor] = true
		request.Cursor = result.NextCursor
	}
	t.Log("identitytest API-key personal metadata paging verified")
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
