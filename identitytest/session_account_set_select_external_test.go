package identitytest_test

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

// TestSessionAccountSetSelectExternalBridge is a separate clean consumer binary
// entry point. Reference's independently owned two-human HTTPS fixture provides
// original issued custody on a private stdin pipe, never a jar or owner key.
// The Reference module does not import identitytest. Missing opt-in skips it.
func TestSessionAccountSetSelectExternalBridge(t *testing.T) {
	if os.Getenv("IDENTITYTEST_ACCOUNT_SET_SELECT_BRIDGE") != "1" {
		t.Skip("requires independent disposable Reference fixture")
	}
	var input struct {
		Origin             string
		TrustPEM           string
		Container          http.Cookie
		Slots              []http.Cookie
		CallerSlot         uint8
		CurrentCSRF        string
		TargetCSRF         string
		ContainerID        string
		TargetSessionID    string
		TargetSlot         uint8
		ExpectedSetVersion uint64
		RequestKey         string
	}
	decoder := json.NewDecoder(io.LimitReader(os.Stdin, 16384))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&input) != nil {
		t.Fatal("bridge requires explicit original fixture custody")
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		t.Fatal("bridge input must contain one original request")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(input.TrustPEM)) {
		t.Fatal("bridge fixture trust absent")
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}}
	req := identitytest.SessionAccountSetSelectRequest{
		Client: client, Origin: input.Origin, Container: input.Container, Slots: input.Slots,
		CallerSlot: input.CallerSlot, CurrentCSRF: input.CurrentCSRF, TargetCSRF: input.TargetCSRF,
		ContainerID: input.ContainerID, TargetSessionID: input.TargetSessionID,
		ExpectedSetVersion: input.ExpectedSetVersion, RequestKey: input.RequestKey,
	}
	var originalCommand string
	for attempt := 0; attempt < 2; attempt++ {
		response, err := identitytest.IdentitytestSessionAccountSetSelect(t, t.Context(), req)
		if err != nil || response == nil {
			t.Fatal("bridge selection did not complete HTTP")
		}
		var result struct {
			CommandID     string `json:"commandID"`
			CommitOutcome string `json:"commitOutcome"`
			SessionID     string `json:"sessionID"`
			SetVersion    uint64 `json:"setVersion"`
			CookieSlot    uint8  `json:"cookieSlot"`
		}
		var fields map[string]json.RawMessage
		body, readErr := io.ReadAll(io.LimitReader(response.Body, 4097))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(body) > 4096 || response.StatusCode != http.StatusOK || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || len(response.Cookies()) != 0 || response.Header.Get("Cache-Control") != "no-store" || json.Unmarshal(body, &result) != nil || json.Unmarshal(body, &fields) != nil || result.CommitOutcome != "committed" {
			t.Fatal("bridge selection lost native committed credential-free response")
		}
		if _, err := identity.ParseCommandID(result.CommandID); err != nil {
			t.Fatal("bridge selection omitted canonical command")
		}
		if attempt == 0 {
			if len(fields) != 5 || result.SessionID != input.TargetSessionID || result.SetVersion != input.ExpectedSetVersion+1 || result.CookieSlot != input.TargetSlot {
				t.Fatal("bridge first selection did not select exact original target")
			}
			originalCommand = result.CommandID
		} else if len(fields) != 2 || result.CommandID != originalCommand || result.SessionID != "" || result.SetVersion != 0 || result.CookieSlot != 0 {
			t.Fatal("bridge exact original retry redelivered material or changed receipt")
		}
	}
}
