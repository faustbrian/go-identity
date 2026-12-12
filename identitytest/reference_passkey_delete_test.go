package identitytest_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
	"github.com/faustbrian/go-identity/session"
)

func TestReferencePasskeyDeleteLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_PASSKEY_DELETE_STDIN") != "1" {
		t.Skip("no isolated Reference passkey removal fixture supplied")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 24*time.Second)
	defer cancel()
	// Match the native assertion bound and the existing rename control frame;
	// neither private authenticator keys nor an unbounded stdin read are needed.
	const maximumAssertion = 262144
	reader := bufio.NewReaderSize(os.Stdin, maximumAssertion+17)
	readFrame := func(maximum int) []byte {
		t.Helper()
		wire, err := reader.ReadSlice('\n')
		if err != nil || len(wire) > maximum+1 || len(wire) < 2 {
			t.Fatal("invalid bounded passkey removal input frame")
		}
		return wire[:len(wire)-1]
	}
	first := readFrame(32768)
	client, base, adopted, original, csrf := completeReferencePasskeyFixtureEnvelope(t, ctx, first)
	clear(first)
	if _, err := session.ParseCSRFToken(csrf); err != nil {
		t.Fatal("original passkey signin did not deliver its native synchronizer")
	}

	readResponse := func(response *http.Response, err error, method, path, key string, status int, target any) {
		t.Helper()
		if err != nil || response == nil || response.Body == nil {
			t.Fatal("passkey removal did not receive a native response")
		}
		defer response.Body.Close()
		if response.StatusCode != status || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 ||
			response.Request == nil || response.Request.URL == nil || response.Request.URL.String() != base+path || response.Request.Method != method ||
			len(response.Header.Values("Set-Cookie")) != 0 || len(response.Header.Values("X-CSRF-Token")) != 0 ||
			len(response.Header.Values("X-Session-Version")) != 0 || response.Header.Get("Cache-Control") != "no-store" ||
			response.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Fatal("passkey removal lost its verified request, native status or credential-free response")
		}
		cookies := response.Request.Cookies()
		if len(cookies) != 1 || cookies[0].Name != original.Name || cookies[0].Value != original.Value ||
			response.Request.Header.Get("Authorization") != "" || response.Request.Header.Get("X-API-Key") != "" {
			t.Fatal("passkey removal did not retain only the exact original ordinary session")
		}
		if method == http.MethodPost && (response.Request.Host != "identity.example" ||
			response.Request.Header.Get("Origin") != "https://identity.example" || response.Request.Header.Get("X-CSRF-Token") != csrf ||
			response.Request.Header.Get("Idempotency-Key") != key || response.Request.GetBody != nil) {
			t.Fatal("passkey removal lost the original DNS origin, synchronizer or explicit key")
		}
		limited := &io.LimitedReader{R: response.Body, N: 16385}
		decoder := json.NewDecoder(limited)
		decoder.DisallowUnknownFields()
		if decoder.Decode(target) != nil || decoder.Decode(new(any)) != io.EOF || limited.N == 0 {
			t.Fatal("passkey removal returned an unexpected or oversized native response")
		}
	}
	type credential struct {
		ReferenceID    string     `json:"referenceID"`
		Version        uint64     `json:"version"`
		State          string     `json:"state"`
		Label          string     `json:"label"`
		AAGUID         [16]byte   `json:"aaguid"`
		BackupEligible bool       `json:"backupEligible"`
		BackupState    bool       `json:"backupState"`
		CreatedAt      time.Time  `json:"createdAt"`
		LastUsedAt     *time.Time `json:"lastUsedAt"`
	}
	var inventory struct {
		Credentials []credential `json:"credentials"`
		Next        string       `json:"next"`
	}
	response, err := identitytest.IdentitytestPasskeyList(t, ctx, identitytest.PasskeyListRequest{
		Client: client, Origin: base, Session: &adopted, Limit: 2,
	})
	readResponse(response, err, http.MethodGet, "/v1/passkey/list?limit=2", "", http.StatusOK, &inventory)
	if len(inventory.Credentials) != 2 || inventory.Next != "" {
		t.Fatal("passkey removal requires the two genuinely enrolled credentials")
	}
	var target, sibling credential
	for _, enrolled := range inventory.Credentials {
		if _, err := identity.ParseIdentifierID(enrolled.ReferenceID); err != nil || enrolled.Version == 0 ||
			enrolled.Version == ^uint64(0) || enrolled.State != "active" || enrolled.CreatedAt.IsZero() {
			t.Fatal("passkey removal did not observe valid original native metadata")
		}
		switch enrolled.Label {
		case "HTTP key":
			target = enrolled
		case "HTTP retained key":
			sibling = enrolled
		default:
			t.Fatal("passkey removal received an unexpected enrolled credential")
		}
	}
	if target.ReferenceID == "" || sibling.ReferenceID == "" || target.ReferenceID == sibling.ReferenceID {
		t.Fatal("passkey removal did not distinguish its original target and sibling")
	}

	intent := identitytest.PasskeyDeleteRequest{
		Client: client, Origin: base, ReferenceOrigin: "https://identity.example", Session: adopted, CSRF: csrf,
		RequestKey: "external-passkey-removal-options", ReferenceID: target.ReferenceID, ExpectedVersion: target.Version,
	}
	var options struct {
		CommandID     string          `json:"commandID"`
		CommitOutcome string          `json:"commitOutcome"`
		Replayed      bool            `json:"replayed"`
		Options       json.RawMessage `json:"options"`
	}
	response, err = identitytest.IdentitytestPasskeyDeleteOptions(t, ctx, identitytest.PasskeyDeleteOptionsRequest{PasskeyDeleteRequest: intent})
	readResponse(response, err, http.MethodPost, "/v1/passkey/delete", intent.RequestKey, http.StatusOK, &options)
	if _, err := identity.ParseCommandID(options.CommandID); err != nil || options.CommitOutcome != "committed" || options.Replayed || len(options.Options) == 0 {
		t.Fatal("passkey removal did not return fresh native options")
	}
	var ceremony struct {
		PublicKey struct {
			Challenge        string `json:"challenge"`
			RPID             string `json:"rpId"`
			UserVerification string `json:"userVerification"`
		} `json:"publicKey"`
	}
	if json.Unmarshal(options.Options, &ceremony) != nil || ceremony.PublicKey.RPID != "identity.example" || ceremony.PublicKey.UserVerification != "required" {
		t.Fatal("passkey removal did not require genuine native UV for the configured RP")
	}
	challenge := ceremony.PublicKey.Challenge
	if len(challenge) == 0 || len(challenge) > 1024 {
		t.Fatal("passkey removal challenge exceeded the control protocol bound")
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(challenge)
	if err != nil || len(decoded) == 0 || base64.RawURLEncoding.EncodeToString(decoded) != challenge {
		t.Fatal("passkey removal challenge was not canonical base64url")
	}
	clear(decoded)
	if _, err := fmt.Fprintf(os.Stdout, "identitytest-passkey-assertion %s\n", challenge); err != nil {
		t.Fatal("passkey removal challenge control delivery failed")
	}

	second := readFrame(maximumAssertion + 16)
	defer clear(second)
	var input struct {
		Assertion json.RawMessage
	}
	decoder := json.NewDecoder(bytes.NewReader(second))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&input) != nil || decoder.Decode(new(any)) != io.EOF || len(input.Assertion) == 0 || len(input.Assertion) > maximumAssertion {
		t.Fatal("invalid original native removal assertion frame")
	}
	defer clear(input.Assertion)
	if _, err := reader.ReadByte(); err != io.EOF {
		t.Fatal("passkey removal requires exactly two input frames and closed stdin")
	}
	completionIntent := intent
	completionIntent.RequestKey = "external-passkey-removal-completion"
	completion := identitytest.PasskeyDeleteCompleteRequest{
		PasskeyDeleteRequest: completionIntent, CeremonyID: options.CommandID, Response: input.Assertion,
	}
	var removed struct {
		CommandID     string `json:"commandID"`
		CommitOutcome string `json:"commitOutcome"`
		Replayed      bool   `json:"replayed"`
	}
	response, err = identitytest.IdentitytestPasskeyDeleteComplete(t, ctx, completion)
	readResponse(response, err, http.MethodPost, "/v1/passkey/delete", completion.RequestKey, http.StatusOK, &removed)
	if _, err := identity.ParseCommandID(removed.CommandID); err != nil || removed.CommandID == options.CommandID || removed.CommitOutcome != "committed" || removed.Replayed {
		t.Fatal("passkey removal did not commit the original completion")
	}

	var revoked struct {
		Authenticated bool            `json:"authenticated"`
		NeedsRefresh  bool            `json:"needsRefresh"`
		Principal     json.RawMessage `json:"principal"`
		Session       json.RawMessage `json:"session"`
	}
	response, err = identitytest.IdentitytestSessionGet(t, ctx, identitytest.SessionGetRequest{Client: client, Origin: base, Session: &adopted})
	readResponse(response, err, http.MethodGet, "/v1/session/get", "", http.StatusOK, &revoked)
	if revoked.Authenticated || revoked.NeedsRefresh || len(revoked.Principal) != 0 || len(revoked.Session) != 0 {
		t.Fatal("passkey removal left the original passkey-authenticated session usable")
	}
	var replayDenial struct {
		Error string `json:"error"`
	}
	response, err = identitytest.IdentitytestPasskeyDeleteComplete(t, ctx, completion)
	readResponse(response, err, http.MethodPost, "/v1/passkey/delete", completion.RequestKey, http.StatusUnauthorized, &replayDenial)
	if replayDenial.Error != "unauthenticated" {
		t.Fatal("invalidated original session repeated removal or recovered metadata")
	}
	var recoveryDenial struct {
		Error string `json:"error"`
	}
	response, err = identitytest.IdentitytestPasskeyDeleteRecover(t, ctx, identitytest.PasskeyDeleteRecoverRequest{
		PasskeyDeleteRequest: completionIntent, CommandID: removed.CommandID,
	})
	readResponse(response, err, http.MethodPost, "/v1/passkey/delete", completion.RequestKey, http.StatusUnauthorized, &recoveryDenial)
	if recoveryDenial.Error != "unauthenticated" {
		t.Fatal("invalidated original session regained removal recovery authority")
	}
	if _, err := fmt.Fprintln(os.Stdout, "identitytest passkey removal verified"); err != nil {
		t.Fatal("passkey removal success control delivery failed")
	}
}
