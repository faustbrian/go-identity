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

func TestReferencePasskeyRenameLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_PASSKEY_RENAME_STDIN") != "1" {
		t.Skip("no isolated Reference passkey rename fixture supplied")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 24*time.Second)
	defer cancel()
	// The native completion accepts a 262144-byte assertion object; allow only
	// the additional fixed JSON frame around it, never an unbounded stdin read.
	const maximumAssertion = 262144
	reader := bufio.NewReaderSize(os.Stdin, maximumAssertion+17)
	readFrame := func(maximum int) []byte {
		t.Helper()
		wire, err := reader.ReadSlice('\n')
		if err != nil || len(wire) > maximum+1 || len(wire) < 2 {
			t.Fatal("invalid bounded passkey rename input frame")
		}
		return wire[:len(wire)-1]
	}
	first := readFrame(32768)
	client, base, adopted, original, csrf := completeReferencePasskeyFixtureEnvelope(t, ctx, first)
	clear(first)
	if _, err := session.ParseCSRFToken(csrf); err != nil {
		t.Fatal("original passkey signin did not deliver its native synchronizer")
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
	readResponse := func(response *http.Response, err error, method, path string, target any) {
		t.Helper()
		if err != nil || response == nil || response.Body == nil {
			t.Fatal("passkey rename did not receive a native response")
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 ||
			response.Request == nil || response.Request.URL == nil || response.Request.URL.String() != base+path || response.Request.Method != method ||
			len(response.Header.Values("Set-Cookie")) != 0 || len(response.Header.Values("X-CSRF-Token")) != 0 ||
			response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Fatal("passkey rename lost its verified request or credential-free response")
		}
		cookies := response.Request.Cookies()
		if len(cookies) != 1 || cookies[0].Name != original.Name || cookies[0].Value != original.Value {
			t.Fatal("passkey rename did not retain the exact original ordinary session")
		}
		if method == http.MethodPost && (response.Request.Host != "identity.example" ||
			response.Request.Header.Get("Origin") != "https://identity.example" || response.Request.Header.Get("X-CSRF-Token") != csrf) {
			t.Fatal("passkey rename lost the original DNS origin or synchronizer")
		}
		limited := &io.LimitedReader{R: response.Body, N: 16385}
		decoder := json.NewDecoder(limited)
		decoder.DisallowUnknownFields()
		if decoder.Decode(target) != nil || decoder.Decode(new(any)) != io.EOF || limited.N == 0 {
			t.Fatal("passkey rename returned an unexpected or oversized native response")
		}
	}
	readInventory := func() credential {
		t.Helper()
		var page struct {
			Credentials []credential `json:"credentials"`
			Next        string       `json:"next"`
		}
		response, err := identitytest.IdentitytestPasskeyList(t, ctx, identitytest.PasskeyListRequest{
			Client: client, Origin: base, Session: &adopted, Limit: 1,
		})
		readResponse(response, err, http.MethodGet, "/v1/passkey/list?limit=1", &page)
		if len(page.Credentials) != 1 || page.Next != "" {
			t.Fatal("passkey rename requires the genuine single enrolled credential")
		}
		return page.Credentials[0]
	}
	originalCredential := readInventory()
	if _, err := identity.ParseIdentifierID(originalCredential.ReferenceID); err != nil ||
		originalCredential.Version == 0 || originalCredential.Version == ^uint64(0) ||
		originalCredential.State != "active" || originalCredential.Label != "HTTP key" || originalCredential.CreatedAt.IsZero() {
		t.Fatal("passkey rename did not select the original stored reference and version")
	}

	const renamedLabel = "External renamed key"
	optionsRequest := identitytest.PasskeyUpdateOptionsRequest{
		Client: client, Origin: base, ReferenceOrigin: "https://identity.example", Session: adopted, CSRF: csrf,
		RequestKey: "external-passkey-rename-options", ReferenceID: originalCredential.ReferenceID,
		ExpectedVersion: originalCredential.Version, Name: renamedLabel,
	}
	var options struct {
		CommandID     string          `json:"commandID"`
		CommitOutcome string          `json:"commitOutcome"`
		Replayed      bool            `json:"replayed"`
		Options       json.RawMessage `json:"options"`
	}
	response, err := identitytest.IdentitytestPasskeyUpdateOptions(t, ctx, optionsRequest)
	readResponse(response, err, http.MethodPost, "/v1/passkey/update", &options)
	if _, err := identity.ParseCommandID(options.CommandID); err != nil || options.CommitOutcome != "committed" || options.Replayed || len(options.Options) == 0 {
		t.Fatal("passkey rename did not return fresh native options")
	}
	var ceremony struct {
		PublicKey struct {
			Challenge        string `json:"challenge"`
			RPID             string `json:"rpId"`
			UserVerification string `json:"userVerification"`
		} `json:"publicKey"`
	}
	if json.Unmarshal(options.Options, &ceremony) != nil || ceremony.PublicKey.RPID != "identity.example" || ceremony.PublicKey.UserVerification != "required" {
		t.Fatal("passkey rename options did not require genuine native UV for the configured RP")
	}
	challenge := ceremony.PublicKey.Challenge
	// This finite control protocol never exports the options object or private
	// ceremony metadata; its one challenge token must fit a bounded safe line.
	if len(challenge) == 0 || len(challenge) > 1024 {
		t.Fatal("passkey rename challenge exceeded the control protocol bound")
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(challenge)
	if err != nil || len(decoded) == 0 || base64.RawURLEncoding.EncodeToString(decoded) != challenge {
		t.Fatal("passkey rename challenge was not canonical base64url")
	}
	clear(decoded)
	if _, err := fmt.Fprintf(os.Stdout, "identitytest-passkey-assertion %s\n", challenge); err != nil {
		t.Fatal("passkey rename challenge control delivery failed")
	}

	second := readFrame(maximumAssertion + 16)
	defer clear(second)
	var input struct {
		Assertion json.RawMessage
	}
	decoder := json.NewDecoder(bytes.NewReader(second))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&input) != nil || decoder.Decode(new(any)) != io.EOF || len(input.Assertion) == 0 || len(input.Assertion) > maximumAssertion {
		t.Fatal("invalid original native rename assertion frame")
	}
	defer clear(input.Assertion)
	if _, err := reader.ReadByte(); err != io.EOF {
		t.Fatal("passkey rename requires exactly two input frames and closed stdin")
	}
	completion := identitytest.PasskeyUpdateCompleteRequest{
		Client: client, Origin: base, ReferenceOrigin: optionsRequest.ReferenceOrigin, Session: adopted, CSRF: csrf,
		RequestKey: "external-passkey-rename-completion", ReferenceID: originalCredential.ReferenceID,
		ExpectedVersion: originalCredential.Version, Name: renamedLabel, CeremonyID: options.CommandID, Response: input.Assertion,
	}
	type update struct {
		CommandID     string      `json:"commandID"`
		CommitOutcome string      `json:"commitOutcome"`
		Replayed      bool        `json:"replayed"`
		Credential    *credential `json:"credential"`
	}
	var renamed update
	response, err = identitytest.IdentitytestPasskeyUpdateComplete(t, ctx, completion)
	readResponse(response, err, http.MethodPost, "/v1/passkey/update", &renamed)
	if _, err := identity.ParseCommandID(renamed.CommandID); err != nil || renamed.CommitOutcome != "committed" || renamed.Replayed || renamed.Credential == nil ||
		renamed.Credential.ReferenceID != originalCredential.ReferenceID || renamed.Credential.Version != originalCredential.Version+1 || renamed.Credential.Label != renamedLabel || renamed.Credential.State != "active" {
		t.Fatal("passkey rename did not commit the original reference with one version increment")
	}
	stored := readInventory()
	if stored.ReferenceID != originalCredential.ReferenceID || stored.Version != originalCredential.Version+1 || stored.Label != renamedLabel || stored.State != "active" {
		t.Fatal("passkey rename did not persist its native inventory projection")
	}
	var replay update
	response, err = identitytest.IdentitytestPasskeyUpdateComplete(t, ctx, completion)
	readResponse(response, err, http.MethodPost, "/v1/passkey/update", &replay)
	if !replay.Replayed || replay.CommandID != renamed.CommandID || replay.CommitOutcome != "committed" || replay.Credential != nil {
		t.Fatal("explicit original-key rename replay did not retain only the native command outcome")
	}
	if _, err := fmt.Fprintln(os.Stdout, "identitytest passkey rename verified"); err != nil {
		t.Fatal("passkey rename success control delivery failed")
	}
}
