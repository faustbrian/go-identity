package identitytest_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

// TestReferenceMFARecoveryRegenerateLoopback consumes one original native MFA
// signin continuation and a separate genuine authenticator observation through
// the bounded private Reference pipe. No code, proof or session is constructed
// locally. Only native HTTPS operations establish and consume action authority.
func TestReferenceMFARecoveryRegenerateLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_MFA_RECOVERY_REGENERATE_STDIN") != "1" {
		t.Skip("no isolated Reference MFA recovery replacement fixture supplied")
	}
	var fixture struct {
		referenceAdminMFAContinuation
		StepUpCommandID, StepUpCode, RegenerateCommandID string
	}
	readReferenceAdminConsumerFixture(t, &fixture)
	if !validReferenceAdminMFAContinuation(fixture.referenceAdminMFAContinuation) || len(fixture.StepUpCode) != 6 && len(fixture.StepUpCode) != 8 {
		t.Fatal("invalid isolated Reference MFA recovery replacement fixture")
	}
	for i := range len(fixture.StepUpCode) {
		if fixture.StepUpCode[i] < '0' || fixture.StepUpCode[i] > '9' {
			t.Fatal("invalid original Reference recovery step-up observation")
		}
	}
	ids := []string{fixture.CommandID, fixture.FactorID, fixture.StepUpCommandID, fixture.RegenerateCommandID}
	for i, id := range ids {
		if _, err := identity.ParseCommandID(id); err != nil {
			t.Fatal("invalid original Reference recovery action identity")
		}
		for _, prior := range ids[:i] {
			if id == prior {
				t.Fatal("Reference recovery fixture requires distinct original action and factor identities")
			}
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	authenticated := completeReferenceAdminMFA(t, ctx, fixture.referenceAdminMFAContinuation)
	origin := authenticated.origin.String()

	stepUp, err := identitytest.IdentitytestMFARecoveryStepUp(t, ctx, identitytest.MFARecoveryStepUpRequest{
		Client: authenticated.client, Origin: origin, Session: authenticated.adopted, CSRF: authenticated.csrf,
		CommandID: fixture.StepUpCommandID, FactorID: fixture.FactorID, Code: fixture.StepUpCode,
	})
	if err != nil || stepUp == nil {
		t.Fatal("real Reference recovery step-up did not return a native response")
	}
	assertReferenceRecoveryRequest(t, stepUp, authenticated, "/v1/mfa/totp-verify", http.MethodPost, true)
	if stepUp.Request.Header.Get("X-MFA-Variant") != "step-up" || len(stepUp.Request.Header.Values("X-MFA-Variant")) != 1 {
		t.Fatal("real Reference recovery verification did not select the exact step-up variant")
	}
	proofID := func() string {
		fields := readReferenceRecoveryFields(t, stepUp)
		defer clearReferenceRecoveryFields(fields)
		var verified bool
		var outcome, command, proof string
		if stepUp.StatusCode != http.StatusOK || len(fields) != 4 || json.Unmarshal(fields["verified"], &verified) != nil || !verified ||
			json.Unmarshal(fields["commitOutcome"], &outcome) != nil || outcome != "committed" ||
			json.Unmarshal(fields["commandID"], &command) != nil || command != fixture.StepUpCommandID ||
			json.Unmarshal(fields["proofID"], &proof) != nil || proof != fixture.StepUpCommandID {
			t.Fatal("real Reference recovery step-up did not disclose its fresh original action-bound proof")
		}
		return proof
	}()

	request := identitytest.MFARecoveryRegenerateRequest{Client: authenticated.client, Origin: origin,
		Session: authenticated.adopted, CSRF: authenticated.csrf, CommandID: fixture.RegenerateCommandID, ProofID: proofID}
	replaced, err := identitytest.IdentitytestMFARecoveryRegenerate(t, ctx, request)
	if err != nil || replaced == nil {
		t.Fatal("real Reference recovery replacement did not return a native response")
	}
	assertReferenceRecoveryRequest(t, replaced, authenticated, "/v1/mfa/recovery-regenerate", http.MethodPost, true)
	func() {
		fields := readReferenceRecoveryFields(t, replaced)
		defer clearReferenceRecoveryFields(fields)
		var regenerated bool
		var outcome, command string
		if replaced.StatusCode != http.StatusOK || len(fields) != 4 || json.Unmarshal(fields["regenerated"], &regenerated) != nil || !regenerated ||
			json.Unmarshal(fields["commitOutcome"], &outcome) != nil || outcome != "committed" ||
			json.Unmarshal(fields["commandID"], &command) != nil || command != fixture.RegenerateCommandID {
			t.Fatal("real Reference recovery replacement did not confirm the fresh original commit")
		}
		var codes []json.RawMessage
		defer func() {
			for _, code := range codes {
				clear(code)
			}
			clear(codes)
		}()
		if json.Unmarshal(fields["recoveryCodes"], &codes) != nil || len(codes) != 10 {
			t.Fatal("real Reference recovery replacement did not deliver the selected complete set")
		}
		for _, code := range codes {
			// Validate the native closed 22-character base64url wire directly;
			// never decode a recovery credential into a retained string or log it.
			if len(code) != 24 || code[0] != '"' || code[23] != '"' || !strings.ContainsRune("AQgw", rune(code[22])) {
				t.Fatal("real Reference replacement code lost its canonical native shape")
			}
			for _, c := range code[1:23] {
				if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
					t.Fatal("real Reference replacement code lost its bounded native alphabet")
				}
			}
		}
	}()

	current, err := identitytest.IdentitytestSessionGet(t, ctx, identitytest.SessionGetRequest{
		Client: authenticated.client, Origin: origin, Session: &authenticated.adopted,
	})
	if err != nil || current == nil {
		t.Fatal("real Reference original-session observation did not return a native response")
	}
	assertReferenceRecoveryRequest(t, current, authenticated, "/v1/session/get", http.MethodGet, false)
	func() {
		fields := readReferenceRecoveryFields(t, current)
		defer clearReferenceRecoveryFields(fields)
		// http/session.GetResponse deliberately uses HTTP 200 and only these
		// false booleans for an unauthenticated ordinary-cookie observation.
		if current.StatusCode != http.StatusOK || len(fields) != 2 || !bytes.Equal(fields["authenticated"], []byte("false")) || !bytes.Equal(fields["needsRefresh"], []byte("false")) {
			t.Fatal("real Reference replacement left the original session authenticated or disclosed session metadata")
		}
	}()

	// This single explicit terminal repetition matches the native HTTP oracle:
	// successful replacement revokes the original session and cannot reveal again.
	replayed, err := identitytest.IdentitytestMFARecoveryRegenerate(t, ctx, request)
	if err != nil || replayed == nil {
		t.Fatal("real Reference original replacement repetition did not return a native response")
	}
	assertReferenceRecoveryRequest(t, replayed, authenticated, "/v1/mfa/recovery-regenerate", http.MethodPost, true)
	func() {
		fields := readReferenceRecoveryFields(t, replayed)
		defer clearReferenceRecoveryFields(fields)
		var regenerated bool
		var outcome, code string
		if replayed.StatusCode != http.StatusUnauthorized || len(fields) != 3 || json.Unmarshal(fields["regenerated"], &regenerated) != nil || regenerated ||
			json.Unmarshal(fields["commitOutcome"], &outcome) != nil || outcome != "none" || json.Unmarshal(fields["error"], &code) != nil || code != "denied" {
			t.Fatal("real Reference revoked original session redelivered replacement credentials or lost its native denial")
		}
	}()
	t.Log("identitytest MFA recovery replacement verified")
}

func assertReferenceRecoveryRequest(t *testing.T, response *http.Response, original referenceAdminMFASession, path, method string, mutation bool) {
	t.Helper()
	if !referenceAdminInventoryHTTPS(response, original.origin.String()+path, method) || len(response.Header.Values("Set-Cookie")) != 0 || len(response.Header.Values("X-CSRF-Token")) != 0 || len(response.Header.Values("Authorization")) != 0 {
		t.Fatal("real Reference recovery operation lost verified HTTPS or changed original credential custody")
	}
	request := response.Request
	cookies := request.Cookies()
	if len(cookies) != 1 || cookies[0].Name != original.original[0].Name || cookies[0].Value != original.original[0].Value || request.Header.Get("Origin") != original.origin.String() || len(request.Header.Values("Origin")) != 1 || request.GetBody != nil {
		t.Fatal("real Reference recovery operation changed its exact original cookie or origin")
	}
	for _, header := range []string{"Authorization", "X-API-Key", "Idempotency-Key"} {
		if len(request.Header.Values(header)) != 0 {
			t.Fatal("real Reference recovery operation added alternate authority or a request key")
		}
	}
	if mutation {
		if request.Header.Get("X-CSRF-Token") != original.csrf || len(request.Header.Values("X-CSRF-Token")) != 1 || request.Header.Get("Content-Type") != "application/json" || request.ContentLength <= 0 || request.ContentLength > 16384 {
			t.Fatal("real Reference recovery mutation changed the original synchronizer or bounded JSON body")
		}
	} else if len(request.Header.Values("X-CSRF-Token")) != 0 || request.ContentLength != 0 || request.Body != nil && request.Body != http.NoBody {
		t.Fatal("real Reference original-session observation acquired mutation input")
	}
}

func readReferenceRecoveryFields(t *testing.T, response *http.Response) map[string]json.RawMessage {
	t.Helper()
	if response == nil || response.Body == nil {
		t.Fatal("real Reference recovery operation omitted its native body")
	}
	defer response.Body.Close()
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("real Reference recovery operation lost native response protections")
	}
	wire, err := io.ReadAll(io.LimitReader(response.Body, 16385))
	defer clear(wire)
	closed := response.Body.Close()
	var fields map[string]json.RawMessage
	if err != nil || closed != nil || len(wire) > 16384 || json.Unmarshal(wire, &fields) != nil || fields == nil {
		clearReferenceRecoveryFields(fields)
		t.Fatal("real Reference recovery operation returned an invalid bounded native response")
	}
	return fields
}

func clearReferenceRecoveryFields(fields map[string]json.RawMessage) {
	for _, value := range fields {
		clear(value)
	}
	clear(fields)
}
