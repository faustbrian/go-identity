package oauthserverbase

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
)

const (
	sessionTokenWireCommandID = "AQEBAQEBAQEBAQEBAQEBAQ"
	sessionTokenWireGrantID   = "AgICAgICAgICAgICAgICAg"
)

func TestDecodeSessionTokenJSONPreservesOpaqueInput(t *testing.T) {
	proof := sessionTokenWireProof(t)
	in, err := decodeSessionTokenJSON(sessionTokenWireDecoder(t), sessionTokenWireRequest(sessionTokenWireBody(t, proof)))
	if err != nil {
		t.Fatal("valid private token input rejected", err)
	}
	if in.ProofCommandID != identity.CommandID(sessionTokenWireCommandID) || in.GrantID != sessionTokenWireGrantID {
		t.Fatal("original command or grant identity changed")
	}
	if err := in.Proof.Transfer(t.Context(), func(_ context.Context, borrowed []byte) error {
		if string(borrowed) != proof {
			t.Error("opaque proof changed during decoding")
		}
		return nil
	}); err != nil {
		t.Fatal("decoded proof custody unavailable", err)
	}
}

func TestDecodeSessionTokenJSONRequiresEveryExactStringField(t *testing.T) {
	proof := sessionTokenWireProof(t)
	for _, name := range []string{"proof", "proof_command_id", "grant_id"} {
		for _, invalid := range []struct {
			name    string
			value   any
			missing bool
		}{
			{name: "missing", missing: true},
			{name: "null", value: nil},
			{name: "empty", value: ""},
			{name: "boolean", value: true},
			{name: "number", value: 1},
			{name: "array", value: []string{"value"}},
			{name: "object", value: map[string]string{"value": "value"}},
		} {
			t.Run(name+"/"+invalid.name, func(t *testing.T) {
				fields := sessionTokenWireFields(proof)
				if invalid.missing {
					delete(fields, name)
				} else {
					fields[name] = invalid.value
				}
				sessionTokenWireReject(t, sessionTokenWireDecoder(t), sessionTokenWireRequest(sessionTokenWireEncode(t, fields)))
			})
		}
	}
}

func TestDecodeSessionTokenJSONRejectsSelectorsAndFieldAliases(t *testing.T) {
	proof := sessionTokenWireProof(t)
	for _, name := range []string{
		"user", "user_id", "client", "client_id", "audience", "resource", "resources", "scope", "scopes", "claims", "tenant", "tenant_id",
		"Proof", "Proof_Command_ID", "Grant_ID", "proofCommandID", "grantId", "proof ", "extension",
	} {
		t.Run(name, func(t *testing.T) {
			fields := sessionTokenWireFields(proof)
			fields[name] = "untrusted-selector"
			sessionTokenWireReject(t, sessionTokenWireDecoder(t), sessionTokenWireRequest(sessionTokenWireEncode(t, fields)))
		})
	}
}

func TestDecodeSessionTokenJSONRejectsNoncanonicalIDs(t *testing.T) {
	proof := sessionTokenWireProof(t)
	for _, name := range []string{"proof_command_id", "grant_id"} {
		for _, invalid := range []struct{ name, value string }{
			{"zero", "AAAAAAAAAAAAAAAAAAAAAA"},
			{"padded", sessionTokenWireCommandID + "=="},
			{"short", sessionTokenWireCommandID[:21]},
			{"long", sessionTokenWireCommandID + "A"},
			{"trailing bits", sessionTokenWireCommandID[:21] + "R"},
			{"leading space", " " + sessionTokenWireCommandID},
			{"newline", sessionTokenWireCommandID[:10] + "\n" + sessionTokenWireCommandID[10:]},
			{"record label", "grant-record"},
		} {
			t.Run(name+"/"+invalid.name, func(t *testing.T) {
				fields := sessionTokenWireFields(proof)
				fields[name] = invalid.value
				sessionTokenWireReject(t, sessionTokenWireDecoder(t), sessionTokenWireRequest(sessionTokenWireEncode(t, fields)))
			})
		}
	}
}

func TestDecodeSessionTokenJSONRejectsNoncanonicalProofText(t *testing.T) {
	proof := sessionTokenWireProof(t)
	for _, invalid := range []struct{ name, value string }{
		{"not a capability", "opaque-but-not-capability"},
		{"padded", proof + "="},
		{"leading space", " " + proof},
		{"newline in segment", strings.Replace(proof, ".", ".\n", 1)},
		{"carriage return in segment", strings.Replace(proof, ".", ".\r", 1)},
		{"extra segment", proof + ".AA"},
		{"over native bound", strings.Repeat("A", (16<<10)+1)},
	} {
		t.Run(invalid.name, func(t *testing.T) {
			fields := sessionTokenWireFields(proof)
			fields["proof"] = invalid.value
			sessionTokenWireReject(t, sessionTokenWireDecoder(t), sessionTokenWireRequest(sessionTokenWireEncode(t, fields)))
		})
	}
}

func TestDecodeSessionTokenJSONRetainsSharedEnvelopeValidation(t *testing.T) {
	valid := sessionTokenWireBody(t, sessionTokenWireProof(t))
	for _, invalid := range []struct{ name, body string }{
		{"empty body", ""},
		{"null root", "null"},
		{"array root", "[]"},
		{"trailing object", valid + "{}"},
		{"duplicate field", strings.TrimSuffix(valid, "}") + `,"grant_id":"` + sessionTokenWireGrantID + `"}`},
		{"case alias duplicate", strings.TrimSuffix(valid, "}") + `,"Grant_ID":"` + sessionTokenWireGrantID + `"}`},
		{"invalid UTF-8", strings.TrimSuffix(valid, "}") + ",\"extension\":\"" + string([]byte{0xff}) + "\"}"},
		{"invalid surrogate", strings.TrimSuffix(valid, "}") + `,"extension":"\ud800"}`},
		{"body idempotency key", strings.TrimSuffix(valid, "}") + `,"idempotency_key":"not-a-body-field"}`},
	} {
		t.Run(invalid.name, func(t *testing.T) {
			sessionTokenWireReject(t, sessionTokenWireDecoder(t), sessionTokenWireRequest(invalid.body))
		})
	}
	for _, contentType := range []string{"", "text/plain", "application/x-www-form-urlencoded"} {
		t.Run("content type/"+contentType, func(t *testing.T) {
			r := sessionTokenWireRequest(valid)
			r.Header.Set("Content-Type", contentType)
			sessionTokenWireReject(t, sessionTokenWireDecoder(t), r)
		})
	}
	limits := sessionTokenWireLimits()
	limits.MaximumFields = 2
	decoder, err := identityhttp.NewRequestDecoder(limits)
	if err != nil {
		t.Fatal(err)
	}
	sessionTokenWireReject(t, decoder, sessionTokenWireRequest(valid))
	limits = sessionTokenWireLimits()
	limits.MaximumBodyBytes = 1024
	decoder, err = identityhttp.NewRequestDecoder(limits)
	if err != nil {
		t.Fatal(err)
	}
	sessionTokenWireReject(t, decoder, sessionTokenWireRequest(valid+strings.Repeat(" ", 1024)))
}

func TestDecodeSessionTokenJSONPreservesDependencyAndContextErrors(t *testing.T) {
	valid := sessionTokenWireBody(t, sessionTokenWireProof(t))
	for _, decoder := range []*identityhttp.RequestDecoder{nil, {}} {
		in, err := decodeSessionTokenJSON(decoder, sessionTokenWireRequest(valid))
		if !errors.Is(err, identityhttp.ErrInvalidInput) {
			t.Fatal("invalid decoder error changed", err)
		}
		sessionTokenWireAssertZero(t, in)
	}
	in, err := decodeSessionTokenJSON(sessionTokenWireDecoder(t), nil)
	if !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("nil request error changed", err)
	}
	sessionTokenWireAssertZero(t, in)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	in, err = decodeSessionTokenJSON(sessionTokenWireDecoder(t), sessionTokenWireRequest(valid).WithContext(ctx))
	if !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation classification changed", err)
	}
	sessionTokenWireAssertZero(t, in)
}

func TestSessionTokenWireRefusesImplicitExport(t *testing.T) {
	in, err := decodeSessionTokenJSON(sessionTokenWireDecoder(t), sessionTokenWireRequest(sessionTokenWireBody(t, sessionTokenWireProof(t))))
	if err != nil {
		t.Fatal(err)
	}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
		for _, value := range []any{in, &in} {
			if fmt.Sprintf(verb, value) != "oauthserverbase.sessionTokenWire(redacted)" {
				t.Fatal("wire formatting is not redacted")
			}
		}
	}
	for _, value := range []any{in, &in, []sessionTokenWire{in}} {
		encoded, err := json.Marshal(value)
		if !errors.Is(err, identityhttp.ErrInvalidInput) || len(encoded) != 0 {
			t.Fatal("wire implicitly serialized")
		}
	}
	if encoded, err := in.MarshalText(); !errors.Is(err, identityhttp.ErrInvalidInput) || len(encoded) != 0 {
		t.Fatal("wire implicitly serialized as text")
	}
}

func FuzzDecodeSessionTokenJSON(f *testing.F) {
	proof := sessionTokenWireProof(f)
	f.Add(sessionTokenWireBody(f, proof))
	f.Add("{}")
	f.Add("null")
	f.Add("[]")
	f.Add(`{"proof":"synthetic","proof_command_id":0,"grant_id":false}`)
	f.Fuzz(func(t *testing.T, body string) {
		in, err := decodeSessionTokenJSON(sessionTokenWireDecoder(t), sessionTokenWireRequest(body))
		if err != nil {
			sessionTokenWireAssertZero(t, in)
			return
		}
		var fields map[string]string
		if len(body) > 32768 || json.Unmarshal([]byte(body), &fields) != nil || len(fields) != 3 ||
			fields["proof_command_id"] != string(in.ProofCommandID) || fields["grant_id"] != in.GrantID {
			t.Fatal("accepted input did not retain the closed wire contract")
		}
		if err := in.Proof.Transfer(t.Context(), func(_ context.Context, borrowed []byte) error {
			if len(borrowed) > 16<<10 || string(borrowed) != fields["proof"] {
				t.Error("accepted input changed the bounded proof representation")
			}
			return nil
		}); err != nil {
			t.Fatal("accepted proof custody unavailable", err)
		}
	})
}

func sessionTokenWireReject(t *testing.T, decoder *identityhttp.RequestDecoder, r *http.Request) {
	t.Helper()
	in, err := decodeSessionTokenJSON(decoder, r)
	var invalid identityhttp.DecodeError
	if !errors.As(err, &invalid) || err.Error() != "identity.http.invalid_request" {
		t.Fatal("malformed input did not return the redacted shared decode error")
	}
	sessionTokenWireAssertZero(t, in)
}

func sessionTokenWireAssertZero(t *testing.T, in sessionTokenWire) {
	t.Helper()
	if in.ProofCommandID != "" || in.GrantID != "" || in.Proof.ValidateBounds(1, 16<<10) == nil {
		t.Fatal("rejected input retained partial wire state")
	}
}

func sessionTokenWireFields(proof string) map[string]any {
	return map[string]any{"proof": proof, "proof_command_id": sessionTokenWireCommandID, "grant_id": sessionTokenWireGrantID}
}

func sessionTokenWireBody(t testing.TB, proof string) string {
	t.Helper()
	return sessionTokenWireEncode(t, sessionTokenWireFields(proof))
}

func sessionTokenWireEncode(t testing.TB, fields map[string]any) string {
	t.Helper()
	encoded, err := json.Marshal(fields)
	if err != nil {
		t.Fatal("cannot encode test input")
	}
	return string(encoded)
}

func sessionTokenWireRequest(body string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/private/session-token", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	return r
}

func sessionTokenWireLimits() identityhttp.Limits {
	return identityhttp.Limits{MaximumHeaderBytes: 8192, MaximumURLBytes: 4096, MaximumBodyBytes: 32768, MaximumDecodedBytes: 32768, MaximumFields: 16, MaximumDepth: 4}
}

func sessionTokenWireDecoder(t *testing.T) *identityhttp.RequestDecoder {
	t.Helper()
	decoder, err := identityhttp.NewRequestDecoder(sessionTokenWireLimits())
	if err != nil {
		t.Fatal(err)
	}
	return decoder
}

// sessionTokenWireSyntaxSigner deliberately creates no authentic authority.
// This suite observes transport syntax and custody only, never native issuance.
type sessionTokenWireSyntaxSigner struct{}

func (sessionTokenWireSyntaxSigner) Algorithm() capability.Algorithm { return capability.HMACSHA256 }
func (sessionTokenWireSyntaxSigner) KeyID() string                   { return "syntax-only" }
func (sessionTokenWireSyntaxSigner) Sign(context.Context, []byte) ([]byte, error) {
	return []byte{1}, nil
}

func sessionTokenWireProof(t testing.TB) string {
	t.Helper()
	now := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	proof, err := capability.Issue(t.Context(), capability.Payload{
		Version: 1, Issuer: "https://syntax.example", Audiences: []string{"syntax"}, Bearer: true,
		Resource: sessionTokenWireGrantID, Operation: "syntax.only", IssuedAt: now, NotBefore: now,
		ExpiresAt: now.Add(time.Minute), ID: "syntax-proof", Tenant: "syntax-tenant", CorrelationID: "syntax-correlation", MaxUses: 1,
	}, sessionTokenWireSyntaxSigner{}, capability.DefaultLimits())
	if err != nil {
		t.Fatal("cannot construct syntax-only proof", err)
	}
	return proof
}
