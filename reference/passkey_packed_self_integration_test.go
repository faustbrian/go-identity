//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"testing"

	database "github.com/faustbrian/go-postgres"
	webauthn "github.com/faustbrian/go-webauthn"
)

func TestReferencePostgresPasskeyPackedSelfHTTPS(t *testing.T) {
	proveReferencePasskeyStandalone(t, false, standalonePasskeyJourney{
		algorithms:  []webauthn.Algorithm{webauthn.ES256},
		attestation: webauthn.PackedSelfAttestation,
	})
}

func assertReferencePackedSelfEnrollmentEffects(t *testing.T, ctx context.Context, pool *database.Pool, command, user, session string) {
	t.Helper()
	var credentials, mappings, references, sessions, events, factors int
	if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM webauthn.credentials),(SELECT count(*) FROM identity_passkey.credentials WHERE user_id=$1),(SELECT count(*) FROM identity.credential_references WHERE owner='passkey' AND user_id=$1),(SELECT count(*) FROM session_store.sessions WHERE session_id=$2),(SELECT count(*) FROM public.outbox_messages WHERE metadata->>'identity.command_id'=$3 AND topic IN ('identity.passkey.create_credential','user.created.v1','session.created.v1')),(SELECT count(*) FROM identity_mfa.factor_authorities WHERE user_id=$1 AND active_factors=0)`, user, session, command).Scan(&credentials, &mappings, &references, &sessions, &events, &factors); err != nil || credentials != 1 || mappings != 1 || references != 1 || sessions != 1 || events != 3 || factors != 1 {
		t.Fatal("packed-self HTTPS signup denial/replay changed original atomic effects", err)
	}
}

func assertReferencePackedSelfSigninEffects(t *testing.T, ctx context.Context, pool *database.Pool, command, session string) {
	t.Helper()
	var sessions, effects, audits, events int
	if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM session_store.sessions WHERE session_id=$1),(SELECT count(*) FROM webauthn.effects WHERE purpose='identity.passkey.signin-verify' AND command_id=$2),(SELECT count(*) FROM audit.records WHERE action='identity.passkey.signin-verify' AND convert_from(canonical_record,'UTF8')::jsonb->'attributes'->>'command.id'=$2),(SELECT count(*) FROM public.outbox_messages WHERE metadata->>'identity.command_id'=$2 AND topic='session.created.v1')`, session, command).Scan(&sessions, &effects, &audits, &events); err != nil || sessions != 1 || effects != 1 || audits != 1 || events != 1 {
		t.Fatal("packed-self HTTPS signin replay changed original atomic effects", err)
	}
}

func proveReferencePackedSelfDowngradeDenial(t *testing.T, ctx context.Context, pool *database.Pool, original map[string]any, none []byte, call func(any) passkeyDeletionHTTPObservation) {
	t.Helper()
	proveReferencePasskeyRegistrationDenied(t, ctx, pool, original, none, call, "selected HTTP signup accepted a none downgrade")
}

// The denied response targets the original ceremony; the caller then proves
// that the same ceremony still completes, so denial consumed no custody.
func proveReferencePasskeyRegistrationDenied(t *testing.T, ctx context.Context, pool *database.Pool, original map[string]any, registration []byte, call func(any) passkeyDeletionHTTPObservation, failure string) {
	t.Helper()
	counts := func() [5]int {
		t.Helper()
		var c [5]int
		if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity.users),(SELECT count(*) FROM webauthn.credentials),(SELECT count(*) FROM identity_passkey.credentials),(SELECT count(*) FROM identity.credential_references WHERE owner='passkey'),(SELECT count(*) FROM session_store.sessions)`).Scan(&c[0], &c[1], &c[2], &c[3], &c[4]); err != nil {
			t.Fatal(err)
		}
		return c
	}
	before := counts()
	deniedBody := make(map[string]any, len(original))
	for k, v := range original {
		deniedBody[k] = v
	}
	var response map[string]json.RawMessage
	if err := json.Unmarshal(registration, &response); err != nil {
		t.Fatal(err)
	}
	response["clientExtensionResults"] = json.RawMessage(`{"credProps":{"rk":true}}`)
	wire, err := json.Marshal(response)
	if err != nil {
		t.Fatal(err)
	}
	deniedBody["response"] = json.RawMessage(wire)
	denied := call(deniedBody)
	// Native verification denial is the generic 403 "denied" envelope, never
	// a validation, conflict or unavailable status that could invite a retry.
	var envelope struct {
		Error string `json:"error"`
	}
	if denied.code != 403 || json.Unmarshal(denied.body, &envelope) != nil || envelope.Error != "denied" || len(denied.cookies) != 0 || denied.header.Get("X-CSRF-Token") != "" {
		t.Fatal(failure, denied.code, string(denied.body))
	}
	if after := counts(); after != before {
		t.Fatal(failure, "and changed identity, credential or session owners")
	}
}

// The default fixture is unchanged. This selected ES256 authenticator signs a
// packed self statement; it makes no device/manufacturer provenance assertion.
func referenceSelectedPasskeyRegistration(t *testing.T, signer crypto.Signer, id []byte, challenge string, policy webauthn.AttestationPolicy) []byte {
	t.Helper()
	if policy == webauthn.NoneAttestation {
		return referencePasskeyRegistration(t, signer, id, challenge)
	}
	key, ok := signer.(*ecdsa.PrivateKey)
	if !ok || policy != webauthn.PackedSelfAttestation {
		t.Fatal("selected packed-self fixture requires ES256")
	}
	bstr := func(value []byte) []byte {
		if len(value) < 24 {
			return append([]byte{0x40 | byte(len(value))}, value...)
		}
		if len(value) < 256 {
			return append([]byte{0x58, byte(len(value))}, value...)
		}
		return append(binary.BigEndian.AppendUint16([]byte{0x59}, uint16(len(value))), value...)
	}
	cose := []byte{0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21}
	cose = append(cose, bstr(key.X.FillBytes(make([]byte, 32)))...)
	cose = append(cose, 0x22)
	cose = append(cose, bstr(key.Y.FillBytes(make([]byte, 32)))...)
	rp := sha256.Sum256([]byte("identity.example"))
	data := binary.BigEndian.AppendUint32(append(bytes.Clone(rp[:]), 0x45), 0)
	data = append(data, make([]byte, 16)...)
	data = binary.BigEndian.AppendUint16(data, uint16(len(id)))
	data = append(append(data, id...), cose...)
	client, err := json.Marshal(map[string]any{"type": "webauthn.create", "challenge": challenge, "origin": "https://identity.example", "crossOrigin": false})
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256(client)
	message := sha256.Sum256(append(bytes.Clone(data), hash[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, key, message[:])
	if err != nil {
		t.Fatal(err)
	}
	att := []byte{0xa3, 0x63, 'f', 'm', 't', 0x66, 'p', 'a', 'c', 'k', 'e', 'd', 0x67, 'a', 't', 't', 'S', 't', 'm', 't', 0xa2, 0x63, 'a', 'l', 'g', 0x26, 0x63, 's', 'i', 'g'}
	att = append(att, bstr(sig)...)
	att = append(att, 0x68, 'a', 'u', 't', 'h', 'D', 'a', 't', 'a')
	att = append(att, bstr(data)...)
	b64 := base64.RawURLEncoding.EncodeToString
	wire, err := json.Marshal(map[string]any{"id": b64(id), "rawId": b64(id), "type": "public-key", "response": map[string]string{"clientDataJSON": b64(client), "attestationObject": b64(att)}, "clientExtensionResults": map[string]any{}})
	if err != nil {
		t.Fatal(err)
	}
	return wire
}
