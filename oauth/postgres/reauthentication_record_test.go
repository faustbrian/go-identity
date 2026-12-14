package postgres

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
)

// This tests signed-output custody only, not provider verification or native
// admission. The integration fixture must obtain its record from the real owner.
func TestReauthenticationRecordPreservesExactSignedOriginal(t *testing.T) {
	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{27}, ed25519.SeedSize))
	key, err := NewReauthenticationSigningKey("original-evidence", private)
	if err != nil {
		t.Fatal(err)
	}
	public := append(ed25519.PublicKey(nil), private[ed25519.SeedSize:]...)
	clear(private)
	now := time.Date(2026, 12, 14, 12, 0, 0, 123456000, time.UTC)
	record := auth.SignedReauthenticationRecord{Issuer: "identity.example", Environment: "test", ProofVersion: 1,
		CredentialID: "provider-credential", CredentialVersion: 7,
		Proof: auth.ReauthenticationProof{Proof: auth.Proof{ID: "AAAAAAAAAAAAAAAAAAAAAQ", Tenant: "tenant", Subject: "user", Method: "oauth", Assurance: auth.AssuranceSingleFactor, Purpose: "identity.password.set", Audience: "identity", IssuedAt: now, ExpiresAt: now.Add(time.Minute)}, SessionID: "original-session", SessionVersion: 3, Action: "identity.password.set"}}
	record, err = key.sign(record)
	if err != nil {
		t.Fatal(err)
	}
	frame, err := record.SigningBytes()
	if err != nil || !ed25519.Verify(public, frame, record.Signature) {
		t.Fatal("source signing custody did not preserve the upstream canonical frame", err)
	}
	wire, err := encodeOAuthReauthenticationRecord(record)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeOAuthReauthenticationRecord(record.Proof.Proof.ID, "tenant", "user", wire)
	if err != nil || decoded.Proof != record.Proof || decoded.CredentialID != record.CredentialID || decoded.CredentialVersion != 7 || !bytes.Equal(decoded.Signature, record.Signature) {
		t.Fatal("record codec changed the original scope or timestamps", err)
	}
	for _, candidate := range [][]byte{append(append([]byte(nil), wire...), []byte(` {}`)...), []byte(`{}`), bytes.Replace(wire, []byte(`"Method":"oauth"`), []byte(`"Method":"password"`), 1)} {
		if _, err := decodeOAuthReauthenticationRecord(record.Proof.Proof.ID, "tenant", "user", candidate); err == nil {
			t.Fatal("noncanonical or foreign method record admitted")
		}
	}
	if _, err := decodeOAuthReauthenticationRecord(record.Proof.Proof.ID, "other-tenant", "user", wire); err == nil {
		t.Fatal("foreign tenant record admitted")
	}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
		if value := fmt.Sprintf(verb, key); !strings.Contains(value, "redacted") || strings.Contains(value, "original-evidence") {
			t.Fatal("signing custody was formatted")
		}
	}
	if _, err := json.Marshal(key); err == nil {
		t.Fatal("signing custody was serialized")
	}
	if _, err := (ReauthenticationSigningKey{}).sign(record); err == nil {
		t.Fatal("zero signer admitted")
	}
}
