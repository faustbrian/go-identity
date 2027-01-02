package passkeyhttp

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	passkey "github.com/faustbrian/go-passkey"
	webauthn "github.com/faustbrian/go-webauthn"
)

// registrationStore is the durable participant seam for one genuine
// registration: it keeps the created ceremony and finalizes the credential.
type registrationStore struct {
	webauthn.Store
	record webauthn.CeremonyRecord
}

func (s *registrationStore) CreateCeremony(ctx context.Context, c webauthn.CeremonyCreation) (webauthn.CeremonyRecord, webauthn.Challenge, identity.CommitOutcome, error) {
	record, challenge, err := c.Generate(ctx, time.Now())
	s.record = record
	return record, challenge, identity.CommitOutcomeCommitted, err
}

func (s *registrationStore) LoadCeremony(context.Context, webauthn.Lookup) (webauthn.CeremonyRecord, error) {
	return s.record, nil
}

func (s *registrationStore) FinalizeRegistration(_ context.Context, tr webauthn.RegistrationTransition) (webauthn.Credential, identity.CommitOutcome, error) {
	m, err := tr.Mutation()
	return m.Credential, identity.CommitOutcomeCommitted, err
}

func cborBytes(b []byte) []byte {
	out := []byte{0x59}
	out = binary.BigEndian.AppendUint16(out, uint16(len(b)))
	return append(out, b...)
}

// genuineRegistration runs a real go-webauthn registration for user-a on
// tenant-a: BeginRegistration for the creation command, a software EdDSA
// authenticator's "none" attestation, then VerifyRegistration for the
// completion command.
func genuineRegistration(t *testing.T, creation, completion identity.CommandID) webauthn.VerifiedRegistration {
	t.Helper()
	key, err := webauthn.NewChallengeDigestKey(bytes.Repeat([]byte{4}, 32))
	if err != nil {
		t.Fatal(err)
	}
	store := &registrationStore{}
	protocol, err := webauthn.New(webauthn.Config{TenantID: "tenant-a", RelyingParty: webauthn.RelyingParty{ID: "tenant.example", Name: "Example", Origins: []string{"https://tenant.example"}, Version: 1}, ChallengeKey: key, MaximumDuration: time.Second, Algorithms: []webauthn.Algorithm{webauthn.EdDSA}}, webauthn.Dependencies{Store: store})
	if err != nil {
		t.Fatal(err)
	}
	options, err := protocol.BeginRegistration(t.Context(), webauthn.BeginRegistrationRequest{Context: webauthn.CeremonyContext{CommandID: creation, TenantID: "tenant-a", UserID: "user-a", ActorID: "user-a", CorrelationID: "creation"}, Origin: "https://tenant.example", UserHandle: bytes.Repeat([]byte{5}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	ceremony, _ := options.Ceremony()
	var client []byte
	if err := options.TransferJSON(t.Context(), func(_ context.Context, wire []byte) error {
		var doc struct {
			PublicKey struct {
				Challenge string `json:"challenge"`
			} `json:"publicKey"`
		}
		if err := json.Unmarshal(wire, &doc); err != nil {
			return err
		}
		client = []byte(`{"type":"webauthn.create","challenge":"` + doc.PublicKey.Challenge + `","origin":"https://tenant.example"}`)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rp := sha256.Sum256([]byte("tenant.example"))
	auth := append(bytes.Clone(rp[:]), 0x45, 0, 0, 0, 0)
	auth = append(auth, make([]byte, 16)...)
	auth = binary.BigEndian.AppendUint16(auth, 1)
	auth = append(auth, 42)
	auth = append(auth, append([]byte{0xa4, 1, 1, 3, 0x27, 0x20, 6, 0x21, 0x58, 32}, public...)...)
	att := []byte{0xa3, 0x63, 'f', 'm', 't', 0x64, 'n', 'o', 'n', 'e', 0x68, 'a', 'u', 't', 'h', 'D', 'a', 't', 'a'}
	att = append(att, cborBytes(auth)...)
	att = append(att, 0x67, 'a', 't', 't', 'S', 't', 'm', 't', 0xa0)
	response := map[string]any{"id": "Kg", "rawId": "Kg", "type": "public-key", "response": map[string]string{"clientDataJSON": base64.RawURLEncoding.EncodeToString(client), "attestationObject": base64.RawURLEncoding.EncodeToString(att)}}
	wire, err := json.Marshal(response)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := protocol.VerifyRegistration(t.Context(), webauthn.VerifyRegistrationRequest{Context: webauthn.CeremonyContext{CommandID: completion, TenantID: "tenant-a", UserID: "user-a", ActorID: "user-a", CorrelationID: "completion"}, CeremonyID: ceremony.ID, Origin: "https://tenant.example", Response: wire, ExpectedVersion: 1})
	if err != nil {
		t.Fatal("the genuine registration was not verified", err)
	}
	return verified
}

// passkeySource is this user's five-minute ceremony source for the verify
// wire's ceremony.
var passkeySource = passkey.CeremonyRateSource{CeremonyID: "AAAAAAAAAAAAAAAAAAAAAw", Kind: passkey.RateSourceUser, UserID: "user-a", Lifetime: 5 * time.Minute}

// A genuinely verified registration of this command, ceremony, user and
// origin is delivered as committed; the same registration presented for
// another command is refused.
func TestRegistrationVerifyDeliversOnlyTheGenuineRegistration(t *testing.T) {
	for name, tc := range map[string]struct {
		completion identity.CommandID
		status     int
	}{
		"this command":  {"AAAAAAAAAAAAAAAAAAAAAg", http.StatusOK},
		"other command": {"AAAAAAAAAAAAAAAAAAAABQ", http.StatusServiceUnavailable},
	} {
		t.Run(name, func(t *testing.T) {
			c, owner, _, cookie, device, csrf := scriptedRegistrationFixture(t)
			owner.proof.Action = "identity.passkey.register-verify"
			owner.proof.Proof.ID = "AAAAAAAAAAAAAAAAAAAABA"
			owner.source = &passkeySource
			verified := genuineRegistration(t, "AAAAAAAAAAAAAAAAAAAAAw", tc.completion)
			owner.register = &verified
			h, err := NewRegistrationVerifyHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, registrationRequest("register-verify", registrationVerifyWire, cookie, device, csrf))
			if w.Code != tc.status || owner.completions != 1 {
				t.Fatal("registration completion delivered the wrong outcome", w.Code, w.Body.String())
			}
			if tc.status != http.StatusOK {
				return
			}
			var out struct {
				Registered    bool               `json:"registered"`
				CommandID     identity.CommandID `json:"commandID"`
				CommitOutcome string             `json:"commitOutcome"`
			}
			if json.Unmarshal(w.Body.Bytes(), &out) != nil || !out.Registered || out.CommandID != "AAAAAAAAAAAAAAAAAAAAAg" || out.CommitOutcome != "committed" {
				t.Fatal("the registration was not delivered exactly", w.Body.String())
			}
		})
	}
}
