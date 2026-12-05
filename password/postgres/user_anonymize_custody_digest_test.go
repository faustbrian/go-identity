package passwordpostgres

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-identity/password"
)

func TestUserAnonymizeCustodyDigestZeroDenies(t *testing.T) {
	for _, admission := range []UserAnonymizePrimaryAdmission{
		{},
		{primary: EmailPrimaryAdmission{custody: func() emailPrimaryCustody { return emailPrimaryCustody{} }}},
	} {
		digest, err := admission.CustodyDigest()
		if !errors.Is(err, password.ErrPasswordWork) || digest != ([32]byte{}) {
			t.Fatal("missing signed-record custody returned a correlation digest", err)
		}
	}
}

func TestUserAnonymizeCustodyDigestRetainsExactRecord(t *testing.T) {
	record := originalReauthenticationFixture(t)
	custody := emailPrimaryCustody{record: record}
	admission := UserAnonymizePrimaryAdmission{primary: EmailPrimaryAdmission{custody: func() emailPrimaryCustody { return custody }}}
	digest, err := admission.CustodyDigest()
	if err != nil || digest == ([32]byte{}) {
		t.Fatal("retained signed-record custody did not return a digest", err)
	}
	encoded, err := encodeReauthenticationRecord(record)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(encoded)
	framed := append([]byte("identity.user.anonymize.password-custody.v1\x00"), encoded...)
	defer clear(framed)
	want := sha256.Sum256(framed)
	if digest != want {
		t.Fatal("custody digest did not bind the exact encoded signed record")
	}
	custody.request.Caller.Request.Environment.Time = record.Proof.Proof.IssuedAt.Add(time.Second)
	repeated, err := admission.CustodyDigest()
	if err != nil || repeated != digest {
		t.Fatal("observation time changed the retained signed-record digest", err)
	}

	for name, change := range map[string]func(*auth.SignedReauthenticationRecord){
		"proof ID":           func(r *auth.SignedReauthenticationRecord) { r.Proof.Proof.ID = "bbbbbbbbbbbbbbbbbbbbbb" },
		"proof version":      func(r *auth.SignedReauthenticationRecord) { r.ProofVersion-- },
		"credential ID":      func(r *auth.SignedReauthenticationRecord) { r.CredentialID = "other-password" },
		"credential version": func(r *auth.SignedReauthenticationRecord) { r.CredentialVersion-- },
		"session ID":         func(r *auth.SignedReauthenticationRecord) { r.Proof.SessionID = "other-source-session" },
		"session version":    func(r *auth.SignedReauthenticationRecord) { r.Proof.SessionVersion-- },
		"typed audience":     func(r *auth.SignedReauthenticationRecord) { r.Proof.Proof.Audience = "other-intent" },
		"original expiry": func(r *auth.SignedReauthenticationRecord) {
			r.Proof.Proof.ExpiresAt = r.Proof.Proof.ExpiresAt.Add(time.Second)
		},
	} {
		t.Run(name, func(t *testing.T) {
			custody.record = record
			change(&custody.record)
			frame, err := custody.record.SigningBytes()
			if err != nil {
				t.Fatal(err)
			}
			custody.record.Signature = ed25519.Sign(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{17}, ed25519.SeedSize)), frame)
			changed, err := admission.CustodyDigest()
			if err != nil || changed == ([32]byte{}) || changed == digest {
				t.Fatal("different signed-record custody reused its correlation digest", err)
			}
		})
	}
}
