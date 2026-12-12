package mfa_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/session"
)

func TestTrustedDeviceCredentialRetainsSingleDeliveryAndOriginalExpiry(t *testing.T) {
	token, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	expiry := time.Date(2026, 12, 31, 12, 0, 0, 123000, time.UTC)
	credential, err := mfa.NewTrustedDeviceCredential(token, expiry)
	if err != nil || credential == (mfa.TrustedDeviceCredential{}) {
		t.Fatal("original custody unavailable", err)
	}
	alias := credential
	first, deadline, err := credential.Bindings()
	if err != nil || first != token || !deadline.Equal(expiry) {
		t.Fatal("credential or its original deadline changed", err)
	}
	second, _, err := alias.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	wire, err := first.Reveal()
	if err != nil || wire == "" {
		t.Fatal("original credential could not be delivered", err)
	}
	if _, err = second.Reveal(); !errors.Is(err, session.ErrTokenAlreadyRevealed) {
		t.Fatal("a result copy regained delivery permission", err)
	}
	if strings.Contains(fmt.Sprintf("%#v", struct{ device mfa.TrustedDeviceCredential }{credential}), wire) {
		t.Fatal("nested diagnostics showed the credential")
	}
	if _, err = json.Marshal(credential); !errors.Is(err, session.ErrSecretSerialization) {
		t.Fatal("credential accepted automatic JSON serialization", err)
	}
	field, ok := reflect.TypeFor[mfa.TotpVerifyResult]().FieldByName("TrustedDevice")
	if !ok || field.Tag.Get("json") != "-" {
		t.Fatal("the login result must never serialize the transport credential")
	}
}

func TestTrustedDeviceCredentialRejectsMissingCustody(t *testing.T) {
	if token, expiry, err := (mfa.TrustedDeviceCredential{}).Bindings(); err == nil || token != (session.Token{}) || !expiry.IsZero() {
		t.Fatal("zero delivery returned custody", err)
	}
	if value, err := mfa.NewTrustedDeviceCredential(session.Token{}, time.Now()); !errors.Is(err, identity.InvalidInputError{Field: "trusted_device_credential"}) || value != (mfa.TrustedDeviceCredential{}) {
		t.Fatal("constructor accepted absent credential", err)
	}
	token, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	if value, err := mfa.NewTrustedDeviceCredential(token, time.Time{}); err == nil || value != (mfa.TrustedDeviceCredential{}) {
		t.Fatal("constructor returned custody without authoritative expiry", err)
	}
}
