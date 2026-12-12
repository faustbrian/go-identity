package session

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestTrustedDeviceLookupBindsDedicatedCredential(t *testing.T) {
	material := bytes.Repeat([]byte{0x41}, 32)
	key, err := NewTrustedDeviceLookupKey(3, material)
	if err != nil {
		t.Fatal(err)
	}
	sessionKey, err := NewDigestKey(3, material)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	scope := TrustedDeviceLookupScope{Deployment: "reference-primary", TenantID: "tenant-a", UserID: "user-a"}
	digest, err := credential.DigestForTrustedDevice(key, scope)
	version, sum := digest.Bindings()
	if err != nil || version != 3 || sum == ([32]byte{}) {
		t.Fatal("dedicated lookup did not produce bounded digest", err)
	}
	ordinary, err := credential.Digest(sessionKey, string(scope.TenantID))
	if err != nil || ordinary.Sum == sum {
		t.Fatal("trusted-device lookup aliased ordinary session lookup", err)
	}
	for _, other := range []TrustedDeviceLookupScope{
		{Deployment: "reference-secondary", TenantID: scope.TenantID, UserID: scope.UserID},
		{Deployment: scope.Deployment, TenantID: "tenant-b", UserID: scope.UserID},
		{Deployment: scope.Deployment, TenantID: scope.TenantID, UserID: "user-b"},
	} {
		got, err := credential.DigestForTrustedDevice(key, other)
		_, otherSum := got.Bindings()
		if err != nil || otherSum == sum {
			t.Fatal("lookup was not bound to exact deployment and account scope", err)
		}
	}
	rotated, err := NewTrustedDeviceLookupKey(4, material)
	if err != nil {
		t.Fatal(err)
	}
	got, err := credential.DigestForTrustedDevice(rotated, scope)
	rotatedVersion, rotatedSum := got.Bindings()
	if err != nil || rotatedVersion != 4 || rotatedSum == sum {
		t.Fatal("key version did not separate the lookup", err)
	}
	copyCredential := credential
	wire, err := credential.Reveal()
	if err != nil || len(wire) != base64.RawURLEncoding.EncodedLen(32) {
		t.Fatal("credential unavailable for its original delivery", err)
	}
	if _, err := copyCredential.Reveal(); !errors.Is(err, ErrTokenAlreadyRevealed) {
		t.Fatal("copy gained a subsequent delivery permission", err)
	}
	parsed, err := ParseToken(wire)
	if err != nil {
		t.Fatal("read back delivered credential", err)
	}
	material[0] = 0
	got, err = parsed.DigestForTrustedDevice(key, scope)
	parsedVersion, parsedSum := got.Bindings()
	if err != nil || parsedVersion != version || parsedSum != sum {
		t.Fatal("caller key mutation changed lookup identity", err)
	}
	if _, err := NewTrustedDeviceLookupKey(1, make([]byte, 32)); !errors.Is(err, ErrInvalidDigest) {
		t.Fatal("accepted an all-zero dedicated key", err)
	}
	long, err := NewToken(33)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := long.DigestForTrustedDevice(key, scope); got != (TrustedDeviceLookupDigest{}) || !errors.Is(err, ErrInvalidToken) {
		t.Fatal("accepted a credential outside the fixed trusted-device length", err)
	}
	if got, err := parsed.DigestForTrustedDevice(key, TrustedDeviceLookupScope{Deployment: scope.Deployment, TenantID: scope.TenantID}); got != (TrustedDeviceLookupDigest{}) || !errors.Is(err, ErrInvalidDigest) {
		t.Fatal("trusted-device lookup accepted absent subject", err)
	}
	for _, value := range []any{key, digest} {
		if text := fmt.Sprintf("%#v", value); !strings.Contains(text, "REDACTED") {
			t.Fatal("trusted-device lookup material is printable")
		}
		if _, err := json.Marshal(value); !errors.Is(err, ErrSecretSerialization) {
			t.Fatal("trusted-device lookup material is serializable", err)
		}
	}
}

func TestTrustedDeviceLookupDigestRedactsInsideBorrowedState(t *testing.T) {
	key, err := NewTrustedDeviceLookupKey(1, bytes.Repeat([]byte{0x42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	credential, err := NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	scope := TrustedDeviceLookupScope{Deployment: "reference", TenantID: "tenant", UserID: "user"}
	digest, err := credential.DigestForTrustedDevice(key, scope)
	if err != nil {
		t.Fatal(err)
	}
	borrowed := struct{ digest TrustedDeviceLookupDigest }{digest}
	_, sum := digest.Bindings()
	for _, verb := range []string{"%v", "%+v", "%#v"} {
		if strings.Contains(fmt.Sprintf(verb, borrowed), fmt.Sprintf("%v", sum)) {
			t.Fatal("stable lookup bytes escaped formatting through an enclosing unexported field")
		}
	}
}
