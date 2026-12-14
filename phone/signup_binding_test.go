package phone_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	phone "github.com/faustbrian/go-identity/phone"
)

func TestPhoneSignupBindingRetainsCanonicalTargetAndPurpose(t *testing.T) {
	policy, err := phone.NewNumberPolicy(phone.NumberPolicySpec{Profile: phone.CurrentNumberProfile(), MaximumInputBytes: 64, AllowNational: true, DefaultRegion: "US", PreserveDisplay: true})
	if err != nil {
		t.Fatal(err)
	}
	canonical := func(raw string) phone.Number {
		t.Helper()
		number, err := policy.Canonicalize(context.Background(), raw)
		if err != nil {
			t.Fatal(err)
		}
		return number
	}
	number := canonical("+12025550123")
	key := bytes.Repeat([]byte{7}, 32)
	original, err := phone.SignupIdentifierBinding(number, "tenant-a", key)
	if err != nil || original == ([32]byte{}) {
		t.Fatal("canonical phone cannot bind original signup", err)
	}
	// Independent Ruby pack/OpenSSL HMAC over the documented signup frame.
	if hex.EncodeToString(original[:]) != "2c41c02c8486f39e01dada604917531b00464ca84fdda5c514226300f35fab6c" {
		t.Fatal("original phone/signup binding framing changed")
	}
	same, err := phone.SignupIdentifierBinding(canonical("2025550123"), "tenant-a", key)
	if err != nil || same != original {
		t.Fatal("national display spelling retargeted canonical signup identifier")
	}
	record, err := number.Record()
	if err != nil {
		t.Fatal(err)
	}
	record.Display = ""
	restored, err := policy.Restore(context.Background(), record)
	if err != nil {
		t.Fatal(err)
	}
	same, err = phone.SignupIdentifierBinding(restored, "tenant-a", key)
	if err != nil || same != original {
		t.Fatal("omitted display retargeted original signup identifier")
	}

	for _, changed := range []struct {
		name   string
		number phone.Number
		tenant identity.TenantID
		key    []byte
	}{
		{"number", canonical("+12025550124"), "tenant-a", key},
		{"tenant", number, "tenant-b", key},
		{"tenant case", number, "Tenant-a", key},
		{"key", number, "tenant-a", bytes.Repeat([]byte{8}, 32)},
	} {
		t.Run(changed.name, func(t *testing.T) {
			other, err := phone.SignupIdentifierBinding(changed.number, changed.tenant, changed.key)
			if err != nil || other == original {
				t.Fatal("changed input reused original signup commitment")
			}
		})
	}
	for _, purpose := range []struct {
		name string
		bind func(phone.Number, identity.TenantID, []byte) ([32]byte, error)
	}{
		{"password signin", phone.PasswordSigninIdentifierBinding},
		{"OTP signin", phone.OTPSigninIdentifierBinding},
		{"password recovery", phone.PasswordResetIdentifierBinding},
	} {
		t.Run(purpose.name, func(t *testing.T) {
			other, err := purpose.bind(number, "tenant-a", key)
			if err != nil || other == original {
				t.Fatal("another purpose reused original signup commitment")
			}
		})
	}
	if !bytes.Equal(key, bytes.Repeat([]byte{7}, 32)) {
		t.Fatal("derivation mutated caller-owned key")
	}
	if got, err := phone.SignupIdentifierBinding(number, "tenant-a", bytes.Repeat([]byte{7}, 64)); err != nil || got == ([32]byte{}) {
		t.Fatal("maximum supported key length denied", err)
	}
}

func TestPhoneSignupBindingRejectsInvalidInputWithoutDisclosure(t *testing.T) {
	policy, err := phone.NewNumberPolicy(phone.NumberPolicySpec{Profile: phone.CurrentNumberProfile(), MaximumInputBytes: 64})
	if err != nil {
		t.Fatal(err)
	}
	number, err := policy.Canonicalize(context.Background(), "+12025550123")
	if err != nil {
		t.Fatal(err)
	}
	key := bytes.Repeat([]byte("secret-key"), 4)
	for _, invalid := range []struct {
		name   string
		number phone.Number
		tenant identity.TenantID
		key    []byte
	}{
		{"zero number", phone.Number{}, "tenant-a", key},
		{"empty tenant", number, "", key},
		{"control tenant", number, "tenant-secret\n", key},
		{"oversized tenant", number, identity.TenantID(strings.Repeat("t", 129)), key},
		{"nil key", number, "tenant-a", nil},
		{"short key", number, "tenant-a", bytes.Repeat([]byte("s"), 31)},
		{"long key", number, "tenant-a", bytes.Repeat([]byte("s"), 65)},
	} {
		t.Run(invalid.name, func(t *testing.T) {
			got, err := phone.SignupIdentifierBinding(invalid.number, invalid.tenant, invalid.key)
			if !errors.Is(err, phone.ErrSignupBinding) || got != ([32]byte{}) {
				t.Fatal("invalid input did not return zero and stable signup denial")
			}
			if _, ok := errors.AsType[phone.NumberError](err); !ok {
				t.Fatal("signup denial lost its public number error type")
			}
			if fmt.Sprint(err) != "identity.phone.signup_binding_invalid" {
				t.Fatal("signup denial disclosed input or changed its diagnostic")
			}
		})
	}
}

func TestPhoneSignupBindingRejectsMismatchedNormalization(t *testing.T) {
	policy, err := phone.NewNumberPolicy(phone.NumberPolicySpec{Profile: phone.CurrentNumberProfile(), MaximumInputBytes: 64})
	if err != nil {
		t.Fatal(err)
	}
	profile := phone.CurrentNumberProfile()
	for _, changed := range []struct {
		name    string
		profile phone.NumberProfile
	}{
		{"comparison ID", phone.NumberProfile{ID: profile.ID + "-other", Version: profile.Version, MetadataVersion: profile.MetadataVersion}},
		{"comparison version", phone.NumberProfile{ID: profile.ID, Version: profile.Version + 1, MetadataVersion: profile.MetadataVersion}},
		{"metadata revision", phone.NumberProfile{ID: profile.ID, Version: profile.Version, MetadataVersion: "v9.0.41"}},
	} {
		t.Run(changed.name, func(t *testing.T) {
			number, err := policy.Restore(context.Background(), phone.NumberRecord{E164: "+12025550123", Profile: changed.profile})
			if !errors.Is(err, phone.ErrNumberInvalid) {
				t.Fatal("mismatched normalization restored under original policy")
			}
			got, err := phone.SignupIdentifierBinding(number, "tenant-a", bytes.Repeat([]byte{7}, 32))
			if !errors.Is(err, phone.ErrSignupBinding) || got != ([32]byte{}) {
				t.Fatal("mismatched normalization returned usable signup commitment")
			}
		})
	}
}
