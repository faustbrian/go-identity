package passwordpostgres

import (
	"bytes"
	"testing"
)

// TestStoredPhoneEnrollmentOutputEncodes pins that the sealed phone
// enrollment output still encodes for its envelope, although the type
// refuses implicit JSON.
func TestStoredPhoneEnrollmentOutputEncodes(t *testing.T) {
	t.Parallel()
	plain, err := encodePhoneEnrollmentOutput(phoneEnrollmentOutput{Schema: 1, OTP: []byte("otp")})
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	var got phoneEnrollmentOutput
	if err := decodePhoneEnrollmentOutput(plain, &got); err != nil || got.Schema != 1 || !bytes.Equal(got.OTP, []byte("otp")) {
		t.Fatalf("decode = %d %q, %v", got.Schema, got.OTP, err)
	}
}
