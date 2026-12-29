package reference

import (
	"bytes"
	"testing"
)

// TestStoredPasswordOTPSendOutputEncodes pins that the sealed password OTP
// send output still encodes for its envelope, although the type refuses
// implicit JSON.
func TestStoredPasswordOTPSendOutputEncodes(t *testing.T) {
	t.Parallel()
	plain, err := encodePasswordOTPSendOutput(passwordOTPSendOutput{Schema: 1, Generation: 2, OTP: []byte("otp")})
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	var got passwordOTPSendOutput
	if err := decodePasswordOTPSendOutput(plain, &got); err != nil || got.Generation != 2 || !bytes.Equal(got.OTP, []byte("otp")) {
		t.Fatalf("decode = %d %q, %v", got.Generation, got.OTP, err)
	}
}
