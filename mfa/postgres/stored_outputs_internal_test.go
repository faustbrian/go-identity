package mfapostgres

import (
	"encoding/json"
	"reflect"
	"testing"
)

// TestStoredOutputsEncode pins that each sealed preparation output still
// encodes for its envelope, although the output type refuses implicit
// JSON, and decodes back through its canonical decoder.
func TestStoredOutputsEncode(t *testing.T) {
	t.Parallel()
	enrollment := totpEnrollmentOutput{Schema: 1, Generation: 2, Envelope: []byte("sealed"), Codes: [][]byte{[]byte("code")}}
	for name, tc := range map[string]struct {
		encode func() ([]byte, error)
		decode func([]byte) (any, error)
		want   string
	}{
		"totp enrollment": {
			func() ([]byte, error) { return encodeTOTPEnrollmentOutput(enrollment) },
			func(b []byte) (any, error) {
				var o totpEnrollmentOutput
				err := decodeTOTPEnrollmentOutput(b, &o)
				return o.Generation, err
			},
			"2",
		},
		"factor update with replacement": {
			func() ([]byte, error) {
				return encodeFactorUpdateOutput(factorUpdateOutput{Schema: 1, Generation: 3, Replacement: &enrollment})
			},
			func(b []byte) (any, error) {
				var o factorUpdateOutput
				err := decodeFactorUpdateOutput(b, &o)
				if err != nil || o.Replacement == nil {
					return nil, err
				}
				return o.Replacement.Generation, err
			},
			"2",
		},
		"recovery regeneration": {
			func() ([]byte, error) {
				return encodeRecoveryRegenerationOutput(recoveryRegenerationOutput{Schema: 1, Generation: 4})
			},
			func(b []byte) (any, error) {
				var o recoveryRegenerationOutput
				err := decodeRecoveryRegenerationOutput(b, &o)
				return o.Generation, err
			},
			"4",
		},
		"totp uri": {
			func() ([]byte, error) {
				return encodeTOTPURIOutput(totpURIOutput{Schema: 1, Generation: 5, URI: "otpauth://x"})
			},
			func(b []byte) (any, error) {
				var o totpURIOutput
				err := decodeTOTPURIOutput(b, &o)
				return o.Generation, err
			},
			"5",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			plain, err := tc.encode()
			if err != nil {
				t.Fatalf("encode: %v", err)
			}
			got, err := tc.decode(plain)
			if err != nil {
				t.Fatalf("decode: %v", err)
			}
			if b, _ := json.Marshal(got); string(b) != tc.want {
				t.Fatalf("decoded generation %s, want %s", b, tc.want)
			}
		})
	}
}

// TestStoredFactorUpdateOutputMirrorsItsOutput pins that the stored mirror
// keeps every field of factorUpdateOutput with the same name and tag, so a
// field added to one cannot silently drop out of the sealed output.
func TestStoredFactorUpdateOutputMirrorsItsOutput(t *testing.T) {
	t.Parallel()
	output, stored := reflect.TypeFor[factorUpdateOutput](), reflect.TypeFor[storedFactorUpdateOutput]()
	if output.NumField() != stored.NumField() {
		t.Fatalf("fields = %d, stored %d", output.NumField(), stored.NumField())
	}
	for i := range output.NumField() {
		if o, s := output.Field(i), stored.Field(i); o.Name != s.Name || o.Tag != s.Tag {
			t.Errorf("field %d = %s %q, stored %s %q", i, o.Name, o.Tag, s.Name, s.Tag)
		}
	}
}
