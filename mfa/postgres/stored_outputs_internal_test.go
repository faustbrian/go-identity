package mfapostgres

import (
	"encoding/json"
	"fmt"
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

// TestStoredFactorUpdateOutputKeepsEveryValue pins that a fully populated
// factor update output, replacement included, survives the sealed round
// trip unchanged, so a field the copy statements drop fails here.
func TestStoredFactorUpdateOutputKeepsEveryValue(t *testing.T) {
	t.Parallel()
	var want factorUpdateOutput
	fillExported(reflect.ValueOf(&want).Elem(), 1)
	if want.Replacement == nil || want.Risk.KeyVersion == 0 {
		t.Fatal("fixture left the replacement or risk empty")
	}
	plain, err := encodeFactorUpdateOutput(want)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	var got factorUpdateOutput
	if err := decodeFactorUpdateOutput(plain, &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("round trip changed the output:\ngot  %#v\nwant %#v", storedFactorUpdateOutput{Schema: got.Schema, Generation: got.Generation, Risk: got.Risk}, storedFactorUpdateOutput{Schema: want.Schema, Generation: want.Generation, Risk: want.Risk})
	}
}

// fillExported sets every exported field reachable from v to a non-zero
// value, allocating pointers and giving each slice and map one element.
func fillExported(v reflect.Value, seed int) {
	switch v.Kind() {
	case reflect.Struct:
		for i := range v.NumField() {
			if v.Type().Field(i).IsExported() {
				fillExported(v.Field(i), seed+i+1)
			}
		}
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		fillExported(v.Elem(), seed)
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		fillExported(v.Index(0), seed)
	case reflect.Array:
		for i := range v.Len() {
			fillExported(v.Index(i), seed+i)
		}
	case reflect.Map:
		v.Set(reflect.MakeMap(v.Type()))
		key, value := reflect.New(v.Type().Key()).Elem(), reflect.New(v.Type().Elem()).Elem()
		fillExported(key, seed)
		fillExported(value, seed)
		v.SetMapIndex(key, value)
	case reflect.String:
		v.SetString(fmt.Sprintf("v%d", seed))
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		v.SetInt(int64(seed%100 + 1))
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		v.SetUint(uint64(seed%100 + 1))
	case reflect.Float32, reflect.Float64:
		v.SetFloat(float64(seed%100 + 1))
	case reflect.Complex64, reflect.Complex128:
		v.SetComplex(complex(float64(seed%100+1), 0))
	case reflect.Invalid, reflect.Chan, reflect.Func, reflect.Interface, reflect.UnsafePointer:
		// JSON writes none of these as data, so they stay zero.
	}
}
