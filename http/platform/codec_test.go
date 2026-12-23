package platformhttp

import (
	"encoding/json"
	"math"
	"testing"

	authorization "github.com/faustbrian/go-authorization/v5"
)

func TestOnlyStringSetsCarryASet(t *testing.T) {
	for want, value := range map[string]authorization.Value{
		`{"kind":"string","string":"x"}`:        authorization.StringValue("x"),
		`{"kind":"null"}`:                       authorization.NullValue(),
		`{"kind":"string_set","set":[]}`:        authorization.StringSetValue([]string{}),
		`{"kind":"string_set","set":["a","b"]}`: authorization.StringSetValue([]string{"a", "b"}),
	} {
		wire, ok := encodeValue(value)
		got, err := json.Marshal(wire)
		if !ok || err != nil || string(got) != want {
			t.Fatal("value wire", want, string(got))
		}
		var back valueWire
		if json.Unmarshal(got, &back) != nil {
			t.Fatal("unmarshal", want)
		}
		if decoded, ok := decodeValue(back); !ok || !decoded.Equal(value) {
			t.Fatal("round trip", want)
		}
	}
	var scalarWithSet valueWire
	_ = json.Unmarshal([]byte(`{"kind":"string","string":"x","set":[]}`), &scalarWithSet)
	if _, ok := decodeValue(scalarWithSet); ok {
		t.Fatal("set on a scalar admitted")
	}
}

func TestCanonicalNumberMatchesECMAScript(t *testing.T) {
	for f, want := range map[float64]string{
		0: "0", 1.5: "1.5", 100: "100", 1e-6: "0.000001", 1e-7: "1e-7", 1.5e-7: "1.5e-7",
		1e21: "1e+21", 1e20: "100000000000000000000", 123456789012345680000: "123456789012345680000",
		-2.5: "-2.5", math.MaxFloat64: "1.7976931348623157e+308", 5e-324: "5e-324",
	} {
		if got := canonicalNumber(f); got != want {
			t.Fatal("canonical number", f, got, want)
		}
	}
}
