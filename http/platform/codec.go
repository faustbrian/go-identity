package platformhttp

import (
	"encoding/json"
	"math"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	authorization "github.com/faustbrian/go-authorization/v5"
	identityhttp "github.com/faustbrian/go-identity/http"
)

// statementWire is the closed JSON statement body. resource_id is optional
// and empty for a type-level statement.
type statementWire struct {
	ResourceType string          `json:"resource_type"`
	ResourceID   string          `json:"resource_id,omitempty"`
	Action       string          `json:"action"`
	Conditions   []conditionWire `json:"conditions"`
}

type conditionWire struct {
	Attribute string    `json:"attribute"`
	Operator  string    `json:"operator"`
	Value     valueWire `json:"value"`
}

// valueWire is a closed typed value. Integers and floats travel as decimal
// strings in number, times as RFC 3339 in string, addresses in string. Every
// spelling must be canonical, so one value has exactly one wire form and a
// same-key retry with another spelling is a different request.
type valueWire struct {
	Kind   string `json:"kind"`
	String string `json:"string,omitempty"`
	Bool   bool   `json:"bool,omitempty"`
	Number string `json:"number,omitempty"`
	// Set is present only for a string_set, where an empty set is [].
	Set *[]string `json:"set,omitempty"`
}

//glippy:ignore missing-enum-map-key -- ConditionOperatorUnspecified is invalid in every statement and has no wire name.
var operatorNames = map[authorization.ConditionOperator]string{
	authorization.ConditionOperatorEqual:    "equal",
	authorization.ConditionOperatorNotEqual: "not_equal",
	authorization.ConditionOperatorContains: "contains",
	authorization.ConditionOperatorLess:     "less",
	authorization.ConditionOperatorGreater:  "greater",
}

func operatorByName(name string) (authorization.ConditionOperator, bool) {
	for op, n := range operatorNames {
		if n == name {
			return op, true
		}
	}
	return 0, false
}

func encodeValue(v authorization.Value) (valueWire, bool) {
	switch v.Kind() {
	case authorization.ValueMissing:
		// A statement condition never compares with a missing operand.
		return valueWire{}, false
	case authorization.ValueNull:
		return valueWire{Kind: "null"}, true
	case authorization.ValueString:
		s, _ := v.String()
		return valueWire{Kind: "string", String: s}, true
	case authorization.ValueBool:
		b, _ := v.Bool()
		return valueWire{Kind: "bool", Bool: b}, true
	case authorization.ValueInt:
		i, _ := v.Int()
		return valueWire{Kind: "int", Number: strconv.FormatInt(i, 10)}, true
	case authorization.ValueFloat:
		f, _ := v.Float()
		return valueWire{Kind: "float", Number: canonicalNumber(f)}, true
	case authorization.ValueTime:
		t, _ := v.Time()
		return valueWire{Kind: "time", String: t.UTC().Format(time.RFC3339Nano)}, true
	case authorization.ValueIP:
		a, _ := v.IP()
		return valueWire{Kind: "ip", String: a.String()}, true
	case authorization.ValueStringSet:
		set, _ := v.StringSet()
		members := append([]string{}, set...)
		return valueWire{Kind: "string_set", Set: &members}, true
	}
	return valueWire{}, false
}

func decodeValue(w valueWire) (authorization.Value, bool) {
	scalar := w.Set == nil && !w.Bool
	switch w.Kind {
	case "null":
		return authorization.NullValue(), scalar && w.String == "" && w.Number == ""
	case "string":
		return authorization.StringValue(w.String), scalar && w.Number == "" && utf8.ValidString(w.String)
	case "bool":
		return authorization.BoolValue(w.Bool), w.Set == nil && w.String == "" && w.Number == ""
	case "int":
		i, err := strconv.ParseInt(w.Number, 10, 64)
		return authorization.IntValue(i), err == nil && scalar && w.String == "" && strconv.FormatInt(i, 10) == w.Number
	case "float":
		f, err := strconv.ParseFloat(w.Number, 64)
		if err != nil || math.IsInf(f, 0) || math.IsNaN(f) || f == 0 && math.Signbit(f) || canonicalNumber(f) != w.Number || !scalar || w.String != "" {
			return authorization.Value{}, false
		}
		v, err := authorization.FloatValue(f)
		return v, err == nil
	case "time":
		t, err := time.Parse(time.RFC3339Nano, w.String)
		return authorization.TimeValue(t), err == nil && t.UTC().Format(time.RFC3339Nano) == w.String && scalar && w.Number == ""
	case "ip":
		a, err := netip.ParseAddr(w.String)
		return authorization.IPValue(a), err == nil && scalar && w.Number == "" && a.String() == w.String
	case "string_set":
		if w.Set == nil || w.Bool || w.String != "" || w.Number != "" {
			return authorization.Value{}, false
		}
		members := *w.Set
		for i, member := range members {
			// Sorted and duplicate-free: the one canonical spelling of a set.
			if !utf8.ValidString(member) || i > 0 && members[i-1] >= member {
				return authorization.Value{}, false
			}
		}
		return authorization.StringSetValue(slices.Clone(members)), true
	}
	return authorization.Value{}, false
}

// decodeStatement maps the closed wire body to a statement without an ID.
func decodeStatement(raw json.RawMessage) (authorization.PermissionStatement, error) {
	var w statementWire
	if err := strictJSON(raw, &w); err != nil || w.Conditions == nil || len(w.Conditions) > 64 {
		return authorization.PermissionStatement{}, identityhttp.ErrInvalidInput
	}
	s := authorization.PermissionStatement{ResourceType: authorization.ResourceType(w.ResourceType), ResourceID: authorization.ResourceID(w.ResourceID), Action: authorization.Action(w.Action)}
	for _, c := range w.Conditions {
		op, ok := operatorByName(c.Operator)
		value, valid := decodeValue(c.Value)
		if !ok || !valid {
			return authorization.PermissionStatement{}, identityhttp.ErrInvalidInput
		}
		s.Conditions = append(s.Conditions, authorization.Condition{Attribute: authorization.AttributeName(c.Attribute), Operator: op, Value: value})
	}
	return s, nil
}

func encodeStatement(s authorization.PermissionStatement) statementWire {
	out := statementWire{ResourceType: string(s.ResourceType), ResourceID: string(s.ResourceID), Action: string(s.Action), Conditions: []conditionWire{}}
	for _, c := range s.Conditions {
		value, _ := encodeValue(c.Value)
		out.Conditions = append(out.Conditions, conditionWire{Attribute: string(c.Attribute), Operator: operatorNames[c.Operator], Value: value})
	}
	return out
}

// strictJSON decodes exactly one value with no unknown fields.
func strictJSON(raw json.RawMessage, dst any) error {
	decoder := json.NewDecoder(bytesReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil {
		return err
	}
	if decoder.More() {
		return identityhttp.ErrInvalidInput
	}
	return nil
}

// canonicalNumber is the ECMAScript Number-to-String form RFC 8785 (JCS)
// uses: the shortest round-tripping digits, in plain decimal for magnitudes
// from 1e-6 up to but excluding 1e21, otherwise in exponent form with an
// explicit sign and no leading exponent zeros (1e+21, 1.5e-7). The caller
// refuses negative zero, which ECMAScript would print as 0.
func canonicalNumber(f float64) string {
	if f == 0 {
		return "0"
	}
	if abs := math.Abs(f); abs >= 1e-6 && abs < 1e21 {
		return strconv.FormatFloat(f, 'f', -1, 64)
	}
	s := strconv.FormatFloat(f, 'e', -1, 64)
	mantissa, exponent, _ := strings.Cut(s, "e")
	sign, digits := exponent[:1], strings.TrimLeft(exponent[1:], "0")
	return mantissa + "e" + sign + digits
}
