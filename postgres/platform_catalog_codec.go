package postgres

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"io"
	"math"
	"net/netip"
	"slices"
	"strconv"
	"time"
	"unicode/utf8"

	authorization "github.com/faustbrian/go-authorization/v5"
	identity "github.com/faustbrian/go-identity"
)

// platformStatementBody is the closed canonical storage form of a permission
// statement. Field order is fixed, there are no maps, and integers and float
// bits are decimal strings, so json.Marshal of a validated value is canonical.
type platformStatementBody struct {
	PermissionID string                       `json:"permission_id"`
	ResourceType string                       `json:"resource_type"`
	ResourceID   string                       `json:"resource_id"`
	Action       string                       `json:"action"`
	Conditions   []platformStatementCondition `json:"conditions"`
}

type platformStatementCondition struct {
	Attribute string                 `json:"attribute"`
	Operator  uint8                  `json:"operator"`
	Value     platformStatementValue `json:"value"`
}

type platformStatementValue struct {
	Kind   uint8    `json:"kind"`
	String string   `json:"string,omitempty"`
	Bool   bool     `json:"bool,omitempty"`
	Number string   `json:"number,omitempty"`
	Set    []string `json:"set,omitempty"`
}

// encodePlatformStatement returns the canonical body of a valid statement.
func encodePlatformStatement(s authorization.PermissionStatement) ([]byte, error) {
	if s.Validate() != nil || !utf8.ValidString(string(s.PermissionID)) || !utf8.ValidString(string(s.ResourceType)) || !utf8.ValidString(string(s.ResourceID)) || !utf8.ValidString(string(s.Action)) {
		return nil, identity.InvalidInputError{Field: "permission_statement"}
	}
	body := platformStatementBody{PermissionID: string(s.PermissionID), ResourceType: string(s.ResourceType), ResourceID: string(s.ResourceID), Action: string(s.Action), Conditions: make([]platformStatementCondition, 0, len(s.Conditions))}
	for _, c := range s.Conditions {
		if !utf8.ValidString(string(c.Attribute)) {
			return nil, identity.InvalidInputError{Field: "permission_statement"}
		}
		v, err := encodePlatformValue(c.Value)
		if err != nil {
			return nil, err
		}
		body.Conditions = append(body.Conditions, platformStatementCondition{Attribute: string(c.Attribute), Operator: uint8(c.Operator), Value: v})
	}
	return json.Marshal(body)
}

func encodePlatformValue(v authorization.Value) (platformStatementValue, error) {
	out := platformStatementValue{Kind: uint8(v.Kind())}
	switch v.Kind() {
	case authorization.ValueNull:
	case authorization.ValueString:
		out.String, _ = v.String()
		if !utf8.ValidString(out.String) {
			return platformStatementValue{}, identity.InvalidInputError{Field: "permission_statement"}
		}
	case authorization.ValueBool:
		out.Bool, _ = v.Bool()
	case authorization.ValueInt:
		n, _ := v.Int()
		out.Number = strconv.FormatInt(n, 10)
	case authorization.ValueFloat:
		f, _ := v.Float()
		if f == 0 {
			f = 0 // one canonical zero: -0 and +0 compare equal
		}
		out.Number = strconv.FormatUint(math.Float64bits(f), 10)
	case authorization.ValueTime:
		t, _ := v.Time()
		if t.UTC().Year() < 0 || t.UTC().Year() > 9999 {
			return platformStatementValue{}, identity.InvalidInputError{Field: "permission_statement"}
		}
		out.String = t.UTC().Format(time.RFC3339Nano)
	case authorization.ValueIP:
		ip, _ := v.IP()
		out.String = ip.String()
	case authorization.ValueStringSet:
		out.Set, _ = v.StringSet()
		for _, member := range out.Set {
			if !utf8.ValidString(member) {
				return platformStatementValue{}, identity.InvalidInputError{Field: "permission_statement"}
			}
		}
	case authorization.ValueMissing:
		return platformStatementValue{}, identity.InvalidInputError{Field: "permission_statement"}
	default:
		return platformStatementValue{}, identity.InvalidInputError{Field: "permission_statement"}
	}
	return out, nil
}

// decodePlatformStatement strictly decodes a canonical body and rejects any
// input that does not re-encode to the same bytes.
func decodePlatformStatement(wire []byte) (authorization.PermissionStatement, error) {
	invalid := identity.UnavailableError{}
	d := json.NewDecoder(bytes.NewReader(wire))
	d.DisallowUnknownFields()
	var body platformStatementBody
	if d.Decode(&body) != nil || d.Decode(new(any)) != io.EOF {
		return authorization.PermissionStatement{}, invalid
	}
	s := authorization.PermissionStatement{PermissionID: authorization.PermissionID(body.PermissionID), ResourceType: authorization.ResourceType(body.ResourceType), ResourceID: authorization.ResourceID(body.ResourceID), Action: authorization.Action(body.Action)}
	for _, c := range body.Conditions {
		v, err := decodePlatformValue(c.Value)
		if err != nil {
			return authorization.PermissionStatement{}, invalid
		}
		s.Conditions = append(s.Conditions, authorization.Condition{Attribute: authorization.AttributeName(c.Attribute), Operator: authorization.ConditionOperator(c.Operator), Value: v})
	}
	again, err := encodePlatformStatement(s)
	if err != nil || !bytes.Equal(again, wire) {
		return authorization.PermissionStatement{}, invalid
	}
	return s, nil
}

func decodePlatformValue(v platformStatementValue) (authorization.Value, error) {
	invalid := identity.UnavailableError{}
	switch authorization.ValueKind(v.Kind) {
	case authorization.ValueNull:
		return authorization.NullValue(), nil
	case authorization.ValueString:
		return authorization.StringValue(v.String), nil
	case authorization.ValueBool:
		return authorization.BoolValue(v.Bool), nil
	case authorization.ValueInt:
		n, err := strconv.ParseInt(v.Number, 10, 64)
		if err != nil {
			return authorization.Value{}, invalid
		}
		return authorization.IntValue(n), nil
	case authorization.ValueFloat:
		bits, err := strconv.ParseUint(v.Number, 10, 64)
		if err != nil {
			return authorization.Value{}, invalid
		}
		f, err := authorization.FloatValue(math.Float64frombits(bits))
		if err != nil {
			return authorization.Value{}, invalid
		}
		return f, nil
	case authorization.ValueTime:
		t, err := time.Parse(time.RFC3339Nano, v.String)
		if err != nil {
			return authorization.Value{}, invalid
		}
		return authorization.TimeValue(t), nil
	case authorization.ValueIP:
		ip, err := netip.ParseAddr(v.String)
		if err != nil {
			return authorization.Value{}, invalid
		}
		return authorization.IPValue(ip), nil
	case authorization.ValueStringSet:
		return authorization.StringSetValue(v.Set), nil
	case authorization.ValueMissing:
		return authorization.Value{}, invalid
	}
	return authorization.Value{}, invalid
}

// platformCatalogStatement and platformCatalogRole are the digest inputs: the
// current, non-deleted catalog at one policy version, retiring flag included.
type platformCatalogStatement struct {
	ID       authorization.StatementID
	Version  uint64
	Body     []byte
	Retiring bool
}

type platformCatalogRole struct {
	ID         authorization.RoleID
	Version    uint64
	Name       string
	Statements []authorization.StatementID
	Retiring   bool
}

const platformCatalogDigestDomain = "identity.platform-catalog.digest.v1"

// platformCatalogDigest hashes a closed, length-prefixed encoding of the whole
// catalog at one policy version. Statements and roles are sorted by ID; each
// role's statement IDs must already be sorted and duplicate-free.
func platformCatalogDigest(global string, version uint64, statements []platformCatalogStatement, roles []platformCatalogRole) ([32]byte, error) {
	if global == "" || version == 0 {
		return [32]byte{}, identity.InvalidInputError{Field: "platform_catalog"}
	}
	statements = slices.Clone(statements)
	roles = slices.Clone(roles)
	slices.SortFunc(statements, func(a, b platformCatalogStatement) int { return compareStrings(string(a.ID), string(b.ID)) })
	slices.SortFunc(roles, func(a, b platformCatalogRole) int { return compareStrings(string(a.ID), string(b.ID)) })
	var w bytes.Buffer
	field := func(b []byte) {
		w.Write(binary.BigEndian.AppendUint64(nil, uint64(len(b))))
		w.Write(b)
	}
	number := func(n uint64) { w.Write(binary.BigEndian.AppendUint64(nil, n)) }
	flag := func(b bool) {
		if b {
			w.WriteByte(1)
		} else {
			w.WriteByte(0)
		}
	}
	field([]byte(platformCatalogDigestDomain))
	field([]byte(global))
	number(version)
	number(uint64(len(statements)))
	for i, s := range statements {
		if s.Version == 0 || (i > 0 && statements[i-1].ID == s.ID) {
			return [32]byte{}, identity.InvalidInputError{Field: "platform_catalog"}
		}
		field([]byte(s.ID))
		number(s.Version)
		field(s.Body)
		flag(s.Retiring)
	}
	number(uint64(len(roles)))
	for i, r := range roles {
		if r.Version == 0 || (i > 0 && roles[i-1].ID == r.ID) || !slices.IsSorted(r.Statements) || len(slices.Compact(slices.Clone(r.Statements))) != len(r.Statements) {
			return [32]byte{}, identity.InvalidInputError{Field: "platform_catalog"}
		}
		field([]byte(r.ID))
		number(r.Version)
		field([]byte(r.Name))
		number(uint64(len(r.Statements)))
		for _, id := range r.Statements {
			field([]byte(id))
		}
		flag(r.Retiring)
	}
	return sha256.Sum256(w.Bytes()), nil
}

func compareStrings(a, b string) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}
