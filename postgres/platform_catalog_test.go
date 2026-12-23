package postgres

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math"
	"net/netip"
	"testing"
	"time"

	authorization "github.com/faustbrian/go-authorization/v5"
	identity "github.com/faustbrian/go-identity"
)

// The digest encoding is pinned by an independently built byte string, then
// by golden hex values, so any change to the encoding is a deliberate one.
func TestPlatformCatalogDigestGoldenVector(t *testing.T) {
	var want bytes.Buffer
	field := func(b string) {
		want.Write(binary.BigEndian.AppendUint64(nil, uint64(len(b))))
		want.WriteString(b)
	}
	number := func(n uint64) { want.Write(binary.BigEndian.AppendUint64(nil, n)) }
	field("identity.platform-catalog.digest.v1")
	field("g")
	number(7)
	number(1)
	field("AAAAAAAAAAAAAAAAAAAAAQ")
	number(2)
	field(`{"x":1}`)
	want.WriteByte(1)
	number(1)
	field("r")
	number(3)
	field("R")
	number(0)
	want.WriteByte(0)
	oracle := sha256.Sum256(want.Bytes())
	got, err := platformCatalogDigest("g", 7, []platformCatalogStatement{{ID: "AAAAAAAAAAAAAAAAAAAAAQ", Version: 2, Body: []byte(`{"x":1}`), Retiring: true}}, []platformCatalogRole{{ID: "r", Version: 3, Name: "R"}})
	if err != nil || got != oracle {
		t.Fatal("digest does not match the independent encoding", err)
	}
	if hex.EncodeToString(got[:]) != "9f511acb7d637f78e2d7dae86b076736cf1c8573892272404bb4a8ed808b04d5" {
		t.Fatal("digest golden vector changed")
	}
	statements, role, err := platformBuiltinCatalog()
	if err != nil {
		t.Fatal(err)
	}
	builtin, err := platformCatalogDigest("deployment-a", 1, statements, []platformCatalogRole{role})
	if err != nil || hex.EncodeToString(builtin[:]) != "eb97a92486a73f08443d9edde1873f462264e6ea1ee3a10c1e1c21e214779374" {
		t.Fatal("built-in catalog digest golden vector changed", err)
	}
}

// Order of input does not change the digest; every field that identifies the
// catalog does.
func TestPlatformCatalogDigestIsCanonicalAndSensitive(t *testing.T) {
	a := platformCatalogStatement{ID: "AAAAAAAAAAAAAAAAAAAAAQ", Version: 1, Body: []byte(`{}`)}
	b := platformCatalogStatement{ID: "AAAAAAAAAAAAAAAAAAAAAg", Version: 1, Body: []byte(`{}`)}
	r := platformCatalogRole{ID: "role", Version: 1, Name: "Role", Statements: []authorization.StatementID{"AAAAAAAAAAAAAAAAAAAAAQ", "AAAAAAAAAAAAAAAAAAAAAg"}}
	base, err := platformCatalogDigest("g", 1, []platformCatalogStatement{a, b}, []platformCatalogRole{r})
	if err != nil {
		t.Fatal(err)
	}
	if swapped, _ := platformCatalogDigest("g", 1, []platformCatalogStatement{b, a}, []platformCatalogRole{r}); swapped != base {
		t.Fatal("statement order changed the digest")
	}
	for name, change := range map[string]func() ([32]byte, error){
		"global": func() ([32]byte, error) {
			return platformCatalogDigest("h", 1, []platformCatalogStatement{a, b}, []platformCatalogRole{r})
		},
		"version": func() ([32]byte, error) {
			return platformCatalogDigest("g", 2, []platformCatalogStatement{a, b}, []platformCatalogRole{r})
		},
		"body": func() ([32]byte, error) {
			c := a
			c.Body = []byte(`{"y":1}`)
			return platformCatalogDigest("g", 1, []platformCatalogStatement{c, b}, []platformCatalogRole{r})
		},
		"retiring": func() ([32]byte, error) {
			c := r
			c.Retiring = true
			return platformCatalogDigest("g", 1, []platformCatalogStatement{a, b}, []platformCatalogRole{c})
		},
		"name": func() ([32]byte, error) {
			c := r
			c.Name = "Other"
			return platformCatalogDigest("g", 1, []platformCatalogStatement{a, b}, []platformCatalogRole{c})
		},
		"binding": func() ([32]byte, error) {
			c := r
			c.Statements = c.Statements[:1]
			return platformCatalogDigest("g", 1, []platformCatalogStatement{a, b}, []platformCatalogRole{c})
		},
	} {
		if d, err := change(); err != nil || d == base {
			t.Fatal(name, "did not change the digest", err)
		}
	}
	for name, bad := range map[string]func() error{
		"zero version": func() error { _, err := platformCatalogDigest("g", 0, nil, nil); return err },
		"empty global": func() error { _, err := platformCatalogDigest("", 1, nil, nil); return err },
		"duplicate statement": func() error {
			_, err := platformCatalogDigest("g", 1, []platformCatalogStatement{a, a}, nil)
			return err
		},
		"unsorted binding": func() error {
			c := r
			c.Statements = []authorization.StatementID{"AAAAAAAAAAAAAAAAAAAAAg", "AAAAAAAAAAAAAAAAAAAAAQ"}
			_, err := platformCatalogDigest("g", 1, nil, []platformCatalogRole{c})
			return err
		},
	} {
		if bad() == nil {
			t.Fatal(name, "was accepted")
		}
	}
}

// Every condition value kind survives the canonical round trip, and a body
// that does not re-encode identically is refused.
func TestPlatformStatementCodecRoundTripsEveryValueKind(t *testing.T) {
	float, _ := authorization.FloatValue(1.5)
	conditions := []authorization.Condition{
		{Attribute: "a", Operator: authorization.ConditionOperatorEqual, Value: authorization.NullValue()},
		{Attribute: "b", Operator: authorization.ConditionOperatorEqual, Value: authorization.StringValue("x")},
		{Attribute: "c", Operator: authorization.ConditionOperatorEqual, Value: authorization.BoolValue(true)},
		{Attribute: "d", Operator: authorization.ConditionOperatorEqual, Value: authorization.IntValue(math.MinInt64)},
		{Attribute: "e", Operator: authorization.ConditionOperatorEqual, Value: float},
		{Attribute: "f", Operator: authorization.ConditionOperatorEqual, Value: authorization.TimeValue(time.Date(2026, 12, 23, 1, 2, 3, 4000, time.UTC))},
		{Attribute: "g", Operator: authorization.ConditionOperatorEqual, Value: authorization.IPValue(netip.MustParseAddr("192.0.2.1"))},
		{Attribute: "h", Operator: authorization.ConditionOperatorEqual, Value: authorization.StringSetValue([]string{"p", "q"})},
	}
	s := authorization.PermissionStatement{PermissionID: "AAAAAAAAAAAAAAAAAAAAAQ", ResourceType: "identity.platform", ResourceID: "one", Action: "identity.platform.role.create", Conditions: conditions}
	if s.Validate() != nil {
		t.Fatal("fixture statement invalid")
	}
	wire, err := encodePlatformStatement(s)
	if err != nil {
		t.Fatal(err)
	}
	back, err := decodePlatformStatement(wire)
	if err != nil {
		t.Fatal("canonical body refused", err)
	}
	again, err := encodePlatformStatement(back)
	if err != nil || !bytes.Equal(again, wire) {
		t.Fatal("round trip changed the body", err)
	}
	for _, bad := range [][]byte{
		append(append([]byte{}, wire...), ' '),
		bytes.Replace(wire, []byte(`"permission_id"`), []byte(`"permission_id" `), 1),
		[]byte(`{"permission_id":"AAAAAAAAAAAAAAAAAAAAAQ","resource_type":"identity.platform","resource_id":"","action":"a","conditions":[],"extra":1}`),
	} {
		if _, err := decodePlatformStatement(bad); err == nil {
			t.Fatal("non-canonical body accepted", string(bad))
		}
	}
	if _, err := encodePlatformStatement(authorization.PermissionStatement{}); !errors.As(err, new(identity.InvalidInputError)) {
		t.Fatal("invalid statement encoded", err)
	}
}

// Built-in statements are stable, valid and exactly the administrator's set.
func TestPlatformBuiltinCatalogIsStable(t *testing.T) {
	statements, role, err := platformBuiltinCatalog()
	if err != nil || len(statements) != len(platformBuiltinActions) || role.ID != PlatformAdministratorRoleID || role.Version != 1 {
		t.Fatal("built-in catalog shape", err)
	}
	if platformBuiltinStatementID("identity.platform.role.create") != "fp_Qqv18w6yRdPHOYacqGA" {
		t.Fatal("built-in statement ID derivation changed")
	}
	for _, s := range statements {
		decoded, err := decodePlatformStatement(s.Body)
		if err != nil || (authorization.VersionedPermissionStatement{StatementID: s.ID, Statement: decoded, Version: s.Version}).Validate() != nil {
			t.Fatal("built-in statement invalid", s.ID, err)
		}
	}
	if (authorization.Role{RoleID: role.ID, Name: role.Name, StatementIDs: role.Statements, Version: role.Version}).Validate() != nil || len(role.Statements) != len(statements) {
		t.Fatal("built-in role invalid")
	}
}

// Equal values have one canonical form, and values the encoding cannot carry
// exactly are refused rather than silently rewritten.
func TestPlatformStatementCodecCanonicalizesAndRefusesLossyValues(t *testing.T) {
	statement := func(v authorization.Value) authorization.PermissionStatement {
		return authorization.PermissionStatement{PermissionID: "AAAAAAAAAAAAAAAAAAAAAQ", ResourceType: "identity.platform", Action: "a", Conditions: []authorization.Condition{{Attribute: "x", Operator: authorization.ConditionOperatorEqual, Value: v}}}
	}
	negative, _ := authorization.FloatValue(math.Copysign(0, -1))
	positive, _ := authorization.FloatValue(0)
	n, errN := encodePlatformStatement(statement(negative))
	p, errP := encodePlatformStatement(statement(positive))
	if errN != nil || errP != nil || !bytes.Equal(n, p) {
		t.Fatal("-0 and +0 encode differently", errN, errP)
	}
	for name, s := range map[string]authorization.PermissionStatement{
		"string value": statement(authorization.StringValue("\xff")),
		"set member":   statement(authorization.StringSetValue([]string{"ok", "\xfe"})),
		"time year":    statement(authorization.TimeValue(time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC))),
		"action":       {PermissionID: "AAAAAAAAAAAAAAAAAAAAAQ", ResourceType: "identity.platform", Action: "\xff"},
		"attribute": {PermissionID: "AAAAAAAAAAAAAAAAAAAAAQ", ResourceType: "identity.platform", Action: "a", Conditions: []authorization.Condition{
			{Attribute: "\xff", Operator: authorization.ConditionOperatorEqual, Value: authorization.StringValue("v")},
		}},
	} {
		if _, err := encodePlatformStatement(s); err == nil {
			t.Fatal(name, "was encoded")
		}
	}
}
