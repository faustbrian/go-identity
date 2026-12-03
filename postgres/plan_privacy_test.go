package postgres

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func privacyExportRequestPlanFixture(t testing.TB) (identity.CommandBinding, CommandPlan) {
	t.Helper()
	const id = "AQEBAQEBAQEBAQEBAQEBAQ"
	binding := identity.CommandBinding{CommandID: id, TenantID: id, UserID: id, ActorID: id, ActorKind: authorization.SubjectUser,
		OperationID: "identity.privacy-export.request", PolicyID: "privacy", PolicyVersion: 1,
		SchemaID: "identity-privacy-export", SchemaVersion: 1, CorrelationID: id}
	scope, err := privacyExportAuditScope(binding)
	if err != nil {
		t.Fatal(err)
	}
	return binding, CommandPlan{
		Contributors: []ContributorDescriptor{
			{Owner: "identity/postgres", ContractID: "identity.domain", Version: 1},
			{Owner: "audit/postgres", ContractID: "identity.security_audit", Version: 1},
			{Owner: "capability/postgres", ContractID: "capability.one-use", Version: 1},
		},
		Audits: []AuditPlan{{EventType: "identity.privacy_export.request", SchemaVersion: 1, BindingDigest: scope,
			RetentionPolicyVersion: 1, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, Required: true}},
		Capability: &CapabilityPlan{CapabilityID: "privacy-proof", Purpose: "identity.privacy-export.request", ReplayDigest: [32]byte{3},
			ReplayKeyVersion: 1, ProofFingerprint: [32]byte{4}, ExpiresAt: time.Unix(1800000000, 0).UTC(), MaxUses: 1},
	}
}

func TestPrivacyExportRequestPlanRoundTrip(t *testing.T) {
	binding, plan := privacyExportRequestPlanFixture(t)
	wire, err := encodePrivacyExportRequestPlan(binding, [32]byte{1}, plan)
	if err != nil {
		t.Fatal("closed privacy request declaration rejected", err)
	}
	if !bytes.Contains(wire, cborText("identity-privacy-export-plan-v1")) {
		t.Fatal("privacy declaration lost its distinct profile")
	}
	plan.Digest = sha256.Sum256(wire)
	got, err := decodePrivacyExportRequestPlan(binding, [32]byte{1}, wire)
	if err != nil || !reflect.DeepEqual(got, plan) {
		t.Fatal("privacy declaration did not preserve original scope and one-use input", err)
	}
	encoded, err := encodePrivacyExportRequestPlan(binding, [32]byte{1}, got)
	if err != nil || !bytes.Equal(encoded, wire) {
		t.Fatal("historical privacy declaration changed bytes", err)
	}
	got.Capability.ReplayDigest[0]++
	got.Contributors[0].Version++
	got.Audits[0].BindingDigest[0]++
	if got.Capability.ReplayDigest == plan.Capability.ReplayDigest || got.Contributors[0] == plan.Contributors[0] || got.Audits[0] == plan.Audits[0] {
		t.Fatal("decoded privacy declaration aliases caller input")
	}
	plan.Digest = [32]byte{99}
	encoded, err = encodePrivacyExportRequestPlan(binding, [32]byte{1}, plan)
	if err != nil || !bytes.Equal(encoded, wire) {
		t.Fatal("digest became self-referential", err)
	}
}

func TestPrivacyExportRequestPlanBindsMutableInputs(t *testing.T) {
	for name, change := range map[string]func(*CommandPlan){
		"retention policy":  func(p *CommandPlan) { p.Audits[0].RetentionPolicyVersion++ },
		"capability id":     func(p *CommandPlan) { p.Capability.CapabilityID = "other-proof" },
		"replay digest":     func(p *CommandPlan) { p.Capability.ReplayDigest[0]++ },
		"replay key":        func(p *CommandPlan) { p.Capability.ReplayKeyVersion++ },
		"proof fingerprint": func(p *CommandPlan) { p.Capability.ProofFingerprint[0]++ },
		"expiry":            func(p *CommandPlan) { p.Capability.ExpiresAt = p.Capability.ExpiresAt.Add(time.Second) },
	} {
		t.Run(name, func(t *testing.T) {
			binding, plan := privacyExportRequestPlanFixture(t)
			original, err := encodePrivacyExportRequestPlan(binding, [32]byte{1}, plan)
			if err != nil {
				t.Fatal(err)
			}
			change(&plan)
			changed, err := encodePrivacyExportRequestPlan(binding, [32]byte{1}, plan)
			if err != nil || bytes.Equal(original, changed) {
				t.Fatal("distinct privacy input omitted from digest", err)
			}
		})
	}
}

func TestPrivacyExportRequestPlanRejectsInvalidDeclarations(t *testing.T) {
	for name, change := range map[string]func(*CommandPlan){
		"missing capability":      func(p *CommandPlan) { p.Capability = nil },
		"foreign purpose":         func(p *CommandPlan) { p.Capability.Purpose = "identity.identifier.attach" },
		"empty capability":        func(p *CommandPlan) { p.Capability.CapabilityID = "" },
		"missing replay":          func(p *CommandPlan) { p.Capability.ReplayDigest = [32]byte{} },
		"missing replay key":      func(p *CommandPlan) { p.Capability.ReplayKeyVersion = 0 },
		"missing proof":           func(p *CommandPlan) { p.Capability.ProofFingerprint = [32]byte{} },
		"missing expiry":          func(p *CommandPlan) { p.Capability.ExpiresAt = time.Time{} },
		"fractional expiry":       func(p *CommandPlan) { p.Capability.ExpiresAt = p.Capability.ExpiresAt.Add(time.Nanosecond) },
		"reusable capability":     func(p *CommandPlan) { p.Capability.MaxUses = 2 },
		"missing owner":           func(p *CommandPlan) { p.Contributors = p.Contributors[:2] },
		"extra owner":             func(p *CommandPlan) { p.Contributors = append(p.Contributors, p.Contributors[0]) },
		"owner order":             func(p *CommandPlan) { p.Contributors[0], p.Contributors[1] = p.Contributors[1], p.Contributors[0] },
		"foreign domain":          func(p *CommandPlan) { p.Contributors[0].ContractID = "identity.other" },
		"legacy audit":            func(p *CommandPlan) { p.Contributors[1].ContractID = "audit.records" },
		"foreign owner":           func(p *CommandPlan) { p.Contributors[2].Owner = "other/postgres" },
		"foreign version":         func(p *CommandPlan) { p.Contributors[2].Version++ },
		"no audit":                func(p *CommandPlan) { p.Audits = nil },
		"extra audit":             func(p *CommandPlan) { p.Audits = append(p.Audits, p.Audits[0]) },
		"foreign action":          func(p *CommandPlan) { p.Audits[0].EventType = "identity.user.create" },
		"foreign audit schema":    func(p *CommandPlan) { p.Audits[0].SchemaVersion++ },
		"foreign audit index":     func(p *CommandPlan) { p.Audits[0].EventIndex++ },
		"foreign scope":           func(p *CommandPlan) { p.Audits[0].BindingDigest[0]++ },
		"no retention policy":     func(p *CommandPlan) { p.Audits[0].RetentionPolicyVersion = 0 },
		"extra record":            func(p *CommandPlan) { p.Audits[0].RequiredRecordCount++ },
		"smaller record budget":   func(p *CommandPlan) { p.Audits[0].MaxRecordBytes-- },
		"larger aggregate budget": func(p *CommandPlan) { p.Audits[0].MaxAggregateBytes++ },
		"optional audit":          func(p *CommandPlan) { p.Audits[0].Required = false },
		"feature retention":       func(p *CommandPlan) { p.Audits[0].RetentionClass = "protected" },
	} {
		t.Run(name, func(t *testing.T) {
			binding, plan := privacyExportRequestPlanFixture(t)
			change(&plan)
			wire, err := encodePrivacyExportRequestPlan(binding, [32]byte{1}, plan)
			var invalid identity.InvalidInputError
			if !errors.As(err, &invalid) || invalid.Field != "command_plan" || wire != nil {
				t.Fatal("invalid privacy declaration accepted", err)
			}
		})
	}
}

func TestPrivacyExportRequestPlanRejectsEveryOtherTypedField(t *testing.T) {
	// Enumerating the actual plan fields also detects future optional declarations
	// that the closed privacy profile must reject rather than silently omit.
	planType := reflect.TypeFor[CommandPlan]()
	for i := range planType.NumField() {
		name := planType.Field(i).Name
		if name == "Contributors" || name == "Audits" || name == "Capability" || name == "Digest" {
			continue
		}
		t.Run(name, func(t *testing.T) {
			binding, plan := privacyExportRequestPlanFixture(t)
			field := reflect.ValueOf(&plan).Elem().Field(i)
			switch field.Kind() {
			case reflect.Pointer:
				field.Set(reflect.New(field.Type().Elem()))
			case reflect.Bool:
				field.SetBool(true)
			case reflect.String:
				field.SetString("unexpected")
			case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
				field.SetUint(1)
			default:
				t.Fatal("new plan field needs an explicit nonzero test value")
			}
			if wire, err := encodePrivacyExportRequestPlan(binding, [32]byte{1}, plan); err == nil || wire != nil {
				t.Fatal("closed privacy profile silently omitted another typed declaration")
			}
		})
	}
}

func TestPrivacyExportRequestPlanRejectsMalformedAndMisboundWire(t *testing.T) {
	binding, plan := privacyExportRequestPlanFixture(t)
	wire, err := encodePrivacyExportRequestPlan(binding, [32]byte{1}, plan)
	if err != nil {
		t.Fatal(err)
	}
	cases := [][]byte{nil, {0xbf}, bytes.Repeat([]byte{0}, 65537), append(bytes.Clone(wire), 0),
		append([]byte{0xb8, 6}, wire[1:]...),
		bytes.Replace(wire, cborText("identity-privacy-export-plan-v1"), cborText("identity-privacy-export-plan-v2"), 1),
		bytes.Replace(wire, cborText("identity.security_audit"), cborText("audit.records"), 1),
		bytes.Replace(wire, append(cborText("max_uses"), cborUint(1)...), append(cborText("max_uses"), []byte{0x18, 1}...), 1),
		bytes.Replace(wire, append(cborText("contributors"), byte(0x83)), append(cborText("contributors"), []byte{0x9b, 255, 255, 255, 255, 255, 255, 255, 255}...), 1),
	}
	for end := range len(wire) {
		cases = append(cases, wire[:end])
	}
	for _, input := range cases {
		got, err := decodePrivacyExportRequestPlan(binding, [32]byte{1}, input)
		var unavailable identity.UnavailableError
		if !errors.As(err, &unavailable) || !reflect.DeepEqual(got, CommandPlan{}) {
			t.Fatal("malformed privacy bytes escaped as a partial or accepted plan", err)
		}
	}
	for _, change := range []func(*identity.CommandBinding){
		func(b *identity.CommandBinding) { b.CommandID = "AgICAgICAgICAgICAgICAg" },
		func(b *identity.CommandBinding) { b.TenantID = "foreign" },
		func(b *identity.CommandBinding) { b.UserID = "foreign" },
		func(b *identity.CommandBinding) { b.ActorID = "foreign" },
		func(b *identity.CommandBinding) { b.OperationID = "identity.user.create" },
		func(b *identity.CommandBinding) { b.PolicyVersion++ },
		func(b *identity.CommandBinding) { b.SchemaVersion++ },
		func(b *identity.CommandBinding) { b.CorrelationID = "foreign" },
		func(b *identity.CommandBinding) { b.PolicyID = string(bytes.Repeat([]byte{'x'}, 65537)) },
	} {
		changed := binding
		change(&changed)
		if got, err := decodePrivacyExportRequestPlan(changed, [32]byte{1}, wire); err == nil || !reflect.DeepEqual(got, CommandPlan{}) {
			t.Fatal("foreign privacy command scope accepted")
		}
	}
	for _, fingerprint := range [][32]byte{{}, {2}} {
		if got, err := decodePrivacyExportRequestPlan(binding, fingerprint, wire); err == nil || !reflect.DeepEqual(got, CommandPlan{}) {
			t.Fatal("foreign privacy command fingerprint accepted")
		}
	}
	if wire, err := encodePrivacyExportRequestPlan(binding, [32]byte{}, plan); err == nil || wire != nil {
		t.Fatal("missing authoritative fingerprint accepted")
	}
}

func FuzzDecodePrivacyExportRequestPlan(f *testing.F) {
	binding, plan := privacyExportRequestPlanFixture(f)
	wire, err := encodePrivacyExportRequestPlan(binding, [32]byte{1}, plan)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(wire)
	f.Add([]byte{0xbf})
	f.Fuzz(func(t *testing.T, wire []byte) {
		plan, err := decodePrivacyExportRequestPlan(binding, [32]byte{1}, wire)
		if err != nil {
			if !reflect.DeepEqual(plan, CommandPlan{}) {
				t.Fatal("partial privacy plan escaped rejection")
			}
			return
		}
		canonical, err := encodePrivacyExportRequestPlan(binding, [32]byte{1}, plan)
		if err != nil || !bytes.Equal(wire, canonical) || plan.Digest != sha256.Sum256(wire) {
			t.Fatal("noncanonical privacy declaration accepted", err)
		}
	})
}
