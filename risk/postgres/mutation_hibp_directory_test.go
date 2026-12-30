package postgres

import (
	"bytes"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// Each HIBP directory field decodes once, with its own kind and a nonzero
// value; a repeated field, a zero version and an empty authority are
// refused, and other names are not directory fields.
func TestDecodeHIBPDirectoryFieldEdges(t *testing.T) {
	text := func(name, value string) identity.FeatureField {
		return identity.FeatureField{Name: name, Value: identity.FeatureValue{Kind: identity.FeatureText, Text: value}}
	}
	number := func(name string, value uint64) identity.FeatureField {
		return identity.FeatureField{Name: name, Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: value}}
	}
	seeded := kernel.DirectoryAuthorityAdmission{GlobalVersion: 3, TenantVersion: 4}
	seeded.Query.GlobalAuthorityID = "authority"
	for name, tc := range map[string]struct {
		field         identity.FeatureField
		start         kernel.DirectoryAuthorityAdmission
		directory, ok bool
	}{
		"an authority":         {text(hibpDirectoryAuthorityField, "authority"), kernel.DirectoryAuthorityAdmission{}, true, true},
		"an empty authority":   {text(hibpDirectoryAuthorityField, ""), kernel.DirectoryAuthorityAdmission{}, true, false},
		"a repeated authority": {text(hibpDirectoryAuthorityField, "authority"), seeded, true, false},
		"a numeric authority":  {number(hibpDirectoryAuthorityField, 1), kernel.DirectoryAuthorityAdmission{}, true, false},
		"a global version":     {number(hibpDirectoryGlobalField, 1), kernel.DirectoryAuthorityAdmission{}, true, true},
		"global version 0":     {number(hibpDirectoryGlobalField, 0), kernel.DirectoryAuthorityAdmission{}, true, false},
		"a repeated global":    {number(hibpDirectoryGlobalField, 1), seeded, true, false},
		"a textual global":     {text(hibpDirectoryGlobalField, "1"), kernel.DirectoryAuthorityAdmission{}, true, false},
		"a tenant version":     {number(hibpDirectoryTenantField, 1), kernel.DirectoryAuthorityAdmission{}, true, true},
		"tenant version 0":     {number(hibpDirectoryTenantField, 0), kernel.DirectoryAuthorityAdmission{}, true, false},
		"a repeated tenant":    {number(hibpDirectoryTenantField, 1), seeded, true, false},
		"a textual tenant":     {text(hibpDirectoryTenantField, "1"), kernel.DirectoryAuthorityAdmission{}, true, false},
		"another field":        {number("hibp.other", 1), kernel.DirectoryAuthorityAdmission{}, false, false},
	} {
		d := tc.start
		directory, ok := decodeHIBPDirectoryField(tc.field, &d)
		if directory != tc.directory || ok != tc.ok {
			t.Fatal("a directory field decoded wrongly", name, directory, ok)
		}
	}
}

// hibpTamperRows refuses each single tampering of an HIBP feature command:
// another tenant's binding, a missing field, a zero or largest revision, a
// zero actor epoch, a bad event, a zero directory version, and each named
// value changed.
func hibpTamperRows(t *testing.T, prepared identity.Command, b identity.CommandBinding, values map[string]func(*identity.FeatureValue), decode func(identity.Command) error) {
	t.Helper()
	if err := decode(prepared); err != nil {
		t.Fatal("the prepared command did not decode", err)
	}
	number := func(value uint64) func(*identity.FeatureValue) {
		return func(v *identity.FeatureValue) {
			*v = identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: value}
		}
	}
	text := func(value string) func(*identity.FeatureValue) {
		return func(v *identity.FeatureValue) { *v = identity.FeatureValue{Kind: identity.FeatureText, Text: value} }
	}
	foreign := b
	foreign.TenantID = "BgYGBgYGBgYGBgYGBgYGBg"
	spec, _ := prepared.Feature()
	spec.Binding = foreign
	foreignCommand, err := identity.NewFeatureCommand(spec)
	if err != nil {
		t.Fatal(err)
	}
	rows := map[string]identity.Command{
		"another tenant's binding": foreignCommand,
		"a missing field":          withField(t, prepared, "hibp.revision", nil),
		"revision 0":               withField(t, prepared, "hibp.revision", number(0)),
		"the largest revision":     withField(t, prepared, "hibp.revision", number(^uint64(0))),
		"actor epoch 0":            withField(t, prepared, "hibp.actor-epoch", number(0)),
		"an unparsable event":      withField(t, prepared, "hibp.event-id", text("not-an-event")),
		"the command's own id":     withField(t, prepared, "hibp.event-id", text(string(b.CommandID))),
		"global version 0":         withField(t, prepared, hibpDirectoryGlobalField, number(0)),
	}
	for name, change := range values {
		rows["another "+name] = withField(t, prepared, name, change)
	}
	for name, command := range rows {
		if err := decode(command); err == nil {
			t.Fatal("a tampered HIBP command decoded", name)
		}
	}
}

// The HIBP cache reset and configuration change commands decode only as
// their authority prepared them.
func TestHIBPCommandDecodeRefusesEachTamperedField(t *testing.T) {
	text := func(value string) func(*identity.FeatureValue) {
		return func(v *identity.FeatureValue) { *v = identity.FeatureValue{Kind: identity.FeatureText, Text: value} }
	}
	other := func(v *identity.FeatureValue) { v.Bytes = bytes.Repeat([]byte{0xee}, len(v.Bytes)) }
	bump := func(v *identity.FeatureValue) { v.Uint64++ }

	reset, err := NewHIBPCacheResetAuthority(hibpCacheAuthorityConfig())
	if err != nil {
		t.Fatal(err)
	}
	b := hibpCacheBinding()
	resetCommand, err := reset.PrepareReset(b, 7, 9, hibpTestDirectory(b.TenantID))
	if err != nil {
		t.Fatal(err)
	}
	hibpTamperRows(t, resetCommand, b, map[string]func(*identity.FeatureValue){"hibp.configuration": text("other-version")}, func(c identity.Command) error {
		_, _, _, _, _, err := reset.decodeDirectory(c)
		return err
	})

	change, err := NewHIBPConfigurationChangeAuthority(hibpConfigurationConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	op := identity.HIBPConfigurationChangeOperation()
	cb := hibpCacheBinding()
	cb.OperationID, cb.SchemaID, cb.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
	changeCommand, err := change.PrepareChange(cb, 7, 9, hibpTestDirectory(cb.TenantID))
	if err != nil {
		t.Fatal(err)
	}
	hibpTamperRows(t, changeCommand, cb, map[string]func(*identity.FeatureValue){
		"hibp.before-configuration":     text("other-version"),
		"hibp.configuration":            text("other-version"),
		"hibp.before-settings":          other,
		"hibp.settings":                 other,
		"hibp.configuration-generation": bump,
	}, func(c identity.Command) error {
		_, _, _, _, _, err := change.decodeDirectory(c)
		return err
	})
}
