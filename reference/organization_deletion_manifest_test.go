package reference

import (
	"reflect"
	"slices"
	"strings"
	"testing"
)

// The SSO and SCIM module lists are exact and exhaustive: every
// StoreConfiguration field of those families is listed, every listed field
// exists, and selecting any one of them alone composes its consumer.
func TestOrganizationDeletionModuleMappingIsExact(t *testing.T) {
	families := map[string][]string{"sso": {"SSO", "HTTPSSO", "Enterprise", "HTTPEnterprise"}, "scim": {"SCIM", "HTTPSCIM", "HTTPManagedSCIM"}}
	typ := reflect.TypeOf(StoreConfiguration{})
	for consumer, prefixes := range families {
		listed := organizationDeletionModuleFields[consumer]
		for i := range typ.NumField() {
			name := typ.Field(i).Name
			for _, prefix := range prefixes {
				if strings.HasPrefix(name, prefix) && !slices.Contains(listed, name) {
					t.Fatal(consumer, "module field is not mapped", name)
				}
			}
		}
		for _, name := range listed {
			field, ok := typ.FieldByName(name)
			if !ok {
				t.Fatal("a mapped", consumer, "field does not exist", name)
			}
			var c StoreConfiguration
			v := reflect.ValueOf(&c).Elem().FieldByIndex(field.Index)
			selectField(t, v, name)
			if !slices.Contains(organizationDeletionComposedConsumers(c, referenceWorkflowProfiles{}), consumer) {
				t.Fatal("selecting", name, "alone did not compose", consumer)
			}
		}
	}
	base := organizationDeletionComposedConsumers(StoreConfiguration{}, referenceWorkflowProfiles{})
	if !slices.Equal(base, []string{"audit", "authorization", "identity/session", "organization"}) {
		t.Fatal("the always-installed consumers are wrong", base)
	}
}

// Every OAuth or OIDC workflow profile field is mapped, and any one of them
// alone installs the OAuth server, so a session-access composition cannot
// leave it out of the manifest.
func TestOrganizationDeletionProfileMappingIsExact(t *testing.T) {
	typ := reflect.TypeOf(referenceWorkflowProfiles{})
	for i := range typ.NumField() {
		name := typ.Field(i).Name
		if (strings.HasPrefix(name, "oauth") || strings.HasPrefix(name, "oidc")) && !slices.Contains(organizationDeletionProfileFields, name) {
			t.Fatal("OAuth profile field is not mapped", name)
		}
	}
	for _, name := range organizationDeletionProfileFields {
		field, ok := typ.FieldByName(name)
		if !ok {
			t.Fatal("a mapped profile field does not exist", name)
		}
		var p referenceWorkflowProfiles
		v := reflect.NewAt(typ, reflect.ValueOf(&p).UnsafePointer()).Elem().FieldByIndex(field.Index)
		v = reflect.NewAt(v.Type(), v.Addr().UnsafePointer()).Elem()
		selectField(t, v, name)
		if !slices.Contains(organizationDeletionComposedConsumers(StoreConfiguration{}, p), "oauth-server") {
			t.Fatal("selecting profile", name, "alone did not install oauth-server")
		}
	}
}

// selectField gives a configuration field a non-zero value that selects it.
// A kind no selection field uses fails the test rather than being guessed.
func selectField(t *testing.T, v reflect.Value, name string) {
	t.Helper()
	switch v.Kind() {
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
	case reflect.Bool:
		v.SetBool(true)
	case reflect.String:
		v.SetString("selected")
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		v.SetInt(1)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		v.SetUint(1)
	case reflect.Invalid, reflect.Float32, reflect.Float64, reflect.Complex64, reflect.Complex128, reflect.Array, reflect.Chan, reflect.Func,
		reflect.Interface, reflect.Map, reflect.Slice, reflect.Struct, reflect.UnsafePointer:
		t.Fatal("a selection field has a kind the test cannot select", name, v.Kind())
	}
}
