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
			switch v.Kind() {
			case reflect.Pointer:
				v.Set(reflect.New(field.Type.Elem()))
			case reflect.Bool:
				v.SetBool(true)
			default:
				v.SetUint(1)
			}
			if !slices.Contains(organizationDeletionComposedConsumers(c), consumer) {
				t.Fatal("selecting", name, "alone did not compose", consumer)
			}
		}
	}
	base := organizationDeletionComposedConsumers(StoreConfiguration{})
	if !slices.Equal(base, []string{"audit", "authorization", "identity/session", "organization"}) {
		t.Fatal("the always-installed consumers are wrong", base)
	}
}
