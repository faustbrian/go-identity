package organizationhttp_test

import (
	"encoding/json"
	"fmt"

	identity "github.com/faustbrian/go-identity"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
)

func ExampleOrganizationFieldsResponse() {
	// This is the separate view=fields response, not membership or authority.
	// Integer values use decimal strings, so JSON consumers retain all 64 bits.
	view := organizationhttp.OrganizationFieldsResponse{
		Organization: organizationhttp.OrganizationView{ID: "organization-a", Name: "Example", Slug: "example", Version: 2},
		Schema:       &organizationhttp.OrganizationFieldsSchemaView{ID: "organization-extra", Version: 3},
		Fields: []organizationhttp.OrganizationFieldView{
			{Name: "count", Kind: identity.AttributeInt64, Value: json.RawMessage(`"9007199254740993"`)},
			{Name: "enabled", Kind: identity.AttributeBool, Value: json.RawMessage(`false`)},
		},
	}
	wire, err := json.Marshal(view)
	if err != nil {
		panic(err)
	}
	fmt.Println(string(wire))
	// Output: {"organization":{"id":"organization-a","name":"Example","slug":"example","version":2},"schema":{"id":"organization-extra","version":3},"fields":[{"name":"count","kind":"int64","value":"9007199254740993"},{"name":"enabled","kind":"bool","value":false}]}
}
