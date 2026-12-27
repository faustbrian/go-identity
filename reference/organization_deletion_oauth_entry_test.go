package reference

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"unsafe"
)

// workflowProfileWith returns a profile with only the named field set to a
// nonzero value.
func workflowProfileWith(t *testing.T, field reflect.StructField) referenceWorkflowProfiles {
	t.Helper()
	var p referenceWorkflowProfiles
	v := reflect.NewAt(field.Type, unsafe.Pointer(uintptr(unsafe.Pointer(&p))+field.Offset)).Elem()
	switch v.Kind() {
	case reflect.Bool:
		v.SetBool(true)
	case reflect.String:
		v.SetString("x")
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		v.SetInt(1)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		v.SetUint(1)
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 1, 1))
	case reflect.Invalid, reflect.Uintptr, reflect.Float32, reflect.Float64, reflect.Complex64, reflect.Complex128, reflect.Array, reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Struct, reflect.UnsafePointer:
		t.Fatal("unhandled workflow profile field kind", field.Name, v.Kind())
	default:
		t.Fatal("unhandled workflow profile field kind", field.Name, v.Kind())
	}
	return p
}

// deletionOAuthOf is the OrganizationDeletionOAuth value a profile composes.
func deletionOAuthOf(p referenceWorkflowProfiles) OrganizationDeletionOAuth {
	switch {
	case oidcProfileSelected(p):
		return OrganizationDeletionOAuthServerOIDC
	case oauthServerProfileSelected(p):
		return OrganizationDeletionOAuthServer
	}
	return OrganizationDeletionWithoutOAuthServer
}

// TestOrganizationDeletionManifestForMatchesEveryWorkflowProfile proves that
// for every workflow profile field, the manifest of its OrganizationDeletionOAuth
// value is the manifest that field composes.
func TestOrganizationDeletionManifestForMatchesEveryWorkflowProfile(t *testing.T) {
	typ := reflect.TypeOf(referenceWorkflowProfiles{})
	for i := range typ.NumField() {
		field := typ.Field(i)
		p := workflowProfileWith(t, field)
		want := organizationDeletionComposedConsumers(StoreConfiguration{}, p)
		manifest, err := OrganizationDeletionManifestFor(StoreConfiguration{}, deletionOAuthOf(p))
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, contract := range manifest {
			got = append(got, contract.ID)
		}
		if !slices.Equal(got, want) {
			t.Fatal("a workflow profile composes another deletion manifest than its OAuth value names", field.Name, got, want)
		}
	}
	if _, err := OrganizationDeletionManifestFor(StoreConfiguration{}, 0); err == nil {
		t.Fatal("the zero OrganizationDeletionOAuth value was accepted")
	}
	if _, err := OrganizationDeletionExternalConsumersFor(StoreConfiguration{}, OrganizationDeletionOAuthServerOIDC+1); err == nil {
		t.Fatal("an unknown OrganizationDeletionOAuth value was accepted")
	}
}

// TestComposeStoresWithEntryPointsDocumentTheirDeletionOAuth proves every
// exported ComposeStoresWith... entry point documents the
// OrganizationDeletionOAuth value of the workflow profile it composes, so a
// deployment can build its deletion manifest: an entry point that adds the
// OAuth server names its value, and one that does not names none.
//
// The pass sees referenceWorkflowProfiles composite literals with keyed
// fields in package-level functions, and follows calls to package-level
// functions by plain name. It does not see assignments to profile fields,
// profiles built in methods, or calls through selectors, function values or
// closures; keep entry points on the literal-and-call shape it reads.
func TestComposeStoresWithEntryPointsDocumentTheirDeletionOAuth(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	typ := reflect.TypeOf(referenceWorkflowProfiles{})
	fieldOAuth := map[string]OrganizationDeletionOAuth{}
	for i := range typ.NumField() {
		fieldOAuth[typ.Field(i).Name] = deletionOAuthOf(workflowProfileWith(t, typ.Field(i)))
	}
	type function struct {
		decl  *ast.FuncDecl
		level OrganizationDeletionOAuth
		calls []string
	}
	functions := map[string]*function{}
	fset := token.NewFileSet()
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		parsed, err := parser.ParseFile(fset, file, nil, parser.ParseComments)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range parsed.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv != nil || fn.Body == nil {
				continue
			}
			f := &function{decl: fn, level: OrganizationDeletionWithoutOAuthServer}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.CallExpr:
					if id, ok := n.Fun.(*ast.Ident); ok {
						f.calls = append(f.calls, id.Name)
					}
				case *ast.CompositeLit:
					if id, ok := n.Type.(*ast.Ident); ok && id.Name == "referenceWorkflowProfiles" {
						for _, element := range n.Elts {
							if kv, ok := element.(*ast.KeyValueExpr); ok {
								f.level = max(f.level, fieldOAuth[kv.Key.(*ast.Ident).Name])
							}
						}
					}
				}
				return true
			})
			functions[fn.Name.Name] = f
		}
	}
	// A function composes what any package function it calls composes.
	for changed := true; changed; {
		changed = false
		for _, f := range functions {
			for _, name := range f.calls {
				if callee, ok := functions[name]; ok && callee.level > f.level {
					f.level, changed = callee.level, true
				}
			}
		}
	}
	names := map[OrganizationDeletionOAuth]string{OrganizationDeletionWithoutOAuthServer: "OrganizationDeletionWithoutOAuthServer", OrganizationDeletionOAuthServer: "OrganizationDeletionOAuthServer", OrganizationDeletionOAuthServerOIDC: "OrganizationDeletionOAuthServerOIDC"}
	for name, f := range functions {
		if !ast.IsExported(name) || !strings.HasPrefix(name, "ComposeStoresWith") {
			continue
		}
		doc := f.decl.Doc.Text()
		documented := OrganizationDeletionWithoutOAuthServer
		for _, word := range strings.FieldsFunc(doc, func(r rune) bool {
			return !(r == '_' || r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9')
		}) {
			for value, marker := range names {
				if word == marker {
					documented = max(documented, value)
				}
			}
		}
		if documented != f.level {
			t.Errorf("%s composes %s but documents %s", name, names[f.level], names[documented])
		}
	}
}
