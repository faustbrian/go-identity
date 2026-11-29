package identityhttp_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
)

const scimCatalogUserSchema = "urn:ietf:params:scim:schemas:core:2.0:User"

type scimCatalogRouteFixture struct {
	operation, collection, parameter, target string
}

func scimCatalogRoutes() []scimCatalogRouteFixture {
	return []scimCatalogRouteFixture{
		{"identity.scim.schemas-list", "/scim/v2/Schemas", "", ""},
		{"identity.scim.schema-get", "/scim/v2/Schemas", "schema_uri", scimCatalogUserSchema},
		{"identity.scim.resource-types-list", "/scim/v2/ResourceTypes", "", ""},
		{"identity.scim.resource-type-get", "/scim/v2/ResourceTypes", "resource_type_id", "User"},
	}
}

func scimCatalogOperation(t testing.TB, route scimCatalogRouteFixture, handler http.Handler) identityhttp.OperationDescriptor {
	t.Helper()
	op := scimUserOperation(t, route.operation, handler)
	parameters := `[]`
	if route.parameter != "" {
		parameters = `[{"name":"` + route.parameter + `","in":"path","required":true,"schema":{"type":"string"}}]`
	}
	op.Wire = &identityhttp.WireOperation{Definition: []byte(`{"operationId":"` + route.operation + `","parameters":` + parameters + `,"security":[],"responses":{"200":{"description":"Catalog routing fixture"},"415":{"description":"Feature-owned encoding rejection"}}}`)}
	return op
}

func scimCatalogHandler(t *testing.T, transport string, operations ...identityhttp.OperationDescriptor) http.Handler {
	t.Helper()
	if transport == "selected" {
		services := identityhttp.FeatureServices{}
		if len(operations) != 0 {
			services.Features = []identityhttp.Feature{feature(t, "scim", nil, operations...)}
		}
		h, err := identityhttp.NewSelectedHandler(services)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	h, _, err := identityhttp.NewRouter(routerPolicy(), operations, nil)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func FuzzSCIMCatalogItemSegments(f *testing.F) {
	for _, target := range []string{scimCatalogUserSchema, "User", "Other_1-A.z~", "", ".", "..", ".search", "bad/target", "%55ser", "{schema_uri}", "urn:example:"} {
		f.Add(target, true)
		f.Add(target, false)
	}
	f.Fuzz(func(t *testing.T, target string, schema bool) {
		if len(target) > 4096 {
			return
		}
		routes := scimCatalogRoutes()
		route := routes[3]
		if schema {
			route = routes[1]
		}
		entered := false
		op := scimCatalogOperation(t, route, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			entered = true
			if target == "" || target == "." || target == ".." || target == ".search" || strings.ContainsAny(target, "/%?#\\{}") || r.PathValue(route.parameter) != target {
				t.Fatal("catalog dispatch admitted an alias or altered the bound target")
			}
			w.WriteHeader(http.StatusNoContent)
		}))
		h := scimCatalogHandler(t, "selected", op)
		r := corsRequest(http.MethodGet, route.collection+"/"+route.target, "")
		r.URL.Path = route.collection + "/" + target
		r.RequestURI = r.URL.RequestURI()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if entered && w.Code != http.StatusNoContent || !entered && w.Code != http.StatusNotFound {
			t.Fatal("catalog dispatch did not close on an invalid target")
		}
	})
}

func TestSCIMCatalogItemDispatchPreservesLiteralTargetAndCaller(t *testing.T) {
	for _, route := range scimCatalogRoutes() {
		if route.parameter == "" {
			continue
		}
		t.Run(route.operation, func(t *testing.T) {
			op := scimCatalogOperation(t, route, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("X-Catalog-Schema", r.PathValue("schema_uri"))
				w.Header().Set("X-Catalog-Type", r.PathValue("resource_type_id"))
				w.Header().Set("X-Catalog-Resource", r.PathValue("resource_id"))
				w.Header().Set("X-Catalog-Query", r.URL.RawQuery)
				w.Write([]byte(r.PathValue(route.parameter)))
				r.SetPathValue("schema_uri", "handler-schema")
				r.SetPathValue("resource_type_id", "handler-type")
				r.SetPathValue("resource_id", "handler-resource")
				r.Header.Set("X-Caller", "handler")
				r.URL.RawQuery = "handler=query"
			}))
			targets := []string{route.target}
			if route.parameter == "schema_uri" {
				targets = append(targets, "urn:ietf:params:scim:schemas:core:2.0:Group", strings.ToLower(route.target))
			} else {
				targets = append(targets, "Group", "Other_19-A.z~", "user")
			}
			for _, transport := range []string{"selected", "router"} {
				t.Run(transport, func(t *testing.T) {
					h := scimCatalogHandler(t, transport, op)
					for _, target := range targets {
						t.Run(target, func(t *testing.T) {
							r := corsRequest(http.MethodGet, route.collection+"/"+target+"?attributes=id,name", "")
							r.SetPathValue("schema_uri", "caller-schema")
							r.SetPathValue("resource_type_id", "caller-type")
							r.SetPathValue("resource_id", "caller-resource")
							r.Header.Set("X-Caller", "original")
							w := httptest.NewRecorder()
							h.ServeHTTP(w, r)
							if w.Code != http.StatusOK || w.Body.String() != target {
								t.Fatalf("status=%d body=%q; want 200 and literal target %q", w.Code, w.Body.String(), target)
							}
							wantSchema, wantType := "caller-schema", "caller-type"
							if route.parameter == "schema_uri" {
								wantSchema = target
							} else {
								wantType = target
							}
							if w.Header().Get("X-Catalog-Schema") != wantSchema || w.Header().Get("X-Catalog-Type") != wantType || w.Header().Get("X-Catalog-Resource") != "caller-resource" || w.Header().Get("X-Catalog-Query") != "attributes=id,name" {
								t.Fatal("dispatch changed unrelated path values or the feature-owned query", w.Header())
							}
							if r.PathValue("schema_uri") != "caller-schema" || r.PathValue("resource_type_id") != "caller-type" || r.PathValue("resource_id") != "caller-resource" || r.Header.Get("X-Caller") != "original" || r.URL.RawQuery != "attributes=id,name" {
								t.Fatal("selected item handler mutated the caller request")
							}
						})
					}
				})
			}
		})
	}
}

func TestSCIMCatalogRoutesAreIndependentlySelectedAndDocumented(t *testing.T) {
	routes := scimCatalogRoutes()
	for _, selected := range routes {
		t.Run(selected.operation, func(t *testing.T) {
			op := scimCatalogOperation(t, selected, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Write([]byte(selected.operation))
			}))
			for _, transport := range []string{"selected", "router"} {
				t.Run(transport, func(t *testing.T) {
					h := scimCatalogHandler(t, transport, op)
					for _, requested := range routes {
						path := requested.collection
						if requested.parameter != "" {
							path += "/" + requested.target
						}
						w := httptest.NewRecorder()
						h.ServeHTTP(w, corsRequest(http.MethodGet, path, ""))
						want := http.StatusNotFound
						if requested.operation == selected.operation {
							want = http.StatusOK
						}
						if w.Code != want || want == http.StatusOK && w.Body.String() != selected.operation {
							t.Fatalf("selected %s, requested %s: status=%d body=%q; want %d", selected.operation, requested.operation, w.Code, w.Body.String(), want)
						}
					}
					if selected.parameter == "" {
						for _, method := range []string{http.MethodHead, http.MethodPost, http.MethodOptions} {
							w := httptest.NewRecorder()
							h.ServeHTTP(w, corsRequest(method, selected.collection, ""))
							if w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != http.MethodGet {
								t.Fatalf("collection %s unexpectedly selected %s: status=%d allow=%q", selected.collection, method, w.Code, w.Header().Get("Allow"))
							}
							if method == http.MethodHead && w.Body.Len() != 0 {
								t.Fatal("implicit collection HEAD returned a body")
							}
						}
					}
				})
			}
			_, doc, err := identityhttp.NewRouter(routerPolicy(), []identityhttp.OperationDescriptor{op}, nil)
			if err != nil {
				t.Fatal(err)
			}
			var document struct {
				Paths map[string]map[string]struct {
					OperationID string `json:"operationId"`
					Parameters  []struct {
						Name     string `json:"name"`
						In       string `json:"in"`
						Required bool   `json:"required"`
						Schema   struct {
							Type string `json:"type"`
						} `json:"schema"`
					} `json:"parameters"`
				} `json:"paths"`
			}
			if err := json.Unmarshal(doc.JSON(), &document); err != nil {
				t.Fatal(err)
			}
			path := selected.collection
			if selected.parameter != "" {
				path += "/{" + selected.parameter + "}"
			}
			methods, ok := document.Paths[path]
			if !ok || len(document.Paths) != 1 || len(methods) != 1 || methods["get"].OperationID != selected.operation {
				t.Fatalf("OpenAPI does not describe only the selected GET %s: %s", path, doc.JSON())
			}
			parameters := methods["get"].Parameters
			if selected.parameter == "" {
				if len(parameters) != 0 {
					t.Fatal("collection discovery gained a path parameter")
				}
			} else if len(parameters) != 1 || parameters[0].Name != selected.parameter || parameters[0].In != "path" || !parameters[0].Required || parameters[0].Schema.Type != "string" {
				t.Fatal("OpenAPI lost the exact required template parameter")
			}
		})
	}
	for _, transport := range []string{"selected", "router"} {
		h := scimCatalogHandler(t, transport)
		for _, route := range routes {
			path := route.collection
			if route.parameter != "" {
				path += "/" + route.target
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, corsRequest(http.MethodGet, path, ""))
			if w.Code != http.StatusNotFound {
				t.Fatalf("empty %s selection exposed %s: %d", transport, path, w.Code)
			}
		}
	}
}

func TestSCIMCatalogItemsRejectAliasesAndImplicitMethods(t *testing.T) {
	for _, route := range scimCatalogRoutes() {
		if route.parameter == "" {
			continue
		}
		t.Run(route.operation, func(t *testing.T) {
			op := scimCatalogOperation(t, route, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("X-Catalog-Entered", "yes")
				w.WriteHeader(http.StatusOK)
			}))
			for _, transport := range []string{"selected", "router"} {
				t.Run(transport, func(t *testing.T) {
					h := scimCatalogHandler(t, transport, op)
					path := route.collection + "/" + route.target
					encodedTarget := "%55" + route.target[1:]
					encodedColonTarget := route.target + "%3Aalias"
					if route.parameter == "schema_uri" {
						encodedTarget = "%75" + route.target[1:]
						encodedColonTarget = strings.Replace(route.target, ":", "%3A", 1)
					}
					for _, method := range []string{http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions} {
						w := httptest.NewRecorder()
						h.ServeHTTP(w, corsRequest(method, path, ""))
						if w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != http.MethodGet || w.Header().Get("X-Catalog-Entered") != "" {
							t.Fatalf("%s reached or lost the selected GET policy: status=%d allow=%q", method, w.Code, w.Header().Get("Allow"))
						}
						if method == http.MethodHead && w.Body.Len() != 0 {
							t.Fatal("implicit HEAD returned a body")
						}
					}
					for _, invalid := range []struct {
						name, path string
					}{
						{"no target", route.collection},
						{"empty target", route.collection + "/"},
						{"literal template", route.collection + "/{" + route.parameter + "}"},
						{"wrong template", route.collection + "/{resource_id}"},
						{"trailing slash", path + "/"},
						{"multiple segments", path + "/child"},
						{"wrong collection case", strings.ToLower(route.collection) + "/" + route.target},
						{"version alias", strings.Replace(path, "/v2/", "/v1/", 1)},
						{"encoded first byte", route.collection + "/" + encodedTarget},
						{"encoded colon", route.collection + "/" + encodedColonTarget},
						{"encoded slash", path + "%2Fchild"},
						{"encoded dot", route.collection + "/%2e"},
						{"encoded dot segment", route.collection + "/%2e%2e/" + route.target},
						{"dot", route.collection + "/."},
						{"dot segment", route.collection + "/../" + route.target},
						{"reserved search", route.collection + "/.search"},
						{"user resource not implied", "/scim/v2/Users/User"},
						{"group resource not implied", "/scim/v2/Groups/Group"},
					} {
						t.Run(invalid.name, func(t *testing.T) {
							w := httptest.NewRecorder()
							h.ServeHTTP(w, corsRequest(http.MethodGet, invalid.path, ""))
							want := http.StatusNotFound
							if transport == "router" && (invalid.name == "literal template" || invalid.name == "wrong template") {
								want = http.StatusBadRequest
							}
							if w.Code != want || w.Header().Get("X-Catalog-Entered") != "" || w.Header().Get("Location") != "" || w.Header().Get("Allow") != "" {
								t.Fatalf("alias dispatched or redirected: status=%d want=%d headers=%v", w.Code, want, w.Header())
							}
						})
					}
				})
			}
		})
	}
}

func TestSCIMCatalogEnvelopeBelongsOnlyToSelectedExactGET(t *testing.T) {
	const denial = `{"schemas":["urn:ietf:params:scim:api:messages:2.0:Error"],"status":"415"}`
	for _, route := range scimCatalogRoutes() {
		t.Run(route.operation, func(t *testing.T) {
			entered := 0
			op := scimCatalogOperation(t, route, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				entered++
				if r.Header.Get("Content-Encoding") != "gzip" || route.parameter != "" && r.PathValue(route.parameter) != route.target {
					t.Fatal("selected catalog route lost its original representation or target")
				}
				w.Header().Set("Content-Type", "application/scim+json")
				w.WriteHeader(http.StatusUnsupportedMediaType)
				w.Write([]byte(denial))
			}))
			selected := scimCatalogHandler(t, "router", op)
			disabled := scimCatalogHandler(t, "router")
			path := route.collection
			if route.parameter != "" {
				path += "/" + route.target
			}
			for _, tc := range []struct {
				name, method, path string
				handler            http.Handler
				duplicate          bool
				status             int
			}{
				{"selected", http.MethodGet, path, selected, false, http.StatusUnsupportedMediaType},
				{"disabled", http.MethodGet, path, disabled, false, http.StatusBadRequest},
				{"wrong method", http.MethodPost, path, selected, false, http.StatusBadRequest},
				{"trailing slash", http.MethodGet, path + "/", selected, false, http.StatusBadRequest},
				{"nested target", http.MethodGet, path + "/child", selected, false, http.StatusBadRequest},
				{"duplicate encoding", http.MethodGet, path, selected, true, http.StatusBadRequest},
			} {
				t.Run(tc.name, func(t *testing.T) {
					r := corsRequest(tc.method, tc.path, "")
					r.Header.Set("Content-Encoding", "gzip")
					if tc.duplicate {
						r.Header.Add("Content-Encoding", "identity")
					}
					w := httptest.NewRecorder()
					tc.handler.ServeHTTP(w, r)
					if w.Code != tc.status {
						t.Fatalf("status=%d body=%q; want %d", w.Code, w.Body.String(), tc.status)
					}
					if tc.status == http.StatusUnsupportedMediaType {
						if w.Header().Get("Content-Type") != "application/scim+json" || w.Body.String() != denial {
							t.Fatal("router replaced the feature-owned SCIM error", w.Body.String())
						}
					} else if w.Header().Get("Content-Type") == "application/scim+json" {
						t.Fatal("unselected request inherited the catalog SCIM envelope")
					}
				})
			}
			if entered != 1 {
				t.Fatalf("catalog handler entered %d times; want only the selected exact GET", entered)
			}
		})
	}
}

func TestSCIMCatalogDispatchDoesNotGeneralizeOtherTemplatesOrCORS(t *testing.T) {
	for _, route := range scimCatalogRoutes() {
		if route.parameter == "" {
			continue
		}
		t.Run(route.operation, func(t *testing.T) {
			op := scimCatalogOperation(t, route, http.NotFoundHandler())
			policy := routerPolicy()
			policy.CORS = []identityhttp.CORSRoutePolicy{{Method: http.MethodGet, Path: op.Route.Path,
				Credentials: identityhttp.CORSBearerCredentials, Origins: []identityhttp.Origin{"https://client.example"}, AllowedHeaders: []string{"Authorization"}}}
			if h, _, err := identityhttp.NewRouter(policy, []identityhttp.OperationDescriptor{op}, nil); h != nil || err == nil {
				t.Fatal("catalog template became an exact CORS grant")
			}
		})
	}
	op := extensionDescriptor(t, "catalog", "read")
	op.Record.Path = "/extensions/catalog/{schema_uri}"
	op.Route.Path = op.Record.Path
	op.Wire = &identityhttp.WireOperation{Definition: []byte(`{"operationId":"extension.catalog.read","parameters":[{"name":"schema_uri","in":"path","required":true,"schema":{"type":"string"}}],"security":[],"responses":{"200":{"description":"Literal extension fixture"}}}`)}
	h, _, err := identityhttp.NewRouter(routerPolicy(), []identityhttp.OperationDescriptor{op}, nil)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, corsRequest(http.MethodGet, "/extensions/catalog/"+scimCatalogUserSchema, ""))
	if w.Code != http.StatusNotFound {
		t.Fatal("catalog dispatch generalized an unrelated template", w.Code)
	}
}
