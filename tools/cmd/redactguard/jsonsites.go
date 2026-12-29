package main

import (
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"reflect"
	"strings"

	"golang.org/x/tools/go/packages"
)

// jsonSites reports every json encode or decode in non-test code whose
// argument, by its static type, reaches a type that refuses JSON, as an
// encode would then fail at run time. A call through a helper that hands
// an interface parameter to json counts at the helper's call site, so a
// decoder that re-encodes its target canonically is followed too. A
// [reviewed] entry clears a field that reaches a refusal when it names it
// as fields=json:Field on the named struct that declares the field.
func jsonSites(pkgs []*packages.Package, bodies map[*types.Func]bool, list *allowlist) ([]string, error) {
	var all []*packages.Package
	packages.Visit(pkgs, nil, func(p *packages.Package) {
		if p.TypesInfo != nil {
			all = append(all, p)
		}
	})
	sinks := jsonSinks(all)
	golib, err := golibBodies(all)
	if err != nil {
		return nil, err
	}
	known := refusals{local: bodies, golib: golib}
	var findings []string
	reported := map[string]bool{}
	for _, p := range all {
		for _, file := range p.Syntax {
			name := p.Fset.Position(file.Pos()).Filename
			if strings.HasSuffix(name, "_test.go") {
				continue
			}
			ast.Inspect(file, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				callee := calleeOf(call, p.TypesInfo)
				if callee == nil {
					return true
				}
				for _, s := range append(jsonCall(callee), sinks[callee]...) {
					if s.arg >= len(call.Args) {
						continue
					}
					t := p.TypesInfo.TypeOf(call.Args[s.arg])
					if t == nil {
						continue
					}
					if _, iface := t.Underlying().(*types.Interface); iface {
						continue
					}
					if hit := refusingReach(t, s.method, known, list, false, map[reachVisit]bool{}); hit != "" {
						pos := p.Fset.Position(call.Pos())
						finding := fmt.Sprintf("%s:%d: %s(%s) reaches a type that refuses JSON at %s", relative(pos), pos.Line, callee.Name(), t, hit)
						if !reported[finding] {
							reported[finding] = true
							findings = append(findings, finding)
						}
					}
				}
				return true
			})
		}
	}
	return findings, nil
}

// relative names a file from the working directory, as CI runs the guard
// from the repository root.
func relative(pos token.Position) string {
	if wd, err := os.Getwd(); err == nil {
		if rel, err := filepath.Rel(wd, pos.Filename); err == nil {
			return rel
		}
	}
	return pos.Filename
}

// jsonArg names the argument of a call that json encodes (MarshalJSON) or
// decodes into (UnmarshalJSON).
type jsonArg struct {
	arg    int
	method string
}

func jsonCall(f *types.Func) []jsonArg {
	if f.Pkg() == nil || f.Pkg().Path() != "encoding/json" {
		return nil
	}
	switch f.Name() {
	case "Marshal", "MarshalIndent", "Encode":
		return []jsonArg{{0, "MarshalJSON"}}
	case "Unmarshal":
		return []jsonArg{{1, "UnmarshalJSON"}}
	case "Decode":
		return []jsonArg{{0, "UnmarshalJSON"}}
	}
	return nil
}

func calleeOf(call *ast.CallExpr, info *types.Info) *types.Func {
	var id *ast.Ident
	switch fun := call.Fun.(type) {
	case *ast.Ident:
		id = fun
	case *ast.SelectorExpr:
		id = fun.Sel
	case *ast.IndexExpr:
		if x, ok := fun.X.(*ast.Ident); ok {
			id = x
		}
	}
	if id == nil {
		return nil
	}
	f, _ := info.Uses[id].(*types.Func)
	if f != nil {
		f = f.Origin()
	}
	return f
}

// jsonSinks finds the functions that hand an interface-typed parameter to
// json, directly or through another such function.
func jsonSinks(all []*packages.Package) map[*types.Func][]jsonArg {
	sinks := map[*types.Func][]jsonArg{}
	for changed := true; changed; {
		changed = false
		for _, p := range all {
			for _, file := range p.Syntax {
				for _, decl := range file.Decls {
					fn, ok := decl.(*ast.FuncDecl)
					if !ok || fn.Body == nil {
						continue
					}
					obj, _ := p.TypesInfo.Defs[fn.Name].(*types.Func)
					if obj == nil {
						continue
					}
					params := map[types.Object]int{}
					index := 0
					for _, field := range fn.Type.Params.List {
						names := field.Names
						if len(names) == 0 {
							index++
							continue
						}
						for _, name := range names {
							if t := p.TypesInfo.TypeOf(name); t != nil {
								if _, iface := t.Underlying().(*types.Interface); iface {
									params[p.TypesInfo.Defs[name]] = index
								}
							}
							index++
						}
					}
					if len(params) == 0 {
						continue
					}
					ast.Inspect(fn.Body, func(n ast.Node) bool {
						call, ok := n.(*ast.CallExpr)
						if !ok {
							return true
						}
						callee := calleeOf(call, p.TypesInfo)
						if callee == nil {
							return true
						}
						for _, s := range append(jsonCall(callee), sinks[callee]...) {
							if s.arg >= len(call.Args) {
								continue
							}
							id, ok := call.Args[s.arg].(*ast.Ident)
							if !ok {
								continue
							}
							at, ok := params[p.TypesInfo.Uses[id]]
							if !ok {
								continue
							}
							known := false
							for _, have := range sinks[obj] {
								known = known || have == jsonArg{at, s.method}
							}
							if !known {
								sinks[obj] = append(sinks[obj], jsonArg{at, s.method})
								changed = true
							}
						}
						return true
					})
				}
			}
		}
	}
	return sinks
}

// refusingReach follows what json writes or reads for t and returns the
// path to a type whose method refuses: exported fields, embedded
// unexported structs, pointers, arrays, slices and map values, skipping
// fields tagged json:"-". It stops at a type with its own method that
// does not refuse, and at a field a [reviewed] entry clears.
func refusingReach(t types.Type, method string, bodies refusals, list *allowlist, addressable bool, active map[reachVisit]bool) string {
	t = types.Unalias(t)
	visit := reachVisit{t, addressable}
	if active[visit] {
		return ""
	}
	// The visit is scoped to the current path, so a field cleared here
	// does not hide a later field that reaches the same type.
	active[visit] = true
	defer delete(active, visit)
	if n, ok := t.(*types.Named); ok {
		names := []string{method}
		if method == "MarshalJSON" {
			names = append(names, "MarshalText")
		} else {
			names = append(names, "UnmarshalText")
		}
		for _, name := range names {
			if f := jsonMethod(n, name, addressable || method == "UnmarshalJSON"); f != nil {
				if bodies.refuses(f) {
					return "(" + qualified(n) + ")"
				}
				return ""
			}
		}
	}
	switch u := t.Underlying().(type) {
	case *types.Pointer:
		return refusingReach(u.Elem(), method, bodies, list, true, active)
	case *types.Array:
		return refusingReach(u.Elem(), method, bodies, list, addressable, active)
	case *types.Slice:
		return refusingReach(u.Elem(), method, bodies, list, true, active)
	case *types.Map:
		return refusingReach(u.Elem(), method, bodies, list, false, active)
	case *types.Struct:
		owner := ""
		if n, ok := t.(*types.Named); ok {
			owner = qualified(n)
		}
		for i := range u.NumFields() {
			field := u.Field(i)
			if tag, _, _ := strings.Cut(reflect.StructTag(u.Tag(i)).Get("json"), ","); tag == "-" {
				continue
			}
			if !field.Exported() && !(field.Embedded() && embeddedStruct(field.Type())) {
				continue
			}
			hit := refusingReach(field.Type(), method, bodies, list, addressable, active)
			if hit == "" {
				continue
			}
			if owner != "" && list.exemptField(sectionReviewed, owner, "json:"+field.Name()) {
				continue
			}
			if strings.HasPrefix(hit, "(") {
				return field.Name() + " " + hit
			}
			return field.Name() + "." + hit
		}
	}
	return ""
}

func jsonMethod(n *types.Named, name string, addressable bool) *types.Func {
	if sel := types.NewMethodSet(n).Lookup(n.Obj().Pkg(), name); sel != nil {
		f, _ := sel.Obj().(*types.Func)
		return f
	}
	if addressable {
		if sel := types.NewMethodSet(types.NewPointer(n)).Lookup(n.Obj().Pkg(), name); sel != nil {
			f, _ := sel.Obj().(*types.Func)
			return f
		}
	}
	return nil
}

type reachVisit struct {
	t           types.Type
	addressable bool
}

// refusals tells whether an encoder or decoder only refuses: from the
// loaded packages' bodies, or for one declared in another golib module,
// from that module's source, so a refusing type from go-oauth-server,
// go-capability or go-sso reached at a json site here is still reported.
type refusals struct {
	local map[*types.Func]bool
	golib map[string]bool // method full name -> refuses
}

func (r refusals) refuses(f *types.Func) bool {
	// A method of an instantiated generic type is looked up by its
	// declaration, which is what the bodies record.
	f = f.Origin()
	if refuses, ok := r.local[f]; ok {
		return refuses
	}
	return r.golib[f.FullName()]
}

// golibModule prefixes the import paths whose encoder bodies the json site
// check reads from source when the loaded packages import them.
const golibModule = "github.com/faustbrian/"

// golibBodies loads, from source, every golib package the loaded packages
// import directly or through other golib packages, and records whether
// each JSON or text method there only refuses.
//
// It fails closed: a golib package that does not load or type-check is an
// error, since its refusals would otherwise drop out of the check unseen.
func golibBodies(loaded []*packages.Package) (map[string]bool, error) {
	have := map[string]bool{}
	for _, p := range loaded {
		have[p.PkgPath] = true
	}
	wanted := func(pkgs []*packages.Package) []string {
		var out []string
		seen := map[string]bool{}
		for _, p := range pkgs {
			if p.Types == nil {
				continue
			}
			for _, imp := range p.Types.Imports() {
				path := imp.Path()
				if strings.HasPrefix(path, golibModule) && !have[path] && !seen[path] {
					seen[path] = true
					out = append(out, path)
				}
			}
		}
		return out
	}
	bodies := map[string]bool{}
	delegates := map[string]string{}
	for next := wanted(loaded); len(next) > 0; {
		for _, path := range next {
			have[path] = true
		}
		pkgs, err := packages.Load(&packages.Config{Mode: packages.NeedName | packages.NeedTypes | packages.NeedSyntax | packages.NeedTypesInfo}, next...)
		if err != nil {
			return nil, fmt.Errorf("loading golib packages for the json site check: %w", err)
		}
		for _, p := range pkgs {
			if len(p.Errors) > 0 || p.TypesInfo == nil || p.Types == nil {
				return nil, fmt.Errorf("loading golib package %s for the json site check: %v", p.PkgPath, p.Errors)
			}
			for _, file := range p.Syntax {
				for _, decl := range file.Decls {
					fn, ok := decl.(*ast.FuncDecl)
					if !ok || fn.Recv == nil {
						continue
					}
					switch fn.Name.Name {
					case "MarshalJSON", "MarshalText", "UnmarshalJSON", "UnmarshalText":
						if obj, ok := p.TypesInfo.Defs[fn.Name].(*types.Func); ok {
							bodies[obj.FullName()] = refusesOnly(fn, p.TypesInfo)
							if target := delegate(fn, p.TypesInfo); target != nil {
								delegates[obj.FullName()] = target.FullName()
							}
						}
					}
				}
			}
		}
		next = wanted(pkgs)
	}
	for name, target := range delegates {
		bodies[name] = bodies[target]
	}
	return bodies, nil
}
