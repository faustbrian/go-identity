// Command redactguard checks that redacted values cannot be written out
// another way. A type redacts when it implements fmt.Formatter. It fails
// when a redacted type lacks a refusing MarshalJSON or MarshalText, when a
// receiver kind lets a value bypass the redaction, when a refusal does more
// than return an error that reads nothing of the value, or when an exported
// struct holds a redacted value without redacting Format itself: in an
// exported field, or as a value under an unexported field that fmt prints
// raw.
//
// Usage: redactguard -allowlist FILE [-baseline-from FILE] PATTERN...
//
// Each allowlist line is "importpath.Type reason", under a [reviewed] or a
// [baseline] header. A listed type is exempt and is not looked through, so
// a receipt can carry redacted values. An entry that exempts nothing is
// stale and fails the check, as does an entry without a reason. The
// baseline only shrinks: with -baseline-from naming the allowlist of the
// change's base, a [baseline] entry the base did not list fails, so a new
// exemption goes under [reviewed], where review sees it.
package main

import (
	"bufio"
	"flag"
	"fmt"
	"go/ast"
	"go/types"
	"io"
	"os"
	"sort"
	"strings"

	"golang.org/x/tools/go/packages"
)

func main() {
	allowlist := flag.String("allowlist", "", "file of importpath.Type reason lines")
	baselineFrom := flag.String("baseline-from", "", "the base's allowlist, whose [baseline] the current one may only shrink")
	flag.Parse()
	findings, err := run(*allowlist, *baselineFrom, flag.Args())
	if err != nil {
		fmt.Fprintln(os.Stderr, "redactguard:", err)
		os.Exit(2)
	}
	for _, finding := range findings {
		fmt.Println(finding)
	}
	if len(findings) > 0 {
		os.Exit(1)
	}
}

func run(allowlistPath, baselinePath string, patterns []string) ([]string, error) {
	if len(patterns) == 0 {
		return nil, fmt.Errorf("no package patterns")
	}
	allowed, baseline := map[string]bool{}, map[string]bool{}
	if allowlistPath != "" {
		var err error
		if allowed, baseline, err = readAllowlistFile(allowlistPath); err != nil {
			return nil, err
		}
	}
	var grown []string
	if baselinePath != "" {
		_, previous, err := readAllowlistFile(baselinePath)
		if err != nil {
			return nil, fmt.Errorf("base allowlist: %w", err)
		}
		for name := range baseline {
			if !previous[name] {
				grown = append(grown, "baseline entry "+name+" is new; the baseline only shrinks, so list it under [reviewed]")
			}
		}
	}
	pkgs, err := packages.Load(&packages.Config{Mode: packages.NeedName | packages.NeedTypes | packages.NeedSyntax | packages.NeedTypesInfo}, patterns...)
	if err != nil {
		return nil, err
	}
	var loadErrors []string
	packages.Visit(pkgs, nil, func(p *packages.Package) {
		for _, e := range p.Errors {
			loadErrors = append(loadErrors, e.Error())
		}
	})
	if len(loadErrors) > 0 {
		return nil, fmt.Errorf("loading packages: %s", strings.Join(loadErrors, "; "))
	}
	if len(pkgs) == 0 {
		return nil, fmt.Errorf("patterns matched no packages")
	}
	var named []*types.Named
	bodies := map[*types.Func]bool{}
	delegates := map[*types.Func]*types.Func{}
	for _, p := range pkgs {
		for _, file := range p.Syntax {
			for _, decl := range file.Decls {
				if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv != nil {
					if obj, ok := p.TypesInfo.Defs[fn.Name].(*types.Func); ok {
						bodies[obj] = refusesOnly(fn, p.TypesInfo)
						if target := delegate(fn, p.TypesInfo); target != nil {
							delegates[obj] = target
						}
					}
				}
			}
		}
		scope := p.Types.Scope()
		for _, name := range scope.Names() {
			tn, ok := scope.Lookup(name).(*types.TypeName)
			if !ok || !tn.Exported() || tn.IsAlias() {
				continue
			}
			if n, ok := tn.Type().(*types.Named); ok {
				named = append(named, n)
			}
		}
	}
	for fn, target := range delegates {
		bodies[fn] = bodies[target]
	}
	findings, err := check(named, allowed, bodies)
	findings = append(findings, grown...)
	sort.Strings(findings)
	return findings, err
}

func readAllowlistFile(path string) (allowed, baseline map[string]bool, err error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer file.Close()
	return readAllowlist(file)
}

// delegate returns the encoder fn's body hands off to when the body is
// exactly "return recv.MarshalJSON()" or "return recv.MarshalText()" on
// its own receiver, as a text refusal that reuses the JSON one does.
func delegate(fn *ast.FuncDecl, info *types.Info) *types.Func {
	if fn.Body == nil || len(fn.Body.List) != 1 || len(fn.Recv.List) != 1 || len(fn.Recv.List[0].Names) != 1 {
		return nil
	}
	ret, ok := fn.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 {
		return nil
	}
	call, ok := ret.Results[0].(*ast.CallExpr)
	if !ok || len(call.Args) != 0 {
		return nil
	}
	selector, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || (selector.Sel.Name != "MarshalJSON" && selector.Sel.Name != "MarshalText") || selector.Sel.Name == fn.Name.Name {
		return nil
	}
	receiver, ok := selector.X.(*ast.Ident)
	if !ok || info.Uses[receiver] != info.Defs[fn.Recv.List[0].Names[0]] {
		return nil
	}
	target, _ := info.Uses[selector.Sel].(*types.Func)
	return target
}

// readAllowlist returns every listed type and, separately, those under
// [baseline].
func readAllowlist(r io.Reader) (allowed, baseline map[string]bool, err error) {
	allowed, baseline = map[string]bool{}, map[string]bool{}
	section := ""
	scanner := bufio.NewScanner(r)
	for line := 1; scanner.Scan(); line++ {
		text := strings.TrimSpace(scanner.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		if strings.HasPrefix(text, "[") {
			if text != "[reviewed]" && text != "[baseline]" {
				return nil, nil, fmt.Errorf("allowlist line %d names unknown section %s", line, text)
			}
			section = text
			continue
		}
		name, reason, _ := strings.Cut(text, " ")
		if section == "" {
			return nil, nil, fmt.Errorf("allowlist line %d lists %s outside a section", line, name)
		}
		if strings.TrimSpace(reason) == "" {
			return nil, nil, fmt.Errorf("allowlist line %d names %s without a reason", line, name)
		}
		if allowed[name] {
			return nil, nil, fmt.Errorf("allowlist line %d repeats %s", line, name)
		}
		allowed[name] = true
		if section == "[baseline]" {
			baseline[name] = true
		}
	}
	return allowed, baseline, scanner.Err()
}

// check applies the rules. bodies records, for each method declared in the
// loaded packages, whether its body only refuses.
func check(named []*types.Named, allowed map[string]bool, bodies map[*types.Func]bool) ([]string, error) {
	used := map[string]bool{}
	var findings []string
	for _, n := range named {
		name := qualified(n)
		var own []string
		if formatPointer, redacted := formatter(n); redacted {
			own = redactionGaps(n, name, formatPointer, bodies)
		} else if path := holds(n, allowed, used); path != "" {
			own = []string{fmt.Sprintf("%s holds a redacted value at %s but does not redact Format", name, path)}
		}
		if len(own) == 0 {
			continue
		}
		if allowed[name] {
			used[name] = true
			continue
		}
		findings = append(findings, own...)
	}
	for name := range allowed {
		if !used[name] {
			findings = append(findings, "allowlist entry "+name+" exempts nothing")
		}
	}
	sort.Strings(findings)
	return findings, nil
}

// redactionGaps lists how a value of a Format-redacted type could still be
// written out. A type with nothing to print, such as a service with only
// unexported fields, needs no encoders.
func redactionGaps(n *types.Named, name string, formatPointer bool, bodies map[*types.Func]bool) []string {
	if !hasData(n) {
		return nil
	}
	var gaps []string
	if formatPointer {
		gaps = append(gaps, name+": a pointer-receiver Format is skipped when a value is printed")
	}
	for _, method := range []string{"MarshalJSON", "MarshalText"} {
		pointer, ok := encoder(n, method)
		switch {
		case !ok:
			gaps = append(gaps, fmt.Sprintf("%s redacts Format but has no %s refusal", name, method))
		case pointer && !formatPointer:
			gaps = append(gaps, fmt.Sprintf("%s.%s has a pointer receiver, so a value still encodes its fields", name, method))
		default:
			obj, _, _ := types.LookupFieldOrMethod(n, true, nil, method)
			if refuses, declared := bodies[obj.(*types.Func)]; declared && !refuses {
				gaps = append(gaps, fmt.Sprintf("%s.%s does more than refuse with an error that reads nothing of the value", name, method))
			}
		}
	}
	return gaps
}

func qualified(n *types.Named) string {
	if n.Obj().Pkg() == nil {
		return n.Obj().Name()
	}
	return n.Obj().Pkg().Path() + "." + n.Obj().Name()
}

// formatter reports whether t or *t has a fmt.Formatter Format method and
// whether only the pointer has it.
func formatter(t types.Type) (pointer, ok bool) {
	if hasFormat(t) {
		return false, true
	}
	if _, isPointer := t.(*types.Pointer); !isPointer && hasFormat(types.NewPointer(t)) {
		return true, true
	}
	return false, false
}

func hasFormat(t types.Type) bool {
	selection := types.NewMethodSet(t).Lookup(nil, "Format")
	if selection == nil {
		return false
	}
	params := selection.Obj().Type().(*types.Signature).Params()
	return params.Len() == 2 && params.At(0).Type().String() == "fmt.State" && params.At(1).Type().String() == "rune"
}

func encoder(t types.Type, method string) (pointer, ok bool) {
	set := types.NewMethodSet(t)
	if set.Lookup(nil, method) != nil {
		return false, true
	}
	if types.NewMethodSet(types.NewPointer(t)).Lookup(nil, method) != nil {
		return true, true
	}
	return false, false
}

// hasData reports whether printing a value can show anything: a struct
// with an exported field, or any non-struct type.
func hasData(t types.Type) bool {
	st, ok := t.Underlying().(*types.Struct)
	if !ok {
		return true
	}
	for i := range st.NumFields() {
		if st.Field(i).Exported() {
			return true
		}
	}
	return false
}

// holds finds a redacted type reachable from t's fields: through exported
// fields, which JSON and fmt follow, or as a value under an unexported
// field, which fmt prints raw without calling its Format. It does not look
// through allowlisted types, and marks one used when it hid a redacted
// value.
func holds(t types.Type, allowed, used map[string]bool) string {
	st, ok := t.Underlying().(*types.Struct)
	if !ok {
		return ""
	}
	for i := range st.NumFields() {
		field := st.Field(i)
		if field.Exported() {
			if path := reach(field.Type(), allowed, used, map[types.Type]bool{}); path != "" {
				return field.Name() + path
			}
		}
		if path := printed(field.Type(), field.Exported(), allowed, used, map[types.Type]bool{}); path != "" {
			return field.Name() + path + " printed raw by fmt"
		}
	}
	return ""
}

// opaque reports whether fmt's raw form of t shows only addresses: every
// field is a pointer, interface, function, channel or itself opaque, as in
// a key that keeps its material behind a pointer.
func opaque(t types.Type, seen map[types.Type]bool) bool {
	t = types.Unalias(t)
	if seen[t] {
		return true
	}
	seen[t] = true
	switch u := t.Underlying().(type) {
	case *types.Pointer, *types.Interface, *types.Signature, *types.Chan:
		return true
	case *types.Basic:
		return u.Kind() == types.UnsafePointer
	case *types.Struct:
		for i := range u.NumFields() {
			if !opaque(u.Field(i).Type(), seen) {
				return false
			}
		}
		return true
	}
	return false
}

// printed follows what fmt prints for a struct field: a redacted value under
// an unexported field is printed field by field, while a pointer below the
// top level prints only its address and an interface is not known.
func printed(t types.Type, exported bool, allowed, used map[string]bool, seen map[types.Type]bool) string {
	t = types.Unalias(t)
	if seen[t] {
		return ""
	}
	seen[t] = true
	if n, ok := t.(*types.Named); ok {
		if _, redacted := formatter(n); redacted {
			if exported || opaque(n.Underlying(), map[types.Type]bool{}) {
				return ""
			}
			return " (" + qualified(n) + ")"
		}
		if allowed[qualified(n)] {
			if printed(n.Underlying(), exported, map[string]bool{}, map[string]bool{}, map[types.Type]bool{}) != "" {
				used[qualified(n)] = true
			}
			return ""
		}
	}
	switch u := t.Underlying().(type) {
	case *types.Slice:
		return printed(u.Elem(), exported, allowed, used, seen)
	case *types.Array:
		return printed(u.Elem(), exported, allowed, used, seen)
	case *types.Map:
		if path := printed(u.Key(), exported, allowed, used, seen); path != "" {
			return path
		}
		return printed(u.Elem(), exported, allowed, used, seen)
	case *types.Struct:
		for i := range u.NumFields() {
			field := u.Field(i)
			if path := printed(field.Type(), exported && field.Exported(), allowed, used, seen); path != "" {
				return "." + field.Name() + path
			}
		}
	}
	return ""
}

func reach(t types.Type, allowed, used map[string]bool, seen map[types.Type]bool) string {
	t = types.Unalias(t)
	if seen[t] {
		return ""
	}
	seen[t] = true
	if n, ok := t.(*types.Named); ok {
		if _, redacted := formatter(n); redacted {
			return " (" + qualified(n) + ")"
		}
		if allowed[qualified(n)] {
			if reach(n.Underlying(), map[string]bool{}, map[string]bool{}, map[types.Type]bool{}) != "" {
				used[qualified(n)] = true
			}
			return ""
		}
	}
	switch u := t.Underlying().(type) {
	case *types.Pointer:
		return reach(u.Elem(), allowed, used, seen)
	case *types.Slice:
		return reach(u.Elem(), allowed, used, seen)
	case *types.Array:
		return reach(u.Elem(), allowed, used, seen)
	case *types.Map:
		if path := reach(u.Key(), allowed, used, seen); path != "" {
			return path
		}
		return reach(u.Elem(), allowed, used, seen)
	case *types.Struct:
		for i := range u.NumFields() {
			field := u.Field(i)
			if field.Exported() {
				if path := reach(field.Type(), allowed, used, seen); path != "" {
					return "." + field.Name() + path
				}
			}
		}
	}
	return ""
}

// refusesOnly reports whether fn's body is exactly "return nil, err" with
// an error that reads neither the receiver nor a parameter, so the method
// refuses without encoding the value. Packages here refuse with their own
// sentinels, error values or constructors, so no single sentinel is named.
func refusesOnly(fn *ast.FuncDecl, info *types.Info) bool {
	if fn.Body == nil || len(fn.Body.List) != 1 {
		return false
	}
	ret, ok := fn.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 2 {
		return false
	}
	if _, isNil := info.Uses[identOf(ret.Results[0])].(*types.Nil); !isNil {
		return false
	}
	if _, isNil := info.Uses[identOf(ret.Results[1])].(*types.Nil); isNil {
		return false
	}
	inputs := map[types.Object]bool{}
	for _, list := range []*ast.FieldList{fn.Recv, fn.Type.Params} {
		if list == nil {
			continue
		}
		for _, field := range list.List {
			for _, name := range field.Names {
				inputs[info.Defs[name]] = true
			}
		}
	}
	reads := false
	ast.Inspect(ret.Results[1], func(node ast.Node) bool {
		if ident, ok := node.(*ast.Ident); ok && inputs[info.Uses[ident]] {
			reads = true
		}
		return !reads
	})
	return !reads
}

func identOf(expr ast.Expr) *ast.Ident {
	switch e := expr.(type) {
	case *ast.Ident:
		return e
	case *ast.SelectorExpr:
		return e.Sel
	}
	return nil
}
