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
	"regexp"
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
	list := newAllowlist()
	if allowlistPath != "" {
		var err error
		if list, err = readAllowlistFile(allowlistPath); err != nil {
			return nil, err
		}
	}
	var grown []string
	if baselinePath != "" {
		previous, err := readAllowlistFile(baselinePath)
		if err != nil {
			return nil, fmt.Errorf("base allowlist: %w", err)
		}
		grown = list.grownFrom(previous)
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
	var named, all []*types.Named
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
			if !ok || tn.IsAlias() {
				continue
			}
			if n, ok := tn.Type().(*types.Named); ok {
				all = append(all, n)
				if tn.Exported() {
					named = append(named, n)
				}
			}
		}
	}
	for fn, target := range delegates {
		bodies[fn] = bodies[target]
	}
	findings, err := check(named, all, list, bodies, pkgs)
	findings = append(findings, grown...)
	sort.Strings(findings)
	return findings, err
}

func readAllowlistFile(path string) (*allowlist, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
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

// Allowlist sections. [reviewed] exemptions were decided in review and
// cover every rule. [baseline] and [key-baseline] are the shrink-only gaps
// a rule started from: [baseline] for the redaction rules and
// [key-baseline] for the key-material rule's gaps. No section but
// [reviewed] exempts a key that a type prints or encodes.
const (
	sectionReviewed      = "[reviewed]"
	sectionBaseline      = "[baseline]"
	sectionKeyBaseline   = "[key-baseline]"
	sectionBytesBaseline = "[bytes-baseline]"
)

type allowlist struct {
	entries  map[string]map[string]bool // section -> type names
	sections map[string]bool            // sections whose header appears
	used     map[string]map[string]bool
	// fields lists, per section and type, the field paths an entry names
	// with fields=; fieldUsed marks those a finding used. An entry that
	// names fields clears only those paths and no rule type-wide.
	fields, fieldUsed map[string]map[string]map[string]bool
}

func newAllowlist() *allowlist {
	list := &allowlist{entries: map[string]map[string]bool{}, sections: map[string]bool{}, used: map[string]map[string]bool{}, fields: map[string]map[string]map[string]bool{}, fieldUsed: map[string]map[string]map[string]bool{}}
	for _, section := range []string{sectionReviewed, sectionBaseline, sectionKeyBaseline, sectionBytesBaseline} {
		list.entries[section] = map[string]bool{}
		list.used[section] = map[string]bool{}
		list.fields[section] = map[string]map[string]bool{}
		list.fieldUsed[section] = map[string]map[string]bool{}
	}
	return list
}

// exempt reports whether one of sections lists name type-wide, without
// fields=, and marks that entry used. The redaction and holder rules
// exempt this way.
func (l *allowlist) exempt(name string, sections ...string) bool {
	for _, section := range sections {
		if l.entries[section][name] && l.fields[section][name] == nil {
			l.used[section][name] = true
			return true
		}
	}
	return false
}

// exemptField reports whether name's entry in section names path in its
// fields=, and marks it used. The key-material rule and the json site
// check exempt this way; a type's name alone clears no field.
func (l *allowlist) exemptField(section, name, path string) bool {
	if !l.fields[section][name][path] {
		return false
	}
	l.fieldUsed[section][name][path] = true
	l.used[section][name] = true
	return true
}

// lookThrough lists the types the holder rule does not look through: the
// ones a type-wide entry exempts from the redaction rules.
func (l *allowlist) lookThrough() map[string]bool {
	names := map[string]bool{}
	for _, section := range []string{sectionReviewed, sectionBaseline} {
		for name := range l.entries[section] {
			if l.fields[section][name] == nil {
				names[name] = true
			}
		}
	}
	return names
}

// stale lists every entry, and every field path an entry names, that no
// finding used.
func (l *allowlist) stale() []string {
	var findings []string
	for section, names := range l.entries {
		for name := range names {
			if !l.used[section][name] {
				findings = append(findings, "allowlist entry "+name+" in "+section+" exempts nothing")
			}
		}
	}
	for section, names := range l.fields {
		for name, paths := range names {
			for path := range paths {
				if !l.fieldUsed[section][name][path] {
					findings = append(findings, "allowlist entry "+name+" in "+section+" field "+path+" exempts nothing")
				}
			}
		}
	}
	return findings
}

// grownFrom lists what a shrink-only section gained over the base's: an
// entry, or a field path in an entry, the base did not list. A section the
// base does not have is new and has nothing to compare.
func (l *allowlist) grownFrom(base *allowlist) []string {
	var findings []string
	for _, section := range []string{sectionBaseline, sectionKeyBaseline, sectionBytesBaseline} {
		if !base.sections[section] {
			continue
		}
		for name := range l.entries[section] {
			if !base.entries[section][name] {
				findings = append(findings, "baseline entry "+name+" in "+section+" is new; a baseline only shrinks, so list it under [reviewed]")
				continue
			}
			for path := range l.fields[section][name] {
				if !base.fields[section][name][path] {
					findings = append(findings, "baseline entry "+name+" in "+section+" field "+path+" is new; a baseline only shrinks")
				}
			}
		}
	}
	return findings
}

// readAllowlist reads "importpath.Type reason" lines under section headers.
// An entry may name the field paths it clears, as
// "importpath.Type fields=Path,Other.Path reason". In [reviewed] that
// makes it a key-rule entry, which clears only those paths and may sit
// beside a [baseline] line; a [reviewed] entry without fields clears the
// redaction rules type-wide and may not. [key-baseline] and
// [bytes-baseline] entries must name their paths, so a new field in a
// baselined type is reported. A name appears at most once per section.
func readAllowlist(r io.Reader) (*allowlist, error) {
	list := newAllowlist()
	section := ""
	scanner := bufio.NewScanner(r)
	for line := 1; scanner.Scan(); line++ {
		text := strings.TrimSpace(scanner.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		if strings.HasPrefix(text, "[") {
			if _, known := list.entries[text]; !known {
				return nil, fmt.Errorf("allowlist line %d names unknown section %s", line, text)
			}
			section = text
			list.sections[text] = true
			continue
		}
		name, reason, _ := strings.Cut(text, " ")
		if section == "" {
			return nil, fmt.Errorf("allowlist line %d lists %s outside a section", line, name)
		}
		var paths map[string]bool
		if rest, ok := strings.CutPrefix(reason, "fields="); ok {
			if section == sectionBaseline {
				return nil, fmt.Errorf("allowlist line %d names fields in [baseline]", line)
			}
			var names string
			names, reason, _ = strings.Cut(rest, " ")
			paths = map[string]bool{}
			for _, path := range strings.Split(names, ",") {
				if path == "" || paths[path] {
					return nil, fmt.Errorf("allowlist line %d names an empty or repeated field", line)
				}
				paths[path] = true
			}
		} else if section == sectionKeyBaseline || section == sectionBytesBaseline {
			return nil, fmt.Errorf("allowlist line %d lists %s in %s without fields", line, name, section)
		}
		if strings.TrimSpace(reason) == "" {
			return nil, fmt.Errorf("allowlist line %d names %s without a reason", line, name)
		}
		typeWideReviewed := func() bool {
			return list.entries[sectionReviewed][name] && list.fields[sectionReviewed][name] == nil
		}
		clash := list.entries[section][name] ||
			(section == sectionReviewed && paths == nil && list.entries[sectionBaseline][name]) ||
			(section == sectionBaseline && typeWideReviewed())
		if clash {
			return nil, fmt.Errorf("allowlist line %d repeats %s", line, name)
		}
		list.entries[section][name] = true
		if paths != nil {
			list.fields[section][name], list.fieldUsed[section][name] = paths, map[string]bool{}
		}
	}
	return list, scanner.Err()
}

// check applies the rules. bodies records, for each method declared in the
// loaded packages, whether its body only refuses.
func check(named, all []*types.Named, list *allowlist, bodies map[*types.Func]bool, pkgs []*packages.Package) ([]string, error) {
	var findings []string
	lookThrough := list.lookThrough()
	holderUsed := map[string]bool{}
	for _, n := range named {
		name := qualified(n)
		var own []string
		if formatPointer, redacted := formatter(n); redacted {
			own = redactionGaps(n, name, formatPointer, bodies)
		} else if path := holds(n, lookThrough, holderUsed); path != "" {
			own = []string{fmt.Sprintf("%s holds a redacted value at %s but does not redact Format", name, path)}
		}
		if len(own) > 0 && !list.exempt(name, sectionReviewed, sectionBaseline) {
			findings = append(findings, own...)
		}
	}
	// An allowlisted type that hid a redacted value from a holder is in use.
	for name := range holderUsed {
		list.exempt(name, sectionReviewed, sectionBaseline)
	}
	keys := keyChecker{bodies: bodies}
	for _, n := range all {
		name := qualified(n)
		for _, f := range keys.findings(n) {
			// A [reviewed] entry clears only the paths it names. Key
			// material found by name is the strict layer: a leak takes
			// that path, a gap may sit in [key-baseline]. Bytes found by
			// type alone may sit in [bytes-baseline] until classified.
			if list.exemptField(sectionReviewed, name, f.path) {
				continue
			}
			if f.named && !f.leak && list.exemptField(sectionKeyBaseline, name, f.path) {
				continue
			}
			if !f.named && list.exemptField(sectionBytesBaseline, name, f.path) {
				continue
			}
			findings = append(findings, f.String(name))
		}
	}
	sites, err := jsonSites(pkgs, bodies, list)
	if err != nil {
		return nil, err
	}
	findings = append(findings, sites...)
	findings = append(findings, list.stale()...)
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
	if !ok || len(ret.Results) == 0 || len(ret.Results) > 2 {
		return false
	}
	// An encoder returns nil and an error; a decoder, one error.
	if len(ret.Results) == 2 {
		if _, isNil := info.Uses[identOf(ret.Results[0])].(*types.Nil); !isNil {
			return false
		}
	}
	refusal := ret.Results[len(ret.Results)-1]
	if _, isNil := info.Uses[identOf(refusal)].(*types.Nil); isNil {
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
	ast.Inspect(refusal, func(node ast.Node) bool {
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

// keyName matches a field name that holds key material or a credential.
var keyName = regexp.MustCompile(`(?i)(key|keys|secret|secrets|pepper|peppers|hmac|salt|token|tokens|material|credential|credentials|password|passwords|passphrase|seed|bearer|otp|code|codes)$`)

// keyChecker applies the key-material rule. bodies records which declared
// encoders only refuse.
type keyChecker struct {
	bodies map[*types.Func]bool
}

// keyFinding is one field path of a type that holds key material (named)
// or raw bytes (found by type alone), with whether an output writes it
// today (leak) and which methods the type lacks.
type keyFinding struct {
	path, missing string
	named, leak   bool
}

func (f keyFinding) String(name string) string {
	what, kind := "bytes", "but lacks"
	if f.named {
		what = "key material"
	}
	if f.leak {
		kind = "and writes them: it lacks"
	}
	return fmt.Sprintf("%s holds %s at %s %s %s", name, what, f.path, kind, f.missing)
}

// findings reports every field path of a struct, exported or not, that
// holds key material or raw bytes where fmt or JSON would write them,
// unless the type redacts every output itself. Key material is a field
// named as a key or credential whose type is bytes or a string, or an
// array, slice or map of them; raw bytes are any other []byte or [N]byte
// field, whatever its name. Names never exempt a field. A path leaks when
// the type has no Format and fmt reaches it, or when the type's value has
// no refusing MarshalJSON and JSON reaches it.
func (k keyChecker) findings(n *types.Named) []keyFinding {
	paths := map[bool]map[string]bool{true: {}, false: {}} // named -> path set
	printed, encoded := map[string]bool{}, map[string]bool{}
	for _, named := range []bool{true, false} {
		for _, json := range []bool{false, true} {
			// The type's own hand-written encoder, if it does not refuse,
			// may write any field, unexported ones included.
			every := json && !k.refuses(n, "MarshalJSON", false) && k.declares(n)
			k.walk(n.Underlying(), "", false, json, false, every, named, map[keyVisit]bool{}, func(path string) {
				paths[named][path] = true
				if json {
					encoded[path] = true
				} else {
					printed[path] = true
				}
			})
		}
	}
	if len(paths[true]) == 0 && len(paths[false]) == 0 {
		return nil
	}
	var missing []string
	_, redacted := formatter(n)
	if !redacted {
		missing = append(missing, "Format")
	}
	if _, ok := encoder(n, "LogValue"); !ok {
		missing = append(missing, "LogValue")
	}
	refusesJSON := k.refuses(n, "MarshalJSON", false)
	for _, method := range []string{"MarshalJSON", "MarshalText"} {
		if !k.refuses(n, method, false) {
			missing = append(missing, method+" refusal")
		}
	}
	if len(missing) == 0 {
		return nil
	}
	var out []keyFinding
	for _, named := range []bool{true, false} {
		var sorted []string
		for path := range paths[named] {
			if !named && paths[true][path] {
				continue
			}
			sorted = append(sorted, path)
		}
		sort.Strings(sorted)
		for _, path := range sorted {
			leak := (!redacted && printed[path]) || (!refusesJSON && encoded[path])
			out = append(out, keyFinding{path: path, missing: strings.Join(missing, ", "), named: named, leak: leak})
		}
	}
	return out
}

// refuses reports whether n's method only refuses: a declared body that
// returns nil and an error, directly or through the type's own refusing
// encoder. A pointer-receiver method counts only for an addressable value,
// as encoding/json calls it; an encoder whose body is not in the loaded
// packages, or that writes anything, does not count.
func (k keyChecker) refuses(n *types.Named, method string, addressable bool) bool {
	if f := k.method(n, method, addressable); f != nil {
		return k.bodies[f.Origin()]
	}
	return false
}

// declares reports whether n's value has a JSON or text encoder declared
// in the loaded packages.
func (k keyChecker) declares(n *types.Named) bool {
	for _, name := range []string{"MarshalJSON", "MarshalText"} {
		if f := k.method(n, name, false); f != nil {
			if _, declared := k.bodies[f.Origin()]; declared {
				return true
			}
		}
	}
	return false
}

// method returns n's declared method, from the value method set or, for an
// addressable value, the pointer method set.
func (k keyChecker) method(n *types.Named, name string, addressable bool) *types.Func {
	if sel := types.NewMethodSet(n).Lookup(n.Obj().Pkg(), name); sel != nil {
		f, _ := sel.Obj().(*types.Func)
		return f
	}
	if !addressable {
		return nil
	}
	if sel := types.NewMethodSet(types.NewPointer(n)).Lookup(n.Obj().Pkg(), name); sel != nil {
		f, _ := sel.Obj().(*types.Func)
		return f
	}
	return nil
}

type keyVisit struct {
	t                types.Type
	raw, json, named bool
}

// walk calls add for every field path that printing t (json false) or
// encoding it (json true) would reach: key material when named, raw bytes
// otherwise. fmt follows value fields, arrays, slices and map values but
// not pointers or interfaces; a type that redacts Format answers for
// itself, except under an unexported field (raw), where fmt prints it
// field by field. JSON follows exported fields, embedded unexported
// structs, which it promotes, and pointers; it stops at a type whose
// MarshalJSON provably refuses for that value, and follows every field of
// a type whose own encoder does not, since that encoder may write any of
// them.
func (k keyChecker) walk(t types.Type, prefix string, raw, json, addressable, every, named bool, active map[keyVisit]bool, add func(string)) {
	t = types.Unalias(t)
	visit := keyVisit{t, raw, json, named}
	if active[visit] {
		return
	}
	active[visit] = true
	defer delete(active, visit)
	all := every
	if n, ok := t.(*types.Named); ok {
		if json {
			own := k.method(n, "MarshalJSON", addressable)
			if own == nil {
				own = k.method(n, "MarshalText", addressable)
			}
			if own != nil {
				refuses, declared := k.bodies[own.Origin()]
				// An encoder declared outside the loaded packages answers
				// to its own module's guard; one declared here that does
				// not refuse may write any field.
				if refuses || !declared {
					return
				}
				all = true
			}
		} else if _, redacted := formatter(n); redacted && !raw {
			return
		}
	}
	switch u := t.Underlying().(type) {
	case *types.Pointer:
		if json {
			k.walk(u.Elem(), prefix, raw, json, true, false, named, active, add)
		}
	case *types.Array:
		k.walk(u.Elem(), prefix, raw, json, addressable, false, named, active, add)
	case *types.Slice:
		k.walk(u.Elem(), prefix, raw, json, true, false, named, active, add)
	case *types.Map:
		k.walk(u.Elem(), prefix, raw, json, false, false, named, active, add)
	case *types.Struct:
		for i := range u.NumFields() {
			field := u.Field(i)
			path := prefix + "." + field.Name()
			if json && !field.Exported() && !all {
				if !field.Embedded() || !embeddedStruct(field.Type()) {
					continue
				}
				path = prefix // encoding/json promotes an embedded struct's fields
			}
			fieldRaw := raw || !field.Exported()
			if k.leaf(field, fieldRaw, json, named) {
				add(path[1:])
				continue
			}
			k.walk(field.Type(), path, fieldRaw, json, addressable, false, named, active, add)
		}
	}
}

func (k keyChecker) leaf(field *types.Var, raw, json, named bool) bool {
	bytes := k.shaped(field.Type(), raw, json, isByte)
	if named {
		return keyName.MatchString(field.Name()) && (bytes || k.shaped(field.Type(), raw, json, isString))
	}
	return bytes && !keyName.MatchString(field.Name())
}

// opaque reports whether n writes itself for the output in question.
func (k keyChecker) opaque(n *types.Named, raw, json bool) bool {
	if json {
		return k.refuses(n, "MarshalJSON", false)
	}
	_, redacted := formatter(n)
	return redacted && !raw
}

// shaped reports whether t is an element that elem accepts, as bytes need
// an array or slice of them, or an array, slice or map of such values,
// written without its own method.
func (k keyChecker) shaped(t types.Type, raw, json bool, elem func(types.Type) bool) bool {
	t = types.Unalias(t)
	if n, ok := t.(*types.Named); ok && k.opaque(n, raw, json) {
		return false
	}
	switch u := t.Underlying().(type) {
	case *types.Basic:
		return u.Kind() == types.String && elem(u)
	case *types.Pointer:
		return json && k.shaped(u.Elem(), raw, json, elem)
	case *types.Array:
		return elem(u.Elem()) || k.shaped(u.Elem(), raw, json, elem)
	case *types.Slice:
		return elem(u.Elem()) || k.shaped(u.Elem(), raw, json, elem)
	case *types.Map:
		return k.shaped(u.Elem(), raw, json, elem)
	}
	return false
}

func isByte(t types.Type) bool {
	b, ok := t.Underlying().(*types.Basic)
	return ok && b.Kind() == types.Byte
}

func isString(t types.Type) bool {
	b, ok := t.Underlying().(*types.Basic)
	return ok && b.Kind() == types.String
}

// embeddedStruct reports whether t is a struct or a pointer to one, whose
// fields encoding/json promotes when it is embedded.
func embeddedStruct(t types.Type) bool {
	if p, ok := t.Underlying().(*types.Pointer); ok {
		t = p.Elem()
	}
	_, ok := t.Underlying().(*types.Struct)
	return ok
}
