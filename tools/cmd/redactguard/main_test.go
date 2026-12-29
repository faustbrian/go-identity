package main

import (
	"go/types"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/tools/go/packages"
)

const fixture = "github.com/faustbrian/go-identity/tools/cmd/redactguard/testdata/fixture"

func allowlistFile(t *testing.T, lines ...string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "allowlist")
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRunReportsEveryRule(t *testing.T) {
	allow := allowlistFile(t,
		"# comment",
		"",
		"[reviewed]",
		fixture+"/inner.Receipt receipt carrying a redacted leaf",
		"[baseline]",
		fixture+".Mapped map of leaves kept for this test",
		fixture+".Plain nothing to exempt",
	)
	findings, err := run(allow, "", []string{"./testdata/fixture/..."})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"allowlist entry " + fixture + ".Plain in [baseline] exempts nothing",
		fixture + ".Aliased holds a redacted value at Leaf (" + fixture + "/inner.Secret) but does not redact Format",
		fixture + ".DelegatedEncoder.MarshalJSON does more than refuse with an error that reads nothing of the value",
		fixture + ".DelegatedEncoder.MarshalText does more than refuse with an error that reads nothing of the value",
		fixture + ".Hidden holds a redacted value at leaf (" + fixture + "/inner.Secret) printed raw by fmt but does not redact Format",
		fixture + ".Holder holds a redacted value at Items (" + fixture + "/inner.Secret) but does not redact Format",
		fixture + ".Nested holds a redacted value at Wrapper.Leaf (" + fixture + "/inner.Secret) but does not redact Format",
		fixture + ".NoEncoders redacts Format but has no MarshalJSON refusal",
		fixture + ".NoEncoders redacts Format but has no MarshalText refusal",
		fixture + ".PointerEncoders.MarshalJSON has a pointer receiver, so a value still encodes its fields",
		fixture + ".PointerEncoders.MarshalText has a pointer receiver, so a value still encodes its fields",
		fixture + ".PointerFormat: a pointer-receiver Format is skipped when a value is printed",
		fixture + ".ReadsValue.MarshalJSON does more than refuse with an error that reads nothing of the value",
		fixture + ".ReadsValue.MarshalText does more than refuse with an error that reads nothing of the value",
		fixture + ".RawService holds a redacted value at secret (" + fixture + "/inner.Secret) printed raw by fmt but does not redact Format",
		fixture + ".Token redacts Format but has no MarshalJSON refusal",
		fixture + ".Token redacts Format but has no MarshalText refusal",
		fixture + ".Wrapped holds a redacted value at Value.secret (" + fixture + "/inner.Secret) printed raw by fmt but does not redact Format",
		fixture + ".WrongBody.MarshalJSON does more than refuse with an error that reads nothing of the value",
		fixture + ".WrongBody.MarshalText does more than refuse with an error that reads nothing of the value",
	}
	slices.Sort(want)
	if !slices.Equal(findings, want) {
		t.Fatalf("findings:\n%s\nwant:\n%s", strings.Join(findings, "\n"), strings.Join(want, "\n"))
	}
}

func TestRunWithoutAllowlistFlagsTheReceiptPath(t *testing.T) {
	findings, err := run("", "", []string{"./testdata/fixture"})
	if err != nil {
		t.Fatal(err)
	}
	want := fixture + ".ThroughReceipt holds a redacted value at Receipt.Leaf (" + fixture + "/inner.Secret) but does not redact Format"
	if !slices.Contains(findings, want) {
		t.Fatalf("findings lack %q:\n%s", want, strings.Join(findings, "\n"))
	}
}

func TestRunRefusesBadInput(t *testing.T) {
	for name, tc := range map[string]struct {
		allowlist string
		patterns  []string
		want      string
	}{
		"no patterns":       {"", nil, "no package patterns"},
		"missing allowlist": {filepath.Join(t.TempDir(), "absent"), []string{"./testdata/fixture"}, "no such file"},
		"reasonless entry":  {allowlistFile(t, "[reviewed]", fixture+".Holder"), []string{"./testdata/fixture"}, "without a reason"},
		"repeated entry":    {allowlistFile(t, "[reviewed]", fixture+".Holder a", "[baseline]", fixture+".Holder b"), []string{"./testdata/fixture"}, "repeats"},
		"no section":        {allowlistFile(t, fixture+".Holder a"), []string{"./testdata/fixture"}, "outside a section"},
		"unknown section":   {allowlistFile(t, "[later]", fixture+".Holder a"), []string{"./testdata/fixture"}, "unknown section [later]"},
		"broken package":    {"", []string{"./testdata/absent"}, "loading packages"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := run(tc.allowlist, "", tc.patterns); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestRunKeepsTheBaselineShrinkOnly(t *testing.T) {
	current := allowlistFile(t, "[reviewed]", fixture+".Holder reviewed", "[baseline]", fixture+".Hidden kept", fixture+".Nested grown")
	previous := allowlistFile(t, "[baseline]", fixture+".Hidden kept", fixture+".Aliased removed since", "[reviewed]", fixture+".Nested reviewed before")
	findings, err := run(current, previous, []string{"./testdata/fixture"})
	if err != nil {
		t.Fatal(err)
	}
	grown := "baseline entry " + fixture + ".Nested in [baseline] is new; a baseline only shrinks, so list it under [reviewed]"
	var baselineFindings []string
	for _, finding := range findings {
		if strings.HasPrefix(finding, "baseline entry ") {
			baselineFindings = append(baselineFindings, finding)
		}
	}
	if !slices.Equal(baselineFindings, []string{grown}) {
		t.Fatalf("baseline findings = %q, want only %q", baselineFindings, grown)
	}
	if _, err := run(current, filepath.Join(t.TempDir(), "absent"), []string{"./testdata/fixture"}); err == nil || !strings.Contains(err.Error(), "base allowlist") {
		t.Fatalf("missing base allowlist error = %v", err)
	}
}

func TestRunFlagsUnredactedKeyMaterial(t *testing.T) {
	const keys = "github.com/faustbrian/go-identity/tools/cmd/redactguard/testdata/keys"
	findings, err := run("", "", []string{"./testdata/keys"})
	if err != nil {
		t.Fatal(err)
	}
	all := "Format, LogValue, MarshalJSON refusal, MarshalText refusal"
	encoders := "MarshalJSON refusal, MarshalText refusal"
	want := []string{
		keys + ".CustomEncoder holds key material at SigningKey and writes them: it lacks MarshalJSON refusal",
		keys + ".CustomEncoder.MarshalJSON does more than refuse with an error that reads nothing of the value",
		keys + ".Digests holds bytes at Digest and writes them: it lacks " + all,
		keys + ".KeyBehindComplete holds a redacted value at Config (" + keys + ".KeyComplete) but does not redact Format",
		keys + ".KeyByPointer holds key material at Ring.Keys and writes them: it lacks " + all,
		keys + ".KeyHolder holds key material at key and writes them: it lacks " + all,
		keys + ".KeyLogged holds key material at SigningKey but lacks LogValue",
		keys + ".KeyNested holds key material at Inner.secret and writes them: it lacks " + all,
		keys + ".KeyRing holds key material at Keys and writes them: it lacks " + all,
		keys + ".KeyService holds key material at key but lacks " + encoders,
		// F1: both layers run, and each reports its own path.
		keys + ".Mixed holds bytes at Lookup.Sum and writes them: it lacks " + all,
		keys + ".Mixed holds key material at ScopeKey and writes them: it lacks " + all,
		// N3: a pointer-receiver refusal does not cover a value.
		keys + ".PointerRefusal holds key material at SigningKey and writes them: it lacks " + encoders,
		keys + ".PointerRefusal.MarshalJSON has a pointer receiver, so a value still encodes its fields",
		keys + ".PointerRefusal.MarshalText has a pointer receiver, so a value still encodes its fields",
		// N4: JSON promotes an embedded unexported struct's fields.
		keys + ".Promoter holds key material at SigningKey and writes them: it lacks " + encoders,
		keys + ".Promoter holds key material at embeddedKey.SigningKey but lacks " + encoders,
		keys + ".PublicKeys holds key material at PublicKey and writes them: it lacks " + all,
		keys + ".RawHolder holds a redacted value at config (" + keys + ".KeyComplete) printed raw by fmt but does not redact Format",
		keys + ".RawHolder holds key material at config.SigningKey and writes them: it lacks " + all,
		keys + ".Sealed holds bytes at Blob and writes them: it lacks " + all,
		// N2: a hand-written encoder may write an unexported key.
		keys + ".UnexportedEncoder holds key material at signingKey and writes them: it lacks MarshalJSON refusal",
		keys + ".UsesGeneric holds a redacted value at G (" + keys + ".GenericKeyed) but does not redact Format",
		keys + ".GenericEncoder holds key material at signingKey and writes them: it lacks " + all,
		keys + ".UsesGenericEncoder holds key material at G.signingKey and writes them: it lacks " + all,
		keys + ".embeddedKey holds key material at SigningKey and writes them: it lacks " + all,
		keys + ".keyState holds key material at secret and writes them: it lacks " + all,
		keys + ".tokenState holds key material at token and writes them: it lacks " + all,
	}
	slices.Sort(want)
	if !slices.Equal(findings, want) {
		t.Fatalf("findings:\n%s\nwant:\n%s", strings.Join(findings, "\n"), strings.Join(want, "\n"))
	}
}

// TestRunExemptsKeyFindingsBySection pins which section may exempt which
// finding: [reviewed] only at the field paths its entry names,
// [key-baseline] only a named gap, [bytes-baseline] only bytes found by
// type, and [baseline] none.
func TestRunExemptsKeyFindingsBySection(t *testing.T) {
	const keys = "github.com/faustbrian/go-identity/tools/cmd/redactguard/testdata/keys"
	allow := allowlistFile(t,
		"[reviewed]",
		keys+".PublicKeys fields=PublicKey holds only public keys",
		keys+".Mixed fields=ScopeKey,Absent.Path ScopeKey is an identifier",
		keys+".tokenState its name alone clears nothing",
		"[baseline]", keys+".KeyService serves the redaction rules only",
		"[key-baseline]", keys+".KeyHolder fields=key prints its key", keys+".KeyLogged fields=SigningKey lacks only LogValue",
		"[bytes-baseline]", keys+".Sealed fields=Blob unclassified bytes", keys+".keyState fields=secret a named secret")
	findings, err := run(allow, "", []string{"./testdata/keys"})
	if err != nil {
		t.Fatal(err)
	}
	all := "Format, LogValue, MarshalJSON refusal, MarshalText refusal"
	for _, want := range []string{
		keys + ".KeyHolder holds key material at key and writes them: it lacks " + all,
		"allowlist entry " + keys + ".KeyHolder in [key-baseline] exempts nothing",
		keys + ".KeyService holds key material at key but lacks MarshalJSON refusal, MarshalText refusal",
		"allowlist entry " + keys + ".KeyService in [baseline] exempts nothing",
		keys + ".keyState holds key material at secret and writes them: it lacks " + all,
		"allowlist entry " + keys + ".keyState in [bytes-baseline] exempts nothing",
		keys + ".tokenState holds key material at token and writes them: it lacks " + all,
		"allowlist entry " + keys + ".tokenState in [reviewed] exempts nothing",
		keys + ".Mixed holds bytes at Lookup.Sum and writes them: it lacks " + all,
		"allowlist entry " + keys + ".Mixed in [reviewed] field Absent.Path exempts nothing",
	} {
		if !slices.Contains(findings, want) {
			t.Errorf("findings lack %q:\n%s", want, strings.Join(findings, "\n"))
		}
	}
	for _, exempt := range []string{"KeyLogged ", "PublicKeys ", "Sealed ", "Mixed holds key material"} {
		if slices.ContainsFunc(findings, func(f string) bool { return strings.Contains(f, "keys."+exempt) }) {
			t.Errorf("exempt %s still reported:\n%s", exempt, strings.Join(findings, "\n"))
		}
	}
}

func TestRunRefusesBadReviewedFields(t *testing.T) {
	const keys = "github.com/faustbrian/go-identity/tools/cmd/redactguard/testdata/keys"
	for name, tc := range map[string]struct {
		lines []string
		want  string
	}{
		"fields in baseline":              {[]string{"[baseline]", keys + ".Mixed fields=ScopeKey reason"}, "names fields in [baseline]"},
		"baseline without fields":         {[]string{"[bytes-baseline]", keys + ".Sealed reason"}, "without fields"},
		"repeated field":                  {[]string{"[reviewed]", keys + ".Mixed fields=ScopeKey,ScopeKey reason"}, "empty or repeated field"},
		"fields without reason":           {[]string{"[reviewed]", keys + ".Mixed fields=ScopeKey"}, "without a reason"},
		"type-wide reviewed and baseline": {[]string{"[reviewed]", keys + ".Mixed reason", "[baseline]", keys + ".Mixed gap"}, "repeats"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := run(allowlistFile(t, tc.lines...), "", []string{"./testdata/keys"}); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestRunKeepsTheKeyBaselinesShrinkOnly(t *testing.T) {
	const keys = "github.com/faustbrian/go-identity/tools/cmd/redactguard/testdata/keys"
	current := allowlistFile(t, "[key-baseline]", keys+".KeyLogged fields=SigningKey gap", keys+".KeyService fields=key gap", "[bytes-baseline]", keys+".Sealed fields=Blob,Extra bytes", keys+".Digests fields=Digest bytes")
	introduced := allowlistFile(t, "[baseline]")
	shrunk := allowlistFile(t, "[key-baseline]", keys+".KeyLogged fields=SigningKey gap", "[bytes-baseline]", keys+".Sealed fields=Blob bytes")
	grown := []string{
		"baseline entry " + keys + ".Digests in [bytes-baseline] is new; a baseline only shrinks, so list it under [reviewed]",
		"baseline entry " + keys + ".KeyService in [key-baseline] is new; a baseline only shrinks, so list it under [reviewed]",
		"baseline entry " + keys + ".Sealed in [bytes-baseline] field Extra is new; a baseline only shrinks",
	}
	for name, tc := range map[string]struct {
		base string
		want bool
	}{
		"base without the sections": {introduced, false},
		"base with smaller ones":    {shrunk, true},
	} {
		t.Run(name, func(t *testing.T) {
			findings, err := run(current, tc.base, []string{"./testdata/keys"})
			if err != nil {
				t.Fatal(err)
			}
			for _, g := range grown {
				if slices.Contains(findings, g) != tc.want {
					t.Fatalf("finding %q present = %t, want %t:\n%s", g, !tc.want, tc.want, strings.Join(findings, "\n"))
				}
			}
		})
	}
}

func TestRunFailsJSONSitesThatReachARefusal(t *testing.T) {
	const sites = "github.com/faustbrian/go-identity/tools/cmd/redactguard/testdata/jsonsites"
	allow := allowlistFile(t, "[reviewed]", sites+".Cleared fields=json:S S is never set where Cleared is encoded", sites+".Twice fields=json:A A is never set where Twice is encoded")
	findings, err := run(allow, "", []string{"./testdata/jsonsites"})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range findings {
		if strings.Contains(f, "refuses JSON") {
			got = append(got, f)
		}
	}
	want := []string{
		"testdata/jsonsites/sites.go:42: Marshal(" + sites + ".Holder) reaches a type that refuses JSON at Inner.S (" + sites + ".Secret)",
		"testdata/jsonsites/sites.go:46: canonical(*" + sites + ".Holder) reaches a type that refuses JSON at Inner.S (" + sites + ".Secret)",
		"testdata/jsonsites/sites.go:48: Unmarshal(*" + sites + ".Secret) reaches a type that refuses JSON at (" + sites + ".Secret)",
		// A1: clearing A leaves B, and a value visit leaves the pointer.
		"testdata/jsonsites/sites.go:71: Marshal(" + sites + ".Twice) reaches a type that refuses JSON at B (" + sites + ".Secret)",
		"testdata/jsonsites/sites.go:72: Marshal(" + sites + ".ValueThenPointer) reaches a type that refuses JSON at P (" + sites + ".PointerSecret)",
		// A method of an instantiated generic type is found by its origin.
		"testdata/jsonsites/sites.go:84: Marshal(" + sites + ".Boxed) reaches a type that refuses JSON at B (" + sites + ".Box)",
		// A helper method on an instantiated generic type is a sink by
		// its origin.
		"testdata/jsonsites/sites.go:97: encode(" + sites + ".Holder) reaches a type that refuses JSON at Inner.S (" + sites + ".Secret)",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("site findings:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if slices.ContainsFunc(got, func(f string) bool { return strings.Contains(f, "Cleared") }) {
		t.Fatalf("cleared field still reported:\n%s", strings.Join(got, "\n"))
	}
	// F2: the key-rule entry clears its json field, not the holder rule.
	holder := sites + ".Cleared holds a redacted value at S (" + sites + ".Secret) but does not redact Format"
	if !slices.Contains(findings, holder) {
		t.Fatalf("fields= entry cleared the holder rule:\n%s", strings.Join(findings, "\n"))
	}
}

// TestRunKeepsRedactionGapsBesideKeyFields pins F2: a [reviewed] entry
// with fields= clears only those key-rule paths. The type's redaction gaps
// still need [baseline], which may list it alongside.
func TestRunKeepsRedactionGapsBesideKeyFields(t *testing.T) {
	const keys = "github.com/faustbrian/go-identity/tools/cmd/redactguard/testdata/keys"
	gap := keys + ".PointerRefusal.MarshalJSON has a pointer receiver, so a value still encodes its fields"
	keyOnly := allowlistFile(t, "[reviewed]", keys+".PointerRefusal fields=SigningKey reviewed key field")
	findings, err := run(keyOnly, "", []string{"./testdata/keys"})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(findings, gap) {
		t.Fatalf("fields= entry cleared a redaction gap:\n%s", strings.Join(findings, "\n"))
	}
	both := allowlistFile(t, "[reviewed]", keys+".PointerRefusal fields=SigningKey reviewed key field", "[baseline]", keys+".PointerRefusal tracked gap")
	if findings, err = run(both, "", []string{"./testdata/keys"}); err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(findings, func(f string) bool { return strings.Contains(f, "keys.PointerRefusal") }) {
		t.Fatalf("PointerRefusal still reported:\n%s", strings.Join(findings, "\n"))
	}
}

// TestRunStopsAtAnotherPackagesEncoder pins the boundary: an encoder whose
// body is outside the loaded packages answers to that package's guard, so
// the importer's walk stops there. Loading the package makes it a finding.
func TestRunStopsAtAnotherPackagesEncoder(t *testing.T) {
	const boundary = "github.com/faustbrian/go-identity/tools/cmd/redactguard/testdata/boundary"
	findings, err := run("", "", []string{"./testdata/boundary/outer"})
	if err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(findings, func(f string) bool { return strings.Contains(f, "outer.Config") }) {
		t.Fatalf("walk crossed another package's encoder:\n%s", strings.Join(findings, "\n"))
	}
	if findings, err = run("", "", []string{"./testdata/boundary/..."}); err != nil {
		t.Fatal(err)
	}
	want := boundary + "/outer.Config holds key material at Signer.key and writes them: it lacks Format, LogValue, MarshalJSON refusal, MarshalText refusal"
	if !slices.Contains(findings, want) {
		t.Fatalf("loaded encoder that writes no refusal not followed; want %q in:\n%s", want, strings.Join(findings, "\n"))
	}
}

// TestRunFollowsRefusersIntoOtherGolibModules pins A2: a json site that
// reaches a refusing type declared in another golib package is reported
// although that package is not among the patterns.
func TestRunFollowsRefusersIntoOtherGolibModules(t *testing.T) {
	const golib = "github.com/faustbrian/go-identity/tools/cmd/redactguard/testdata/golibsites"
	findings, err := run("", "", []string{"./testdata/golibsites/site"})
	if err != nil {
		t.Fatal(err)
	}
	want := "testdata/golibsites/site/site.go:14: Marshal(" + golib + "/site.Holder) reaches a type that refuses JSON at Upstream (" + golib + "/refuser.Config)"
	if !slices.Contains(findings, want) {
		t.Fatalf("findings lack %q:\n%s", want, strings.Join(findings, "\n"))
	}
}

// TestRunCoversGenericKeyHolders pins that methods declared on a generic
// type are found for its instantiations: GenericKeyed[int]'s refusal
// covers UsesGeneric, and GenericEncoder[int]'s encoder, which writes its
// key, makes UsesGenericEncoder a leak.
func TestRunCoversGenericKeyHolders(t *testing.T) {
	findings, err := run("", "", []string{"./testdata/keys"})
	if err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(findings, func(f string) bool { return strings.Contains(f, "keys.UsesGeneric holds key material") }) {
		t.Fatalf("generic refusal not recognised:\n%s", strings.Join(findings, "\n"))
	}
	// A generic type's own encoder is found by its origin, so one that
	// writes its key makes every holder of an instantiation a leak.
	want := "github.com/faustbrian/go-identity/tools/cmd/redactguard/testdata/keys.UsesGenericEncoder holds key material at G.signingKey and writes them: it lacks Format, LogValue, MarshalJSON refusal, MarshalText refusal"
	if !slices.Contains(findings, want) {
		t.Fatalf("findings lack %q:\n%s", want, strings.Join(findings, "\n"))
	}
}

// TestGolibBodiesFailsClosed pins that a golib package that does not load
// fails the guard instead of dropping its refusals from the json site
// check.
func TestGolibBodiesFailsClosed(t *testing.T) {
	missing := types.NewPackage("github.com/faustbrian/redactguard-missing-module/absent", "absent")
	root := types.NewPackage("example.test/root", "root")
	root.SetImports([]*types.Package{missing})
	_, err := golibBodies([]*packages.Package{{PkgPath: "example.test/root", Types: root}})
	if err == nil || !strings.Contains(err.Error(), "json site check") {
		t.Fatalf("error = %v, want a failed golib load", err)
	}
}
