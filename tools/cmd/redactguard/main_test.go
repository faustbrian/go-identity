package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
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
	all := "Format, LogValue, MarshalJSON, MarshalText"
	want := []string{
		keys + ".KeyBehindComplete holds a redacted value at Config (" + keys + ".KeyComplete) but does not redact Format",
		keys + ".KeyByPointer holds key material at Ring.Keys and writes it: it lacks " + all,
		keys + ".KeyHolder holds key material at key and writes it: it lacks " + all,
		keys + ".KeyLogged holds key material at SigningKey but lacks LogValue",
		keys + ".KeyNested holds key material at Inner.secret and writes it: it lacks " + all,
		keys + ".KeyRing holds key material at Keys and writes it: it lacks " + all,
		keys + ".RawHolder holds a redacted value at config (" + keys + ".KeyComplete) printed raw by fmt but does not redact Format",
		keys + ".RawHolder holds key material at config.SigningKey and writes it: it lacks " + all,
		keys + ".KeyService holds key material at key but lacks MarshalJSON, MarshalText",
		keys + ".keyState holds key material at secret and writes it: it lacks " + all,
	}
	slices.Sort(want)
	if !slices.Equal(findings, want) {
		t.Fatalf("findings:\n%s\nwant:\n%s", strings.Join(findings, "\n"), strings.Join(want, "\n"))
	}
	allow := allowlistFile(t, "[reviewed]", keys+".keyState row identifier, not a secret", keys+".KeyNested reviewed")
	findings, err = run(allow, "", []string{"./testdata/keys"})
	if err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(findings, func(f string) bool { return strings.Contains(f, "keyState") || strings.Contains(f, "KeyNested") }) {
		t.Fatalf("allowlisted key holders still reported:\n%s", strings.Join(findings, "\n"))
	}
}

func TestRunNeverBaselinesAPrintedKey(t *testing.T) {
	const keys = "github.com/faustbrian/go-identity/tools/cmd/redactguard/testdata/keys"
	allow := allowlistFile(t,
		"[baseline]", keys+".KeyService serves the redaction rules only",
		"[key-baseline]", keys+".KeyHolder prints its key", keys+".KeyLogged lacks only LogValue")
	findings, err := run(allow, "", []string{"./testdata/keys"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		keys + ".KeyHolder holds key material at key and writes it: it lacks Format, LogValue, MarshalJSON, MarshalText",
		"allowlist entry " + keys + ".KeyHolder in [key-baseline] exempts nothing",
		keys + ".KeyService holds key material at key but lacks MarshalJSON, MarshalText",
		"allowlist entry " + keys + ".KeyService in [baseline] exempts nothing",
	} {
		if !slices.Contains(findings, want) {
			t.Errorf("findings lack %q:\n%s", want, strings.Join(findings, "\n"))
		}
	}
	if slices.ContainsFunc(findings, func(f string) bool { return strings.Contains(f, "KeyLogged") }) {
		t.Fatalf("key-baselined gap still reported:\n%s", strings.Join(findings, "\n"))
	}
}

func TestRunKeepsTheKeyBaselineShrinkOnly(t *testing.T) {
	const keys = "github.com/faustbrian/go-identity/tools/cmd/redactguard/testdata/keys"
	current := allowlistFile(t, "[key-baseline]", keys+".KeyLogged gap", keys+".KeyService gap")
	introduced := allowlistFile(t, "[baseline]")
	shrunk := allowlistFile(t, "[key-baseline]", keys+".KeyLogged gap")
	grown := "baseline entry " + keys + ".KeyService in [key-baseline] is new; a baseline only shrinks, so list it under [reviewed]"
	for name, tc := range map[string]struct {
		base string
		want bool
	}{
		"base without the section": {introduced, false},
		"base with a smaller one":  {shrunk, true},
	} {
		t.Run(name, func(t *testing.T) {
			findings, err := run(current, tc.base, []string{"./testdata/keys"})
			if err != nil {
				t.Fatal(err)
			}
			if slices.Contains(findings, grown) != tc.want {
				t.Fatalf("grown finding present = %t, want %t:\n%s", !tc.want, tc.want, strings.Join(findings, "\n"))
			}
		})
	}
}
