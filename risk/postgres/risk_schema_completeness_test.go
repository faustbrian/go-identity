package postgres

import (
	"context"
	"crypto/md5"
	"encoding/hex"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

// riskCompletenessProbe is the schema every source is loaded into; its quoted
// identifier is replaced back with @schema@ before names and bodies compare.
const riskCompletenessProbe = "vet_probe"

// riskCompletenessSources constructs every exported migration source of this
// package. A chained source also loads its bases.
func riskCompletenessSources() []migrations.Source {
	const s = riskCompletenessProbe
	issuance := IssuanceIDMigrationSource{Base: MigrationSource{Schema: s, Version: 20}, Version: 21}
	reservation := ReservationMigrationSource{Base: issuance, Version: 22}
	counter := CounterMigrationSource{Base: reservation, Version: 23}
	lockout := LockoutMigrationSource{Base: counter, Version: 24}
	lockoutState := LockoutStateMigrationSource{Base: lockout, Version: 25}
	velocity := VelocityMigrationSource{Base: counter, Version: 24}
	intent := VelocityIntentMigrationSource{Base: velocity, Version: 25}
	integrity := VelocityIntegrityMigrationSource{Base: intent, Version: 26}
	replay := VelocityReplayMigrationSource{Base: integrity, Version: 27}
	applied := VelocityAppliedMigrationSource{Base: replay, Version: 28}
	coverage := VelocityCoverageMigrationSource{Base: applied, Version: 29}
	publication := VelocityPublicationMigrationSource{Base: coverage, Version: 30}
	activation := VelocityActivationMigrationSource{Base: publication, Version: 31}
	lifecycle := VelocityPublicationLifecycleMigrationSource{Base: activation, Version: 32}
	return []migrations.Source{
		MigrationSource{Schema: s, Version: 20}, issuance, reservation, counter, lockout, lockoutState,
		LockoutTransitionMigrationSource{Base: lockoutState, Version: 26},
		velocity, intent, integrity, replay, applied, coverage, publication, activation, lifecycle,
		VelocityReplayCompletionMigrationSource{Base: lifecycle, Version: 35},
		VelocityUnavailableLifecycleMigrationSource{Base: lifecycle, Version: 37},
		CounterKeyVersionMigrationSource{Schema: s, Version: 1},
		DurableCounterMigrationSource{Schema: s, Version: 1},
		EmailChangeCounterMigrationSource{Schema: s, Version: 1},
		MFACompletionCounterMigrationSource{Schema: s, Version: 1},
		MFAOTPCompletionCounterMigrationSource{Schema: s, Version: 1},
		MFALoginSendCounterMigrationSource{Schema: s, Version: 1},
		MFARecoveryCounterMigrationSource{Schema: s, Version: 1},
		PasskeySignupCounterMigrationSource{Schema: s, Version: 1},
		TrustedDeviceUseCounterMigrationSource{Schema: s, Version: 1},
		VerificationCounterMigrationSource{Schema: s, Version: 1},
		RequiredPasswordChangeCounterMigrationSource{Schema: s, WindowsVersion: 1, SnapshotsVersion: 2},
		CaptchaMigrationSource{Schema: s, Version: 1},
		CaptchaScopeMigrationSource{Schema: s, Version: 1},
		CaptchaUseMigrationSource{Schema: s, Version: 1},
		CaptchaSiteAuthorityMigrationSource{Schema: s, Version: 1},
		CaptchaSiteConfigurationMigrationSource{Schema: s, Version: 1},
		CaptchaSiteConfigurationSuccessorMigrationSource{Schema: s, Version: 1, ValidationVersion: 2},
		CaptchaSiteSecretMigrationSource{Schema: s, Version: 1},
		HIBPConfigurationMigrationSource{Schema: s, Version: 1},
		HIBPCacheResetMigrationSource{Schema: s, Version: 1},
		RiskPolicyMigrationSource{Schema: s, Version: 1},
		GlobalCompromiseCheckpointMigrationSource{Schema: s, Version: 1},
	}
}

var (
	completenessTable    = regexp.MustCompile(`(?i)CREATE TABLE (?:IF NOT EXISTS )?@schema@\.(\w+)`)
	completenessAlter    = regexp.MustCompile(`(?is)ALTER TABLE (?:IF EXISTS )?(?:ONLY )?@schema@\.(\w+)([^;]*)`)
	completenessColumn   = regexp.MustCompile(`(?i)ADD COLUMN (?:IF NOT EXISTS )?(\w+)`)
	completenessFunction = regexp.MustCompile(`(?is)CREATE (?:OR REPLACE )?FUNCTION @schema@\.(\w+)\(.*?AS (\$\w*\$)`)
	completenessTrigger  = regexp.MustCompile(`(?is)CREATE (?:OR REPLACE )?(?:CONSTRAINT )?TRIGGER (\w+)\s.*?\sON @schema@\.(\w+)\s.*?EXECUTE (?:FUNCTION|PROCEDURE) (\S+?)\(`)
)

// riskSchemaBodyDigest is the vetted digest of a function body: md5 of prosrc
// with the installed schema's quoted identifier replaced by @schema@, so one
// digest holds for every schema name.
func riskSchemaBodyDigest(body string) string {
	sum := md5.Sum([]byte(body))
	return hex.EncodeToString(sum[:])
}

// Every table, added column, function body and trigger (with its function)
// that any exported migration source creates is in the vetted shape, and every
// vetted function body and trigger is created by some source, so a source the
// suite never installs cannot make the acknowledgement unreachable.
func TestRiskSchemaAllowlistCoversEveryMigrationSource(t *testing.T) {
	sources := riskCompletenessSources()
	declared := exportedRiskMigrationSources(t)
	constructed := map[string]bool{}
	for _, source := range sources {
		constructed[reflect.TypeOf(source).Name()] = true
	}
	for name := range declared {
		if !constructed[name] {
			t.Error("exported migration source not covered by the completeness test", name)
		}
	}
	quoted := `"` + riskCompletenessProbe + `"`
	bodies := map[string][]string{}
	triggers := map[string]map[string]string{}
	for _, source := range sources {
		history, err := source.Load(context.Background())
		if err != nil {
			t.Fatalf("%T: %v", source, err)
		}
		for _, m := range history {
			sql := strings.ReplaceAll(m.UpSQL(), quoted, "@schema@")
			for _, match := range completenessTable.FindAllStringSubmatch(sql, -1) {
				if _, ok := riskSchemaAllowlist[match[1]]; !ok {
					t.Errorf("%T creates unvetted table %s", source, match[1])
				}
			}
			for _, alter := range completenessAlter.FindAllStringSubmatch(sql, -1) {
				for _, column := range completenessColumn.FindAllStringSubmatch(alter[2], -1) {
					if _, ok := riskSchemaAllowlist[alter[1]][column[1]]; !ok {
						t.Errorf("%T adds unvetted column %s.%s", source, alter[1], column[1])
					}
				}
			}
			for _, at := range completenessFunction.FindAllStringSubmatchIndex(sql, -1) {
				name, tag := sql[at[2]:at[3]], sql[at[4]:at[5]]
				rest := sql[at[1]:]
				end := strings.Index(rest, tag)
				if end < 0 {
					t.Fatalf("%T function %s body is not closed", source, name)
				}
				digest := riskSchemaBodyDigest(rest[:end])
				if !slices.Contains(riskSchemaFunctions[name], digest) {
					t.Errorf("%T function %s body %s is not vetted", source, name, digest)
				}
				if !slices.Contains(bodies[name], digest) {
					bodies[name] = append(bodies[name], digest)
				}
			}
			for _, match := range completenessTrigger.FindAllStringSubmatch(sql, -1) {
				trigger, table, function := match[1], match[2], strings.TrimPrefix(match[3], "@schema@.")
				if strings.Contains(function, ".") {
					t.Errorf("%T trigger %s.%s calls a function outside its schema", source, table, trigger)
				}
				if want, ok := riskSchemaTriggers[table][trigger]; !ok || want != function {
					t.Errorf("%T trigger %s.%s -> %s is not vetted", source, table, trigger, function)
				}
				if triggers[table] == nil {
					triggers[table] = map[string]string{}
				}
				triggers[table][trigger] = function
			}
		}
	}
	for name, digests := range riskSchemaFunctions {
		for _, digest := range digests {
			if !slices.Contains(bodies[name], digest) {
				t.Error("vetted function body created by no migration source", name, digest)
			}
		}
	}
	if !reflect.DeepEqual(triggers, riskSchemaTriggers) {
		t.Error("vetted triggers differ from those the migration sources create", triggers)
	}
	if len(bodies) == 0 || len(triggers) == 0 {
		t.Fatal("completeness scan found no functions or triggers; the scan is broken")
	}
}

func exportedRiskMigrationSources(t *testing.T) map[string]bool {
	t.Helper()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	found := map[string]bool{}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			gen, ok := decl.(*ast.GenDecl)
			if !ok || gen.Tok != token.TYPE {
				continue
			}
			for _, spec := range gen.Specs {
				typ := spec.(*ast.TypeSpec)
				if typ.Name.IsExported() && strings.HasSuffix(typ.Name.Name, "MigrationSource") {
					found[typ.Name.Name] = true
				}
			}
		}
	}
	if len(found) < 30 {
		t.Fatal("migration source scan found too few sources; the scan is broken", len(found))
	}
	return found
}
