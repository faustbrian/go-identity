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

	"github.com/faustbrian/go-identity/risk"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// riskCompletenessProbe is the schema every source is loaded into; its quoted
// identifier is replaced back with @schema@ before names and bodies compare.
const riskCompletenessProbe = "vet_probe"

// riskCompletenessSource is one constructed source and the schema it loads
// into.
type riskCompletenessSource struct {
	source migrations.Source
	schema string
}

// riskCompletenessSources constructs every exported type of this package with
// a migration Load method. A chained source also loads its bases.
func riskCompletenessSources(t *testing.T) []riskCompletenessSource {
	t.Helper()
	var out []riskCompletenessSource
	for _, source := range riskCompletenessSchemaSources() {
		out = append(out, riskCompletenessSource{source, riskCompletenessProbe})
	}
	site := siteAuthorityConfig()
	out = append(out, riskCompletenessSource{CaptchaSiteProvisioningSource{Config: site, Version: 1}, site.Schema})
	secretSite, key, _, a, b := secretNativeConfiguration(t)
	current, _ := risk.NewCaptchaEvidenceCustody(a)
	next, _ := risk.NewCaptchaEvidenceCustody(b)
	rotation, err := NewCaptchaSiteSecretRotation(CaptchaSiteSecretRotationConfig{Authority: secretSite, Current: current, Next: next, EvidenceKeys: []risk.EvidenceKey{key}})
	if err != nil {
		t.Fatal(err)
	}
	out = append(out, riskCompletenessSource{CaptchaSiteSecretProvisioningSource{Rotation: rotation, Version: 1}, secretSite.config.Schema})
	change, _, _, _ := configurationFixture(t)
	out = append(out, riskCompletenessSource{CaptchaSiteVerifierProvisioningSource{Change: change, Version: 1}, change.site.config.Schema})
	cache := hibpCacheAuthorityConfig()
	out = append(out, riskCompletenessSource{HIBPCacheResetProvisioningSource{Config: cache, Version: 1}, cache.Schema})
	hibp := hibpConfigurationConfig(t)
	out = append(out, riskCompletenessSource{HIBPConfigurationEnrollmentSource{Config: hibp, ExpectedRevision: 1, Version: 1}, hibp.Profile.Schema})
	policy := policyChangeConfig(t)
	out = append(out, riskCompletenessSource{RiskPolicyProvisioningSource{Config: policy, Version: 1}, policy.Schema})
	return out
}

func riskCompletenessSchemaSources() []migrations.Source {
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
	suppression := IssuedEvidenceSuppressionMigrationSource{Base: issuance, Schema: s, Version: 22, ValidationVersion: 23}
	return []migrations.Source{
		MigrationSource{Schema: s, Version: 20}, issuance, suppression, reservation, counter, lockout, lockoutState,
		LockoutTransitionMigrationSource{Base: lockoutState, Version: 26},
		velocity, intent, integrity, replay, applied, coverage, publication, activation, lifecycle,
		VelocityReplayCompletionMigrationSource{Base: lifecycle, Version: 35},
		VelocityUnavailableLifecycleMigrationSource{Base: lifecycle, Version: 37},
		CounterKeyVersionMigrationSource{Schema: s, Version: 1},
		DurableCounterMigrationSource{Schema: s, Version: 1},
		DurableCounterPruneMigrationSource{Schema: s, ColumnVersion: 2, DefaultVersion: 3, AttemptIndex: 4, WindowIndex: 5},
		UserAnonymizeMigrationSource{Schema: s, Version: 1},
		VelocityPruneMigrationSource{Schema: s, Version: 1},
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
		CounterChargeClockLeadMigrationSource{Schema: s, Version: 1},
		VelocityAttemptClockLeadMigrationSource{Schema: s, Version: 1},
		IssuedEvidenceClockLeadMigrationSource{Schema: s, Version: 1},
		CaptchaIssuedEvidenceClockLeadMigrationSource{Schema: s, Version: 1},
	}
}

var (
	completenessTable    = regexp.MustCompile(`(?i)CREATE TABLE (?:IF NOT EXISTS )?@schema@\.(\w+)\s*\(`)
	completenessWord     = regexp.MustCompile(`^\s*(\w+)`)
	completenessLoose    = regexp.MustCompile(`(?i)\bCREATE\s+(?:OR\s+REPLACE\s+)?(?:CONSTRAINT\s+)?(?:MATERIALIZED\s+)?(?:TABLE|FUNCTION|PROCEDURE|TRIGGER|VIEW|POLICY|TYPE|DOMAIN)\b|\bADD\s+(\w+)`)
	completenessExecute  = regexp.MustCompile(`(?i)\bEXECUTE\s+(\S+)`)
	completenessDynamic  = regexp.MustCompile(`(?i)\bCREATE\b|\bADD\s+(\w+)`)
	completenessAlter    = regexp.MustCompile(`(?is)ALTER TABLE (?:IF EXISTS )?(?:ONLY )?@schema@\.(\w+)([^;]*)`)
	completenessColumn   = regexp.MustCompile(`(?i)\bADD\s+(?:COLUMN\s+)?(?:IF NOT EXISTS\s+)?(\w+)`)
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

// Every table and column (created or added), function body and trigger (with
// its function) that any exported migration source creates is in the vetted
// shape, and every vetted entry is created by some source, so a source the
// suite never installs cannot make the acknowledgement unreachable and no
// stale entry stays vetted. A loose count of every creating statement must
// equal what was parsed, and dynamic SQL may not create or add anything.
func TestRiskSchemaAllowlistCoversEveryMigrationSource(t *testing.T) {
	sources := riskCompletenessSources(t)
	declared := exportedRiskMigrationSources(t)
	constructed := map[string]bool{}
	for _, c := range sources {
		constructed[reflect.TypeOf(c.source).Name()] = true
	}
	for name := range declared {
		if !constructed[name] {
			t.Error("exported migration source not covered by the completeness test", name)
		}
	}
	for name := range constructed {
		if !declared[name] {
			t.Error("completeness test constructs a type the scan did not find", name)
		}
	}
	columns := map[string]map[string]bool{}
	bodies := map[string][]string{}
	triggers := map[string]map[string]string{}
	column := func(source migrations.Source, table, name string) {
		if _, ok := riskSchemaAllowlist[table][name]; !ok {
			t.Errorf("%T creates unvetted column %s.%s", source, table, name)
		}
		set := columns[table]
		if set == nil {
			set = map[string]bool{}
			columns[table] = set
		}
		set[name] = true
	}
	for _, c := range sources {
		history, err := c.source.Load(context.Background())
		if err != nil {
			t.Fatalf("%T: %v", c.source, err)
		}
		quoted := `"` + c.schema + `"`
		for _, m := range history {
			sql := strings.ReplaceAll(m.UpSQL(), quoted, "@schema@")
			parsed := 0
			for _, at := range completenessTable.FindAllStringSubmatchIndex(sql, -1) {
				parsed++
				table := sql[at[2]:at[3]]
				if _, ok := riskSchemaAllowlist[table]; !ok {
					t.Errorf("%T creates unvetted table %s", c.source, table)
				}
				if columns[table] == nil {
					columns[table] = map[string]bool{}
				}
				definitions, ok := completenessParenthesised(sql[at[1]-1:])
				if !ok {
					t.Fatalf("%T table %s definition is not closed", c.source, table)
				}
				for _, item := range definitions {
					first := completenessWord.FindStringSubmatch(item)
					if first == nil {
						t.Errorf("%T table %s has an unparsed definition %q", c.source, table, item)
						continue
					}
					if completenessConstraintWord(first[1]) {
						continue
					}
					column(c.source, table, first[1])
				}
			}
			for _, alter := range completenessAlter.FindAllStringSubmatch(sql, -1) {
				for _, added := range completenessColumn.FindAllStringSubmatch(alter[2], -1) {
					if completenessConstraintWord(added[1]) {
						continue
					}
					parsed++
					column(c.source, alter[1], added[1])
				}
			}
			for _, at := range completenessFunction.FindAllStringSubmatchIndex(sql, -1) {
				parsed++
				name, tag := sql[at[2]:at[3]], sql[at[4]:at[5]]
				rest := sql[at[1]:]
				end := strings.Index(rest, tag)
				if end < 0 {
					t.Fatalf("%T function %s body is not closed", c.source, name)
				}
				digest := riskSchemaBodyDigest(rest[:end])
				if !slices.Contains(riskSchemaFunctions[name], digest) {
					t.Errorf("%T function %s body %s is not vetted", c.source, name, digest)
				}
				if !slices.Contains(bodies[name], digest) {
					bodies[name] = append(bodies[name], digest)
				}
			}
			for _, match := range completenessTrigger.FindAllStringSubmatch(sql, -1) {
				parsed++
				trigger, table, function := match[1], match[2], strings.TrimPrefix(match[3], "@schema@.")
				if strings.Contains(function, ".") {
					t.Errorf("%T trigger %s.%s calls a function outside its schema", c.source, table, trigger)
				}
				if want, ok := riskSchemaTriggers[table][trigger]; !ok || want != function {
					t.Errorf("%T trigger %s.%s -> %s is not vetted", c.source, table, trigger, function)
				}
				set := triggers[table]
				if set == nil {
					set = map[string]string{}
					triggers[table] = set
				}
				set[trigger] = function
			}
			loose := 0
			for _, match := range completenessLoose.FindAllStringSubmatch(sql, -1) {
				if match[1] == "" || !completenessConstraintWord(match[1]) {
					loose++
				}
			}
			if loose != parsed {
				t.Errorf("%T migration %s has %d creating statements but %d were parsed", c.source, m.Name(), loose, parsed)
			}
			for _, at := range completenessExecute.FindAllStringSubmatchIndex(sql, -1) {
				word := sql[at[2]:at[3]]
				if upper := strings.ToUpper(word); strings.HasPrefix(upper, "FUNCTION") || strings.HasPrefix(upper, "PROCEDURE") {
					continue
				}
				statement := sql[at[0]:]
				if end := strings.Index(statement, ";"); end >= 0 {
					statement = statement[:end]
				}
				for _, match := range completenessDynamic.FindAllStringSubmatch(statement, -1) {
					if match[1] == "" || !completenessConstraintWord(match[1]) {
						t.Errorf("%T migration %s creates or adds inside EXECUTE: %s", c.source, m.Name(), match[0])
					}
				}
			}
		}
	}
	for table, vetted := range riskSchemaAllowlist {
		if columns[table] == nil {
			t.Error("vetted table created by no migration source", table)
			continue
		}
		for name := range vetted {
			if !columns[table][name] {
				t.Error("vetted column created by no migration source", table, name)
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
	if len(columns) == 0 || len(bodies) == 0 || len(triggers) == 0 {
		t.Fatal("completeness scan found no tables, functions or triggers; the scan is broken")
	}
}

// completenessParenthesised splits the parenthesised list opening at s[0]
// into its top-level comma-separated items.
func completenessParenthesised(s string) ([]string, bool) {
	if s == "" || s[0] != '(' {
		return nil, false
	}
	depth, start := 0, 1
	var items []string
	quoted := false
	for i := 0; i < len(s); i++ {
		switch ch := s[i]; {
		case ch == '\'':
			quoted = !quoted
		case quoted:
		case ch == '(':
			depth++
		case ch == ')':
			depth--
			if depth == 0 {
				return append(items, s[start:i]), true
			}
		case ch == ',' && depth == 1:
			items = append(items, s[start:i])
			start = i + 1
		}
	}
	return nil, false
}

func completenessConstraintWord(word string) bool {
	switch strings.ToUpper(word) {
	// A table constraint, added with or without its CONSTRAINT name, creates no
	// column; LIKE copies columns and is refused by the column check.
	case "CONSTRAINT", "PRIMARY", "UNIQUE", "CHECK", "FOREIGN", "EXCLUDE":
		return true
	}
	return false
}

// exportedRiskMigrationSources finds every exported type with a method
// Load(context.Context) ([]migrations.Migration, error).
func exportedRiskMigrationSources(t *testing.T) map[string]bool {
	t.Helper()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	found := map[string]bool{}
	selector := func(e ast.Expr, pkg, name string) bool {
		s, ok := e.(*ast.SelectorExpr)
		if !ok || s.Sel.Name != name {
			return false
		}
		x, ok := s.X.(*ast.Ident)
		return ok && x.Name == pkg
	}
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
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv == nil || fn.Name.Name != "Load" || fn.Type.Params == nil || fn.Type.Results == nil {
				continue
			}
			params, results := fn.Type.Params.List, fn.Type.Results.List
			if len(params) != 1 || len(params[0].Names) > 1 || !selector(params[0].Type, "context", "Context") || len(results) != 2 {
				continue
			}
			slice, ok := results[0].Type.(*ast.ArrayType)
			if !ok || slice.Len != nil || !selector(slice.Elt, "migrations", "Migration") {
				continue
			}
			if e, ok := results[1].Type.(*ast.Ident); !ok || e.Name != "error" {
				continue
			}
			recv := fn.Recv.List[0].Type
			if star, ok := recv.(*ast.StarExpr); ok {
				recv = star.X
			}
			if ident, ok := recv.(*ast.Ident); ok && ident.IsExported() {
				found[ident.Name] = true
			}
		}
	}
	if len(found) < 30 {
		t.Fatal("migration source scan found too few sources; the scan is broken", len(found))
	}
	return found
}
