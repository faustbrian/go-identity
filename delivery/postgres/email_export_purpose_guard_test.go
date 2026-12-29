package postgres

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	kernel "github.com/faustbrian/go-identity/postgres"
)

// emailExportSite classifies one native delivery-intent producer for the
// email history export. Every delivered email bound to the user is exported;
// only non-email channels are excluded. A site still waiting for its binding
// rule names the L100 slice that adds it.
type emailExportSite struct {
	channels string
	// exported lists the intent purposes this site produces that the
	// export selects; each must be in kernel.EmailDeliveryMetadataPurposes.
	// "" is the generic enqueue entry, which admits any purpose.
	exported []string
	// pending names the L100 slice that exports the rest of the site's
	// email purposes; empty when nothing is left.
	pending string
	// excluded gives the reason a site produces no email at all.
	excluded string
}

// emailExportSites is keyed by repository-relative file and enclosing
// function of each IntentInput reference in a function body outside tests.
var emailExportSites = map[string]emailExportSite{
	"password/postgres/signup_delivery.go prepareSignupDelivery":                   {channels: "email", exported: []string{"identity.email.verification-request"}},
	"password/postgres/email_change_notification.go prepareChangeNotification":     {channels: "email", exported: []string{"identity.email.change-notification"}},
	"password/postgres/email_management_phase.go prepareDelivery":                  {channels: "email", exported: []string{"identity.email.verification-request", "identity.email.current-address-confirmation"}},
	"password/postgres/reset_request_delivery.go generateResetRequestDeliveryMode": {channels: "email or sms", exported: []string{"identity.password.reset-request"}},
	"magiclink/postgres/request_delivery.go generateDelivery":                      {channels: "email", exported: []string{"identity.magic-link.request"}},
	// Its pre-auth MFA login sends are pending separately, in
	// emailExportPendingProducers.
	"otp/postgres/prepared_send.go generatePreparedSendWithPreparer":                         {channels: "email or sms", exported: []string{"otp-signin", "otp-password-reset", "otp-email-verification", "otp-email-change", "otp-step-up", "otp-mfa"}},
	"mfa/postgres/admin_mfa_recovery_issue_delivery.go prepareAdminMFARecoveryIssueDelivery": {channels: "email or sms", exported: []string{"identity.admin.mfa-recovery-issue"}},
	// Generic delivery.enqueue: any caller-defined purpose bound to the user,
	// exported when its template is email (the kernel's empty-purpose entry).
	"delivery/postgres/admission.go Enqueue":                       {channels: "email or sms", exported: []string{""}},
	"delivery/postgres/recipient.go AdmitIdentifier":               {channels: "email or sms", exported: []string{""}},
	"password/postgres/phone_change_notice.go prepareChangeNotice": {channels: "sms", excluded: "SMS to the previous number only"},
	"password/postgres/phone_removal.go prepareNotice":             {channels: "sms", excluded: "SMS to the removed number only"},
}

// emailExportPendingSites is the shrink-only set of sites whose email
// purposes are not exported yet. Each L100 slice removes the sites it
// exports; once S4 lands it is empty and the guard admits no pending site.
var emailExportPendingSites = []string{}

// Every native delivery-intent producer in the repository is classified, so
// a new email workflow cannot silently stay out of the user's export.
func TestEmailExportClassifiesEveryDeliveryProducer(t *testing.T) {
	found := deliveryIntentSites(t)
	var unknown, stale []string
	for site := range found {
		if _, ok := emailExportSites[site]; !ok {
			unknown = append(unknown, site)
		}
	}
	for site := range emailExportSites {
		if !found[site] {
			stale = append(stale, site)
		}
	}
	sort.Strings(unknown)
	sort.Strings(stale)
	if len(unknown) != 0 || len(stale) != 0 {
		t.Fatalf("unclassified delivery producers %v; stale classifications %v", unknown, stale)
	}
}

func TestEmailExportClassificationIsConsistent(t *testing.T) {
	selected := map[string]bool{}
	for _, p := range kernel.EmailDeliveryMetadataPurposes() {
		selected[p.Purpose] = true
	}
	produced := map[string]bool{}
	var pending []string
	for site, c := range emailExportSites {
		email := strings.Contains(c.channels, "email")
		switch {
		case c.excluded != "":
			if email || len(c.exported) != 0 || c.pending != "" {
				t.Fatal(site, "only a site with no email channel may be excluded")
			}
		case !email:
			t.Fatal(site, "a non-email site must state its exclusion")
		case len(c.exported) == 0 && c.pending == "":
			t.Fatal(site, "an email site must export or name its pending slice")
		}
		if c.pending != "" {
			if !slices.Contains([]string{"S2", "S4"}, c.pending) {
				t.Fatal(site, "pending names an unknown L100 slice", c.pending)
			}
			pending = append(pending, site)
		}
		for _, purpose := range c.exported {
			if !selected[purpose] {
				t.Fatal(site, "claims an export the kernel does not select", purpose)
			}
			produced[purpose] = true
		}
	}
	for purpose := range selected {
		if !produced[purpose] {
			t.Fatal("the kernel selects a purpose no classified site produces", purpose)
		}
	}
	sort.Strings(pending)
	if !slices.Equal(pending, emailExportPendingSites) {
		t.Fatalf("pending sites %v differ from the shrink-only list %v", pending, emailExportPendingSites)
	}
}

// deliveryIntentSites finds every function body outside tests that names
// IntentInput, keyed by
// repository-relative file and enclosing function.
func deliveryIntentSites(t *testing.T) map[string]bool {
	t.Helper()
	found, err := scanIntentSites(repositoryRoot(t))
	if err != nil {
		t.Fatal(err)
	}
	return found
}

// A producer that never writes an IntentInput literal is still a site.
func TestEmailExportGuardCatchesNonLiteralProducers(t *testing.T) {
	root := t.TempDir()
	for name, body := range map[string]string{
		"vars/producer.go":      "package vars\n\nimport deliverypg \"x/delivery/postgres\"\n\nfunc viaVar() { var in deliverypg.IntentInput; _ = in }\n",
		"makes/producer.go":     "package makes\n\nimport deliverypg \"x/delivery/postgres\"\n\nfunc viaMake() { _ = make([]deliverypg.IntentInput, 1) }\n",
		"pointer/producer.go":   "package pointer\n\nimport deliverypg \"x/delivery/postgres\"\n\nfunc viaPointer() { _ = []*deliverypg.IntentInput{nil} }\n",
		"signature/only.go":     "package signature\n\nimport deliverypg \"x/delivery/postgres\"\n\nfunc only(in deliverypg.IntentInput) {}\n",
		"vars/producer_test.go": "package vars\n\nimport deliverypg \"x/delivery/postgres\"\n\nfunc inTest() { var in deliverypg.IntentInput; _ = in }\n",
	} {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	found, err := scanIntentSites(root)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"vars/producer.go viaVar": true, "makes/producer.go viaMake": true, "pointer/producer.go viaPointer": true}
	if len(found) != len(want) {
		t.Fatalf("sites %v, want %v", found, want)
	}
	for site := range want {
		if !found[site] {
			t.Fatalf("non-literal producer %q escaped the guard: %v", site, found)
		}
	}
}

// scanIntentSites returns every non-test function body under root that
// names IntentInput.
func scanIntentSites(root string) (map[string]bool, error) {
	found := map[string]bool{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if n := d.Name(); path != root && (strings.HasPrefix(n, ".") || n == "vendor" || n == "testdata" || n == "node_modules") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			if fn.Body == nil {
				continue
			}
			// Any IntentInput reference in a body counts, not only literals:
			// a var, make or pointer slice must not hide a producer.
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				if e, ok := n.(ast.Expr); ok && intentInputName(e) {
					found[filepath.ToSlash(rel)+" "+fn.Name.Name] = true
				}
				return true
			})
		}
		return nil
	})
	return found, err
}

func intentInputName(e ast.Expr) bool {
	switch t := e.(type) {
	case *ast.Ident:
		return t.Name == "IntentInput"
	case *ast.SelectorExpr:
		return t.Sel.Name == "IntentInput"
	}
	return false
}

// repositoryRoot is the nearest ancestor holding go.work; the guard needs the
// whole repository and fails rather than scanning a partial tree.
func repositoryRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.work")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("repository root with go.work not found")
		}
		dir = parent
	}
}

// emailExportPendingProducers names producers that share an exported site
// but are not exported yet, keyed by repository-relative file and function.
// The pre-auth MFA login OTP (otp-mfa under identity.mfa.otp-send without a
// user) has no retained origin; the MFA login origin slice adds one and
// removes this entry.
var emailExportPendingProducers = map[string]string{
	"otp/postgres/issuance_custody.go mfaLoginSendOperation": "pre-auth MFA login OTP has no retained origin yet",
}

// Every delivered email bound to the user is exported except the one named
// pending producer, so any other pending entry fails here.
func TestEmailExportHasNoPendingProducer(t *testing.T) {
	if len(emailExportPendingSites) != 0 {
		t.Fatal("pending email export producers remain", emailExportPendingSites)
	}
	if len(emailExportPendingProducers) != 1 || emailExportPendingProducers["otp/postgres/issuance_custody.go mfaLoginSendOperation"] == "" {
		t.Fatal("only the MFA login OTP may be pending", emailExportPendingProducers)
	}
	functions := repositoryFunctions(t)
	for producer := range emailExportPendingProducers {
		if !functions[producer] {
			t.Fatal("pending producer no longer exists", producer)
		}
	}
	for site, c := range emailExportSites {
		if c.pending != "" {
			t.Fatal(site, "is still pending", c.pending)
		}
	}
}

// repositoryFunctions lists every non-test function declaration in the
// repository, keyed by repository-relative file and name.
func repositoryFunctions(t *testing.T) map[string]bool {
	t.Helper()
	root := repositoryRoot(t)
	found := map[string]bool{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if n := d.Name(); path != root && (strings.HasPrefix(n, ".") || n == "vendor" || n == "testdata" || n == "node_modules") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		for _, decl := range f.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok {
				found[filepath.ToSlash(rel)+" "+fn.Name.Name] = true
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return found
}
