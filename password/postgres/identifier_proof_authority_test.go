package passwordpostgres

import (
	"bytes"
	"errors"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

func TestCurrentSigninIdentifierAuthoritySplitsStaleFromAhead(t *testing.T) {
	if err := currentSigninIdentifierAuthority(4, 4); err != nil {
		t.Fatal("a current sign-in primary was refused", err)
	}
	// Minted before the current authority: a definite stale primary, refused
	// as the rest of the primary read refuses.
	if err := currentSigninIdentifierAuthority(4, 3); !errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("a stale sign-in primary was not a definite refusal", err)
	}
	// Ahead of the current authority: an inconsistent or restored read, an
	// outage and never a denial.
	if err := currentSigninIdentifierAuthority(4, 5); !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("a sign-in primary ahead of the current authority was not unavailable", err)
	}
}

func TestCurrentIdentifierProofRefusesAStaleProofDefinitely(t *testing.T) {
	proof := func(version uint64) session.AuthoritySnapshotSpec {
		return session.AuthoritySnapshotSpec{Identifier: session.AuthorityBinding{Version: version}}
	}
	if err := currentIdentifierProof(4, proof(4)); err != nil {
		t.Fatal("a current proof was refused", err)
	}
	// Older than the current authority: a definite stale proof, bare so
	// keyedRateFailure keeps it as a 403.
	err := currentIdentifierProof(4, proof(3))
	if _, bare := err.(identity.ProofDeniedError); !bare || !errors.Is(keyedRateFailure(err), err) {
		t.Fatal("a stale proof was not a bare definite refusal", err)
	}
	// Ahead of the current authority: an inconsistent or restored primary
	// read, an outage and never a denial.
	if err := currentIdentifierProof(4, proof(5)); !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("a proof ahead of the current authority was not unavailable", err)
	}
}

// identifierVersionComparisons lists every raw comparison with an
// .Identifier.Version in the package outside currentIdentifierProof and
// currentSigninIdentifierAuthority, and why it is neither an action proof's
// nor a sign-in primary's identifier authority. Any new one must be added
// here deliberately, or go through one of those two helpers.
var identifierVersionComparisons = map[string]string{
	"email_management.go prepareManagedRequest previous.IdentifierVersion != old.Identifier.Version":                                    "identifier record version",
	"email_otp_reset_request.go restoreEmailOTPResetSource o.IdentifierVersion != recipient.Identifier.Version":                         "identifier record version",
	"mfa_signin_primary_source.go ReadMFAPasswordPrimary recipient.Identifier.Version != primary.IdentifierVersion":                     "identifier record version",
	"phone_change_send.go prepareSend recipient.Identifier.Version != r.ExpectedIdentifierVersion":                                      "client identifier precondition",
	"phone_reset_completion_phase.go current recipient.Identifier.Version != p.origin.IdentifierVersion":                                "identifier record version",
	"reset_phase.go current p.recipient.Identifier.Version != p.origin.IdentifierVersion":                                               "identifier record version",
	"reset_request_delivery.go generateResetRequestDeliveryMode origin.IdentifierVersion != recipient.Identifier.Version":               "identifier record version",
	"reset_request_output.go restoreOutput o.IdentifierVersion != recipient.Identifier.Version":                                         "identifier record version",
	"trusted_device_password_primary.go trustedDevicePasswordPrimaryEvidence recipient.Identifier.Version != primary.IdentifierVersion": "identifier record version",
	"verification_mfa_output.go RestoreFeaturePreparation stored.Metadata.IdentifierVersion != p.input.recipient.Identifier.Version":    "identifier record version",
	"verification_mfa_primary.go ReadMFAVerificationPrimary recipient.Identifier.Version != m.IdentifierVersion":                        "identifier record version",
	"verification_signin_service.go VerificationConfirmAndSignin recipient.Identifier.Version != confirmation.Feature.AfterVersion":     "identifier record version",
}

// Every action proof's identifier authority is compared through
// currentIdentifierProof, so a stale proof is a definite 403 everywhere. Their
// identifier reads need PostgreSQL, so this pins the comparisons themselves;
// the Reference phone enrollment journey proves the answer.
func TestIdentifierAuthorityComparisonsGoThroughCurrentIdentifierProof(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		fset := token.NewFileSet()
		parsed, err := parser.ParseFile(fset, file, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range parsed.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil || fn.Name.Name == "currentIdentifierProof" {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				b, ok := n.(*ast.BinaryExpr)
				if !ok || !slices.Contains([]token.Token{token.EQL, token.NEQ, token.LSS, token.GTR, token.LEQ, token.GEQ}, b.Op) {
					return true
				}
				for _, side := range []ast.Expr{b.X, b.Y} {
					sel, ok := side.(*ast.SelectorExpr)
					inner, nested := (*ast.SelectorExpr)(nil), false
					if ok && sel.Sel.Name == "Version" {
						inner, nested = sel.X.(*ast.SelectorExpr)
					}
					if !nested || inner.Sel.Name != "Identifier" {
						continue
					}
					var expr bytes.Buffer
					if err := printer.Fprint(&expr, fset, b); err != nil {
						t.Fatal(err)
					}
					key := file + " " + fn.Name.Name + " " + expr.String()
					if identifierVersionComparisons[key] == "" {
						t.Errorf("raw identifier version comparison bypasses currentIdentifierProof: %s", key)
					}
					seen[key] = true
					break
				}
				return true
			})
		}
	}
	for key := range identifierVersionComparisons {
		if !seen[key] {
			t.Errorf("allowlisted comparison no longer exists: %s", key)
		}
	}
	// The six stale-proof sites call the helper.
	for _, site := range []string{"phone_verification_send.go", "email_management.go", "email_removal.go", "phone_removal.go", "username_rename.go", "phone_change_send.go"} {
		wire, err := os.ReadFile(site)
		if err != nil || !bytes.Contains(wire, []byte("currentIdentifierProof(")) {
			t.Errorf("%s does not refuse a stale proof through currentIdentifierProof", site)
		}
	}
}
