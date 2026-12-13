package mfapostgres

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

type historicalPasswordRow struct {
	child, user, source string
	digest, wire        []byte
	maximum             int32
	issued, expires     time.Time
	original            bool
	erasedCascade       string
	erasedGeneration    string
	erasedPrimaryDigest []byte
	err                 error
}

func (r historicalPasswordRow) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	*dest[0].(*string), *dest[1].(*string), *dest[2].(*string) = r.child, r.user, r.source
	*dest[3].(*[]byte), *dest[4].(*[]byte) = bytes.Clone(r.digest), bytes.Clone(r.wire)
	*dest[5].(*int32) = r.maximum
	*dest[6].(*time.Time), *dest[7].(*time.Time) = r.issued, r.expires
	*dest[8].(*bool) = r.original
	if len(dest) > 9 {
		*dest[9].(*string), *dest[10].(*string), *dest[11].(*[]byte) = r.erasedCascade, r.erasedGeneration, bytes.Clone(r.erasedPrimaryDigest)
	}
	return nil
}

// Every operation other than QueryRow fails through the unimplemented embedded
// transaction, exposing accidental transaction ownership or state changes.
type historicalPasswordTx struct {
	pgx.Tx
	row        historicalPasswordRow
	args       []any
	queries    int
	deadline   time.Time
	afterQuery func()
}

func (tx *historicalPasswordTx) QueryRow(ctx context.Context, _ string, args ...any) pgx.Row {
	tx.args = args
	tx.queries++
	tx.deadline, _ = ctx.Deadline()
	if tx.afterQuery != nil {
		tx.afterQuery()
	}
	return tx.row
}

func historicalPasswordFixture(t *testing.T) (identity.CommandBinding, kernel.MFAContinuationPlan, [32]byte, historicalPasswordRow) {
	t.Helper()
	s, _ := continuationFixture(t).Bindings()
	b := identity.CommandBinding{CommandID: "AwMDAwMDAwMDAwMDAwMDAw", TenantID: s.TenantID, AnonymousFlowID: string(s.SourcePreAuthID), OperationID: "identity.password.signin", PolicyID: "policy", PolicyVersion: s.PolicyVersion, SchemaID: "password-signin", SchemaVersion: 1}
	s.PrimaryProofID = auth.ProofID(b.CommandID)
	s.PrimaryProofExpiresAt = s.ExpiresAt
	c, err := mfa.NewPartialAuthContinuation(s)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := c.ScopeDigest()
	if err != nil {
		t.Fatal(err)
	}
	wire, err := encodeContinuationScope(c)
	if err != nil {
		t.Fatal(err)
	}
	plan := kernel.MFAContinuationPlan{ID: identity.CommandID(s.ID), UserID: identity.UserID(s.SubjectID), ScopeDigest: digest, PolicyVersion: s.PolicyVersion, FactorVersion: s.FactorVersion, IssuedAt: s.IssuedAt, ExpiresAt: s.ExpiresAt}
	row := historicalPasswordRow{child: string(s.ID), user: string(s.SubjectID), source: string(s.SourcePreAuthID), digest: digest[:], wire: wire, maximum: int32(s.MaxAttempts), issued: s.IssuedAt, expires: s.ExpiresAt, original: true}
	return b, plan, s.PrimaryProofDigest, row
}

func TestVerifyHistoricalPasswordContinuationRetainsOriginalEvidence(t *testing.T) {
	for _, operation := range []string{"identity.password.signin", "identity.username.signin", "identity.phone.password-signin"} {
		t.Run(operation, func(t *testing.T) {
			binding, plan, primaryDigest, row := historicalPasswordFixture(t)
			binding.OperationID = operation
			if operation == "identity.username.signin" {
				binding.SchemaID = "username-signin"
			} else if operation == "identity.phone.password-signin" {
				binding.SchemaID = "phone-password-signin"
			}
			tx := &historicalPasswordTx{row: row}
			// These original times are already expired. No live factor, attempt,
			// user status, child credential or current clock is supplied.
			if err := VerifyHistoricalPasswordContinuation(context.Background(), tx, binding, plan, primaryDigest); err != nil {
				t.Fatal("original historical association refused", err)
			}
			if tx.queries != 1 || len(tx.args) != 4 || tx.args[0] != string(binding.TenantID) || tx.args[1] != operation || !bytes.Equal(tx.args[2].([]byte), bytes.Repeat([]byte{3}, 16)) || tx.args[3] != maximumContinuationScope {
				t.Fatal("read was not bounded to the original tenant, purpose and command")
			}
		})
	}
}

func TestVerifyHistoricalPasswordContinuationRetainsErasedOriginalEvidence(t *testing.T) {
	for _, operation := range []string{"identity.password.signin", "identity.username.signin", "identity.phone.password-signin"} {
		t.Run(operation, func(t *testing.T) {
			binding, plan, primaryDigest, row := historicalPasswordFixture(t)
			binding.OperationID = operation
			row.wire = nil
			row.erasedCascade, row.erasedGeneration = "AQEBAQEBAQEBAQEBAQEBAQ", "1"
			witness := continuationPrimaryHistoryDigest(primaryDigest, plan.PolicyVersion, plan.FactorVersion)
			row.erasedPrimaryDigest = bytes.Clone(witness[:])
			if err := VerifyHistoricalPasswordContinuation(context.Background(), &historicalPasswordTx{row: row}, binding, plan, primaryDigest); err != nil {
				t.Fatal("original erased historical association refused", err)
			}
		})
	}
}

func TestVerifyHistoricalPasswordContinuationRejectsInconsistentErasedEvidence(t *testing.T) {
	for _, name := range []string{"missing-cascade", "invalid-cascade", "zero-cascade", "missing-generation", "zero-generation", "negative-generation", "noncanonical-generation", "overflow-generation", "missing-primary-digest", "zero-primary-digest", "short-primary-digest", "invalid-primary-digest", "foreign-primary-digest", "changed-factor-version", "changed-policy-version", "uncommitted-origin", "present-corrupt-scope"} {
		t.Run(name, func(t *testing.T) {
			binding, plan, primaryDigest, row := historicalPasswordFixture(t)
			row.wire = nil
			row.erasedCascade, row.erasedGeneration = "AQEBAQEBAQEBAQEBAQEBAQ", "1"
			witness := continuationPrimaryHistoryDigest(primaryDigest, plan.PolicyVersion, plan.FactorVersion)
			row.erasedPrimaryDigest = bytes.Clone(witness[:])
			switch name {
			case "missing-cascade":
				row.erasedCascade = ""
			case "invalid-cascade":
				row.erasedCascade = "invalid"
			case "zero-cascade":
				row.erasedCascade = "AAAAAAAAAAAAAAAAAAAAAA"
			case "missing-generation":
				row.erasedGeneration = ""
			case "zero-generation":
				row.erasedGeneration = "0"
			case "negative-generation":
				row.erasedGeneration = "-1"
			case "noncanonical-generation":
				row.erasedGeneration = "01"
			case "overflow-generation":
				row.erasedGeneration = "18446744073709551616"
			case "missing-primary-digest":
				row.erasedPrimaryDigest = nil
			case "zero-primary-digest":
				row.erasedPrimaryDigest = make([]byte, 32)
			case "short-primary-digest":
				row.erasedPrimaryDigest = []byte{1}
			case "invalid-primary-digest":
				row.erasedPrimaryDigest = bytes.Repeat([]byte{1}, 33)
			case "foreign-primary-digest":
				primaryDigest[0] ^= 1
			case "changed-factor-version":
				plan.FactorVersion++
			case "changed-policy-version":
				plan.PolicyVersion++
				binding.PolicyVersion++
			case "uncommitted-origin":
				row.original = false
			case "present-corrupt-scope":
				row.wire = []byte("{}")
			}
			if err := VerifyHistoricalPasswordContinuation(context.Background(), &historicalPasswordTx{row: row}, binding, plan, primaryDigest); !errors.Is(err, identity.ForbiddenError{}) {
				t.Fatal("inconsistent erased historical association did not deny", err)
			}
		})
	}
}

func TestVerifyHistoricalPasswordContinuationRejectsChangedAssociation(t *testing.T) {
	for _, name := range []string{"child", "user", "source", "tenant", "scope-digest", "issued", "expires", "policy", "factor", "primary-digest", "origin-claim-journal", "corrupt-scope", "noncanonical-scope", "maximum", "missing", "foreign-origin-profile", "primary-id", "primary-expiry", "stored-child", "stored-user", "stored-source", "stored-digest", "stored-issued", "stored-expires", "oversized-scope"} {
		t.Run(name, func(t *testing.T) {
			binding, plan, primaryDigest, row := historicalPasswordFixture(t)
			switch name {
			case "child":
				plan.ID = "AgICAgICAgICAgICAgICAg"
			case "user":
				plan.UserID = "other-user"
			case "source":
				binding.AnonymousFlowID = "AgICAgICAgICAgICAgICAg"
			case "tenant":
				binding.TenantID = "other-tenant"
			case "scope-digest":
				plan.ScopeDigest[0] ^= 1
			case "issued":
				plan.IssuedAt = plan.IssuedAt.Add(time.Second)
			case "expires":
				plan.ExpiresAt = plan.ExpiresAt.Add(time.Second)
			case "policy":
				plan.PolicyVersion++
			case "factor":
				plan.FactorVersion++
			case "primary-digest":
				primaryDigest[0] ^= 1
			case "origin-claim-journal":
				row.original = false
			case "corrupt-scope":
				row.wire = []byte("{}")
			case "noncanonical-scope":
				row.wire = append(row.wire, ' ')
			case "maximum":
				row.maximum++
			case "missing":
				row.err = pgx.ErrNoRows
			case "primary-id":
				binding.CommandID = "AgICAgICAgICAgICAgICAg"
			case "stored-child":
				row.child = "AgICAgICAgICAgICAgICAg"
			case "stored-user":
				row.user = "other-user"
			case "stored-source":
				row.source = "AgICAgICAgICAgICAgICAg"
			case "stored-digest":
				row.digest = []byte{1}
			case "stored-issued":
				row.issued = row.issued.Add(time.Second)
			case "stored-expires":
				row.expires = row.expires.Add(time.Second)
			case "oversized-scope":
				row.wire = bytes.Repeat([]byte{'x'}, maximumContinuationScope+1)
			case "foreign-origin-profile", "primary-expiry":
				c, err := decodeContinuationScope(row.wire, plan.ScopeDigest, mfa.Pending, 1, uint32(row.maximum))
				if err != nil {
					t.Fatal(err)
				}
				s, _ := c.Bindings()
				if name == "foreign-origin-profile" {
					s.PasskeyCommandID = binding.CommandID
					s.AllowedMethods = []string{"totp"}
				} else {
					s.PrimaryProofExpiresAt = s.PrimaryProofExpiresAt.Add(time.Second)
				}
				c, err = mfa.NewPartialAuthContinuation(s)
				if err != nil {
					t.Fatal(err)
				}
				plan.ScopeDigest, _ = c.ScopeDigest()
				row.digest = plan.ScopeDigest[:]
				row.wire, err = encodeContinuationScope(c)
				if err != nil {
					t.Fatal(err)
				}
			}
			err := VerifyHistoricalPasswordContinuation(context.Background(), &historicalPasswordTx{row: row}, binding, plan, primaryDigest)
			if !errors.Is(err, identity.ForbiddenError{}) {
				t.Fatal("changed or absent association did not deny", err)
			}
		})
	}
}

func TestVerifyHistoricalPasswordContinuationRejectsInvalidInput(t *testing.T) {
	for _, name := range []string{"unknown-purpose", "tenant", "command", "flow", "user-binding", "record-binding", "link-mode", "zero-primary-digest", "zero-plan", "nil-context", "nil-tx"} {
		t.Run(name, func(t *testing.T) {
			binding, plan, primaryDigest, row := historicalPasswordFixture(t)
			ctx := context.Background()
			tx := &historicalPasswordTx{row: row}
			var borrowed pgx.Tx = tx
			switch name {
			case "unknown-purpose":
				binding.OperationID = "identity.magic-link.consume"
			case "tenant":
				binding.TenantID = ""
			case "command":
				binding.CommandID = "AAAAAAAAAAAAAAAAAAAAAA"
			case "flow":
				binding.AnonymousFlowID = ""
			case "user-binding":
				binding.UserID = plan.UserID
			case "record-binding":
				binding.RecordID = string(plan.ID)
			case "link-mode":
				binding.LinkMode = 1
			case "zero-primary-digest":
				primaryDigest = [32]byte{}
			case "zero-plan":
				plan = kernel.MFAContinuationPlan{}
			case "nil-context":
				ctx = nil
			case "nil-tx":
				borrowed = nil
			}
			if err := VerifyHistoricalPasswordContinuation(ctx, borrowed, binding, plan, primaryDigest); !errors.Is(err, identity.ForbiddenError{}) {
				t.Fatal("invalid history input did not deny", err)
			}
			if tx.queries != 0 {
				t.Fatal("invalid history input reached storage")
			}
		})
	}
}

func TestVerifyHistoricalPasswordContinuationPreservesCancellationAndRedactsStorageFailure(t *testing.T) {
	binding, plan, primaryDigest, row := historicalPasswordFixture(t)
	for _, name := range []string{"before-read", "during-read", "after-read", "storage"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			tx := &historicalPasswordTx{row: row}
			if name == "before-read" {
				cancel()
			} else if name == "during-read" || name == "after-read" {
				tx.afterQuery = cancel
			}
			if name == "during-read" || name == "storage" {
				tx.row.err = errors.New("private storage detail")
			}
			err := VerifyHistoricalPasswordContinuation(ctx, tx, binding, plan, primaryDigest)
			if name == "storage" {
				if !errors.Is(err, identity.UnavailableError{}) || err.Error() == tx.row.err.Error() {
					t.Fatal("storage failure was not safely classified", err)
				}
			} else if !errors.Is(err, context.Canceled) {
				t.Fatal("history read lost cancellation", err)
			}
		})
	}
}

func TestVerifyHistoricalPasswordContinuationBoundsBorrowedRead(t *testing.T) {
	binding, plan, primaryDigest, row := historicalPasswordFixture(t)
	for _, earlierDeadline := range []bool{false, true} {
		ctx := context.Background()
		if earlierDeadline {
			bounded, cancel := context.WithTimeout(ctx, time.Second)
			defer cancel()
			ctx = bounded
		}
		tx := &historicalPasswordTx{row: row}
		started := time.Now()
		if err := VerifyHistoricalPasswordContinuation(ctx, tx, binding, plan, primaryDigest); err != nil {
			t.Fatal(err)
		}
		if tx.deadline.IsZero() || tx.deadline.After(time.Now().Add(5*time.Second)) || tx.deadline.Before(started) {
			t.Fatal("historical read had no bounded deadline")
		}
		if earlierDeadline {
			original, _ := ctx.Deadline()
			if !tx.deadline.Equal(original) {
				t.Fatal("historical read replaced the earlier caller deadline")
			}
		}
	}
}
