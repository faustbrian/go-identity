//go:build integration

package reference_test

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	proofauth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	"github.com/faustbrian/go-identity/reference"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestReferencePostgresOTPActiveOriginalRecoveryAfterMaterialDisposal(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaOTPEnrollment: true, mfaOTPActive: true, mfaOTPActiveCase: "disposed-recovery",
	}, true)
}

func proveReferenceDisposedOTPVerifyRecovery(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, owner mfa.OTPCompletionService, proof proofauth.ProofID, factor mfa.FactorID, user identity.UserID, caller authorization.DecisionContext) {
	t.Helper()
	query := identity.RecoveryQuery{
		TenantID: otpTenant, UserID: user, ActorID: identity.ActorID(user), ActorKind: authorization.SubjectUser,
		OperationID: "identity.mfa.otp-verify", CommandID: identity.CommandID(proof), RecordID: string(factor),
	}
	requireHistoricalOutcome := func() {
		t.Helper()
		result, err := owner.RecoverOtpVerify(ctx, query, caller)
		if err != nil || !reflect.DeepEqual(result, mfa.OtpVerifyResult{Outcome: identity.CommitOutcomeCommitted}) {
			t.Fatal("original committed OTP verification did not recover without credential material", err)
		}
	}
	requireHistoricalOutcome()
	source, err := reference.NativeOTPProofErasureHistoryForIntegration(ctx, features)
	if err != nil {
		t.Fatal(err)
	}
	db := stdlib.OpenDBFromPool(f.pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	ledger, err := backend.ForNamespace("identity_mfa_otp")
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(source, ledger)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("extend populated native OTP verification history", err)
	}

	// This fixture represents only storage after disposal. The OTP-only graph
	// exercises genuine issuance and recovery, not anonymization admission,
	// whose actual hold and scope checks are exercised in the native owner.
	tag, err := f.pool.Raw().Exec(ctx, `UPDATE identity_mfa.otp_factor_verifications SET record=NULL
 WHERE tenant_id=$1 AND user_id=$2 AND proof_id=$3 AND factor_id=$4 AND record IS NOT NULL`,
		string(query.TenantID), string(query.UserID), string(proof), query.RecordID)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("dispose the genuine OTP original's stored material in the isolated fixture", err)
	}
	fresh, err := mfapg.NewOTPFactorVerificationSource(f.pool, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	got, err := fresh.Reauthentication(ctx, proof)
	if !errors.Is(err, proofauth.ErrInvalidProof) || !reflect.DeepEqual(got, proofauth.SignedReauthenticationRecord{}) {
		t.Fatal("fresh OTP proof lookup did not deny disposed material without evidence", err)
	}
	requireHistoricalOutcome()
}
