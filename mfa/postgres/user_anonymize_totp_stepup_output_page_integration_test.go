//go:build integration

package mfapostgres

import (
	"context"
	"encoding/base64"
	"errors"
	"reflect"
	"slices"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// These native storage witnesses do not invent committed preparation plans.
// Reference proves genuine encrypted output dispatch and disposal separately.
func TestUserAnonymizeTOTPStepUpOutputPageNativeLineage(t *testing.T) {
	f := newSSOOIDCJITFactorMigrationFixture(t, userAnonymizeTOTPVerificationHistory())
	user, signup := f.prepare(t, "identity.password.signup")
	var ids []string
	for i := 0; i < 7; i++ {
		ids = append(ids, insertUserAnonymizeTOTPVerification(t, f, user, signup))
	}
	slices.Sort(ids)
	other, otherSignup := f.prepare(t, "identity.password.signup")
	foreign := insertUserAnonymizeTOTPVerification(t, f, other, otherSignup)
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity_mfa.factor_verifications SET record=decode('01','hex') WHERE proof_id=$1;
UPDATE identity_mfa.factor_verifications SET record=NULL WHERE proof_id=$2`, pgx.QueryExecModeSimpleProtocol, ids[0], ids[1]); err != nil {
		t.Fatal("retain unsigned and disposed original proof lineage", err)
	}
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	scope := kernel.UserAnonymizeCascadeScope{TenantID: "tenant-a", UserID: identity.UserID(user)}
	var cursor string
	var visited []string
	for {
		origins, err := readUserAnonymizeTOTPStepUpOutputOrigins(f.ctx, tx, scope, cursor, 2)
		if err != nil || len(origins) > 3 {
			t.Fatal("native step-up discovery lost its bounded prefix", len(origins), err)
		}
		if len(origins) == 0 {
			break
		}
		more := len(origins) > 2
		if more {
			origins = origins[:2]
		}
		for _, origin := range origins {
			if origin.proof <= cursor || string(origin.original) != origin.proof || origin.proof == foreign {
				t.Fatal("native discovery substituted original command, order or subject")
			}
			visited = append(visited, origin.proof)
			cursor = origin.proof
		}
		if !more {
			empty, err := readUserAnonymizeTOTPStepUpOutputOrigins(f.ctx, tx, scope, cursor, 2)
			if err != nil || len(empty) != 0 {
				t.Fatal("native discovery did not terminate after the final original", err)
			}
			break
		}
	}
	if !reflect.DeepEqual(visited, ids) {
		t.Fatal("signed material state changed historical origin discovery")
	}
	for _, foreignScope := range []kernel.UserAnonymizeCascadeScope{
		{TenantID: "foreign-tenant", UserID: identity.UserID(user)},
		{TenantID: "tenant-a", UserID: "absent-subject"},
	} {
		origins, err := readUserAnonymizeTOTPStepUpOutputOrigins(f.ctx, tx, foreignScope, "", 64)
		if err != nil || len(origins) != 0 {
			t.Fatal("foreign native subject discovered step-up originals", err)
		}
	}
}

func TestUserAnonymizeTOTPStepUpOutputPageHeldBeforeOptionalSchema(t *testing.T) {
	f := newSSOOIDCJITFactorMigrationFixture(t, ContinuationMigrationSource{Base: MigrationSource{Version: 1}, Version: 2})
	user, signup := f.prepare(t, "identity.password.signup")
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.factor_authorities(tenant_id,user_id,version,active_factors,initialized_command_id,initialized_purpose) VALUES('tenant-a',$1,7,0,$2,'identity.password.signup')`, user, signup); err != nil {
		t.Fatal(err)
	}
	scope, selection, _, _ := prepareContinuationScopeErasureAdmission(t, f, user)
	for _, held := range []bool{true, false} {
		if !held {
			releaseTOTPURIOutputPageHold(t, f, user)
		}
		tx, err := f.pool.Raw().Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		func() {
			defer tx.Rollback(context.Background())
			got, err := EraseUserAnonymizeTOTPStepUpOutputPage(f.ctx, tx, scope, selection, UserAnonymizeTOTPStepUpOutputPage{Limit: 1})
			if held && (err != nil || got != (UserAnonymizeTOTPStepUpOutputPageResult{Held: true})) {
				t.Fatal("hold inspected optional native step-up schema or disclosed progress", got, err)
			}
			if !held && (err == nil || got != (UserAnonymizeTOTPStepUpOutputPageResult{})) {
				t.Fatal("missing optional step-up schema returned successful progress", got, err)
			}
		}()
	}
}

func TestUserAnonymizeTOTPStepUpOutputPageRequiresExactKernelOriginal(t *testing.T) {
	f := newSSOOIDCJITFactorMigrationFixture(t, userAnonymizeTOTPVerificationHistory())
	user, signup := f.prepare(t, "identity.password.signup")
	id := insertUserAnonymizeTOTPVerification(t, f, user, signup)
	scope, selection, _, _ := prepareContinuationScopeErasureAdmission(t, f, user)
	releaseTOTPURIOutputPageHold(t, f, user)
	installTOTPStepUpOutputPageKernelSchema(t, f)
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	// This native committed command lacks the real bound plan and receipt.
	// It must reach the kernel owner and fail rather than count as disposed.
	got, err := EraseUserAnonymizeTOTPStepUpOutputPage(f.ctx, tx, scope, selection, UserAnonymizeTOTPStepUpOutputPage{Limit: 64})
	var conflict identity.ConflictError
	if !errors.As(err, &conflict) || got != (UserAnonymizeTOTPStepUpOutputPageResult{}) {
		t.Fatal("native origin bypassed exact committed step-up authority", got, err)
	}
	assertGeneratedOutputConsumerPending(t, f.ctx, tx, scope)
	var command []byte
	var retained bool
	if err := tx.QueryRow(f.ctx, `SELECT command_id,record IS NOT NULL FROM identity_mfa.factor_verifications WHERE proof_id=$1`, id).Scan(&command, &retained); err != nil || base64.RawURLEncoding.EncodeToString(command) != id || !retained {
		t.Fatal("failed output dispatch changed ordinary proof history", err)
	}
}

func TestUserAnonymizeTOTPStepUpOutputPagePublicEmptyAndForeignAdmission(t *testing.T) {
	f := newSSOOIDCJITFactorMigrationFixture(t, userAnonymizeTOTPVerificationHistory())
	user, signup := f.prepare(t, "identity.password.signup")
	id := insertUserAnonymizeTOTPVerification(t, f, user, signup)
	scope, selection, _, _ := prepareContinuationScopeErasureAdmission(t, f, user)
	releaseTOTPURIOutputPageHold(t, f, user)
	for _, edit := range []func(*kernel.UserAnonymizeCascadeScope, *kernel.UserAnonymizeConsumerSelection){
		nil,
		func(s *kernel.UserAnonymizeCascadeScope, _ *kernel.UserAnonymizeConsumerSelection) {
			s.UserID = "other-subject"
		},
		func(s *kernel.UserAnonymizeCascadeScope, _ *kernel.UserAnonymizeConsumerSelection) {
			s.TenantID = "other-tenant"
		},
		func(s *kernel.UserAnonymizeCascadeScope, _ *kernel.UserAnonymizeConsumerSelection) { s.Generation++ },
		func(_ *kernel.UserAnonymizeCascadeScope, s *kernel.UserAnonymizeConsumerSelection) {
			s.Contract.Version++
		},
		func(_ *kernel.UserAnonymizeCascadeScope, s *kernel.UserAnonymizeConsumerSelection) {
			s.RetentionPolicyVersion++
		},
	} {
		tx, err := f.pool.Raw().Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		selected, pinned := scope, selection
		if edit != nil {
			edit(&selected, &pinned)
		}
		got, callErr := EraseUserAnonymizeTOTPStepUpOutputPage(f.ctx, tx, selected, pinned, UserAnonymizeTOTPStepUpOutputPage{AfterProofID: id, Limit: 1})
		_ = tx.Rollback(context.Background())
		if (edit == nil && callErr != nil) || (edit != nil && callErr == nil) || got != (UserAnonymizeTOTPStepUpOutputPageResult{}) {
			t.Fatal("empty step-up page admitted changed scope or disclosed progress", got, callErr)
		}
	}
}

func installTOTPStepUpOutputPageKernelSchema(t *testing.T, f *ssoOIDCJITFactorMigrationFixture) {
	t.Helper()
	accounts := kernel.AccountMigrationSource{Base: kernel.CredentialMigrationSource{Base: kernel.StatusMigrationSource{Base: kernel.MigrationSource{}, Version: 10}, Version: 11}, Version: 12}
	prepared := kernel.AdmissionPreparationMigrationSource{Base: kernel.PreparationMigrationSource{Base: accounts, Version: 13}, Version: 14}
	counters, err := (kernel.CounterPreparationMigrationSource{Base: prepared, Version: 21}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	f.apply(t, counters[len(counters)-1])
	disposal, err := (kernel.UserAnonymizeTOTPStepUpOutputMigrationSource{Version: 22, ValidationVersion: 23}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, migration := range disposal {
		f.apply(t, migration)
	}
}
