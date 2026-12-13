//go:build integration

package reference_test

import (
	"context"
	"reflect"
	"slices"
	"strconv"
	"testing"

	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/jackc/pgx/v5"
)

// The caller owns genuine enrollment/proof production, admission and the one
// fixture hold release. Output-disposal witnesses run before the returned
// closure, because their custody observations include these native materials.
func proveReferenceMFAMaterialPages(t *testing.T, ctx context.Context, f liveStores,
	worker *reference.UserAnonymizationMFAMaterialWorker, admitted identity.CommandResult,
) func() {
	t.Helper()
	receipt := admitted.UserAnonymize
	if worker == nil || admitted.Outcome != identity.CommitOutcomeCommitted || receipt == nil ||
		!receipt.LegalHold || receipt.Status != identity.RevocationPending ||
		admitted.Binding.UserID == "" || admitted.Binding.ActorID == identity.ActorID(admitted.Binding.UserID) {
		t.Fatal("MFA material pages require the real worker and independently admitted held target")
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID,
		CascadeID: receipt.CascadeID, Generation: receipt.Generation}
	admin := identity.UserID(admitted.Binding.ActorID)
	before := observeReferenceMFAMaterial(t, ctx, f.pool.Raw(), scope.TenantID, scope.UserID)
	adminBefore := observeReferenceMFAMaterial(t, ctx, f.pool.Raw(), scope.TenantID, admin)
	material := 0
	for _, row := range before.rows {
		material += row.present
	}
	if material == 0 || len(adminBefore.rows) == 0 {
		t.Fatal("MFA page witness needs genuine target material and independent administrator custody")
	}
	pending := observeReferenceSignupOutputAdmission(t, ctx, f, scope, true)
	unchanged := func() {
		t.Helper()
		if !reflect.DeepEqual(observeReferenceMFAMaterial(t, ctx, f.pool.Raw(), scope.TenantID, scope.UserID), before) ||
			!reflect.DeepEqual(observeReferenceMFAMaterial(t, ctx, f.pool.Raw(), scope.TenantID, admin), adminBefore) ||
			observeReferenceSignupOutputAdmission(t, ctx, f, scope, true) != pending {
			t.Fatal("held or rejected MFA page changed independent custody or its pending admission")
		}
	}
	wrongGeneration, wrongUser := scope, scope
	wrongGeneration.Generation++
	wrongUser.UserID = admin
	for range 2 {
		proveReferenceMFAMaterialAdmission(t, worker.SweepTOTPFactors, ctx, scope, wrongGeneration, wrongUser,
			mfapg.UserAnonymizeTOTPFactorPage{Limit: 1}, mfapg.UserAnonymizeTOTPFactorPageResult{Held: true}, unchanged)
		proveReferenceMFAMaterialAdmission(t, worker.SweepOTPFactors, ctx, scope, wrongGeneration, wrongUser,
			mfapg.UserAnonymizeOTPFactorPage{Limit: 1}, mfapg.UserAnonymizeOTPFactorPageResult{Held: true}, unchanged)
		proveReferenceMFAMaterialAdmission(t, worker.SweepTOTPVerification, ctx, scope, wrongGeneration, wrongUser,
			mfapg.UserAnonymizeTOTPVerificationPage{Limit: 1}, mfapg.UserAnonymizeTOTPVerificationPageResult{Held: true}, unchanged)
		proveReferenceMFAMaterialAdmission(t, worker.SweepOTPVerification, ctx, scope, wrongGeneration, wrongUser,
			mfapg.UserAnonymizeOTPVerificationPage{Limit: 1}, mfapg.UserAnonymizeOTPVerificationPageResult{Held: true}, unchanged)
		proveReferenceMFAMaterialAdmission(t, worker.SweepRecoveryCodes, ctx, scope, wrongGeneration, wrongUser,
			mfapg.UserAnonymizeRecoveryPage{}, mfapg.UserAnonymizeRecoveryPageResult{Held: true}, unchanged)
	}
	return func() {
		t.Helper()
		pending.holdVersion++
		if observeReferenceSignupOutputAdmission(t, ctx, f, scope, false) != pending {
			t.Fatal("fixture hold release changed the immutable MFA admission")
		}
		// Other disposal witnesses may have removed output, never factor or proof
		// material. Observe those independent boundaries again before paging.
		current := observeReferenceMFAMaterial(t, ctx, f.pool.Raw(), scope.TenantID, scope.UserID)
		if !reflect.DeepEqual(current, before) {
			t.Fatal("an earlier disposal witness changed native MFA material")
		}
		assertCustody := func(want referenceMFAMaterialSnapshot) {
			t.Helper()
			if !reflect.DeepEqual(observeReferenceMFAMaterial(t, ctx, f.pool.Raw(), scope.TenantID, scope.UserID), want) ||
				!reflect.DeepEqual(observeReferenceMFAMaterial(t, ctx, f.pool.Raw(), scope.TenantID, admin), adminBefore) ||
				observeReferenceSignupOutputAdmission(t, ctx, f, scope, false) != pending {
				t.Fatal("committed MFA page changed retained history, unrelated custody or pending admission")
			}
		}
		proveReferenceMFAMaterialTraversal(t, "totp-proof", &current, assertCustody,
			func(after string) (mfapg.UserAnonymizeTOTPVerificationPageResult, error) {
				return worker.SweepTOTPVerification(ctx, scope, mfapg.UserAnonymizeTOTPVerificationPage{AfterProofID: after, Limit: 1})
			}, func(row referenceMFAMaterialRow, more bool) mfapg.UserAnonymizeTOTPVerificationPageResult {
				return mfapg.UserAnonymizeTOTPVerificationPageResult{Examined: 1, Erased: uint16(row.present), NextProofID: row.id, More: more}
			})
		proveReferenceMFAMaterialTraversal(t, "otp-proof", &current, assertCustody,
			func(after string) (mfapg.UserAnonymizeOTPVerificationPageResult, error) {
				return worker.SweepOTPVerification(ctx, scope, mfapg.UserAnonymizeOTPVerificationPage{AfterProofID: after, Limit: 1})
			}, func(row referenceMFAMaterialRow, more bool) mfapg.UserAnonymizeOTPVerificationPageResult {
				return mfapg.UserAnonymizeOTPVerificationPageResult{Examined: 1, Erased: uint16(row.present), NextProofID: row.id, More: more}
			})
		proveReferenceMFAMaterialTraversal(t, "totp-factor", &current, assertCustody,
			func(after string) (mfapg.UserAnonymizeTOTPFactorPageResult, error) {
				return worker.SweepTOTPFactors(ctx, scope, mfapg.UserAnonymizeTOTPFactorPage{AfterFactorID: after, Limit: 1})
			}, func(row referenceMFAMaterialRow, more bool) mfapg.UserAnonymizeTOTPFactorPageResult {
				return mfapg.UserAnonymizeTOTPFactorPageResult{Examined: 1, Erased: referenceMFAMaterialErased(row), NextFactorID: row.id, More: more}
			})
		proveReferenceMFAMaterialTraversal(t, "otp-factor", &current, assertCustody,
			func(after string) (mfapg.UserAnonymizeOTPFactorPageResult, error) {
				return worker.SweepOTPFactors(ctx, scope, mfapg.UserAnonymizeOTPFactorPage{AfterFactorID: after, Limit: 1})
			}, func(row referenceMFAMaterialRow, more bool) mfapg.UserAnonymizeOTPFactorPageResult {
				return mfapg.UserAnonymizeOTPFactorPageResult{Examined: 1, Erased: referenceMFAMaterialErased(row), NextFactorID: row.id, More: more}
			})
		proveReferenceMFAMaterialTraversal(t, "recovery", &current, assertCustody,
			func(after string) (mfapg.UserAnonymizeRecoveryPageResult, error) {
				return worker.SweepRecoveryCodes(ctx, scope, mfapg.UserAnonymizeRecoveryPage{AfterSetID: after})
			}, func(row referenceMFAMaterialRow, more bool) mfapg.UserAnonymizeRecoveryPageResult {
				return mfapg.UserAnonymizeRecoveryPageResult{Examined: 1, Retired: row.state != 3, ErasedCodes: uint16(row.present), NextSetID: row.id, More: more}
			})
	}
}

func proveReferenceMFAMaterialAdmission[P any, R comparable](t *testing.T,
	sweep func(context.Context, kernel.UserAnonymizeCascadeScope, P) (R, error), ctx context.Context,
	scope, wrongGeneration, wrongUser kernel.UserAnonymizeCascadeScope, page P, held R, unchanged func(),
) {
	t.Helper()
	if got, err := sweep(ctx, scope, page); err != nil || got != held {
		t.Fatal("current hold did not inhibit the selected native material page", err)
	}
	unchanged()
	var zero R
	for _, wrong := range []kernel.UserAnonymizeCascadeScope{wrongGeneration, wrongUser} {
		if got, err := sweep(ctx, wrong, page); err == nil || got != zero {
			t.Fatal("a material page accepted the wrong subject/generation or exposed progress")
		}
		unchanged()
	}
}

func proveReferenceMFAMaterialTraversal[R comparable](t *testing.T, kind string, current *referenceMFAMaterialSnapshot,
	assertCustody func(referenceMFAMaterialSnapshot), sweep func(string) (R, error), wantPage func(referenceMFAMaterialRow, bool) R,
) {
	t.Helper()
	var selected []int
	for i, row := range current.rows {
		if row.kind == kind {
			selected = append(selected, i)
		}
	}
	after := ""
	for ordinal, index := range selected {
		row := current.rows[index]
		want := *current
		want.rows = slices.Clone(current.rows)
		changed := row.present != 0 || ((kind == "totp-factor" || kind == "otp-factor" || kind == "recovery") && row.state != 3)
		if changed {
			want.rows[index].present = 0
			want.rows[index].materialDigest = row.emptyDigest
			if kind == "totp-factor" || kind == "otp-factor" || kind == "recovery" {
				want.rows[index].state = 3
				want.rows[index].version++
				want.authorityVersion++
				if kind != "recovery" && row.state == 2 {
					want.activeFactors--
				}
			}
		}
		if got, err := sweep(after); err != nil || got != wantPage(row, ordinal+1 < len(selected)) {
			t.Fatal(kind, "worker did not commit the exact observed one-row native page", err)
		}
		assertCustody(want)
		*current = want
		after = row.id
	}
	var zero R
	if got, err := sweep(after); err != nil || got != zero {
		t.Fatal(kind, "native material cursor did not drain without progress", err)
	}
	assertCustody(*current)
	// Repeat from the original cursor: retained rows must remain discoverable,
	// but neither erasure nor authority changes may happen twice.
	if len(selected) != 0 {
		first := current.rows[selected[0]]
		if got, err := sweep(""); err != nil || got != wantPage(first, len(selected) > 1) {
			t.Fatal(kind, "material-page replay duplicated an effect or lost retained history", err)
		}
		assertCustody(*current)
	}
}

func referenceMFAMaterialErased(row referenceMFAMaterialRow) uint16 {
	if row.present != 0 || row.state != 3 {
		return 1
	}
	return 0
}

type referenceMFAMaterialRow struct {
	kind, id, retainedDigest, materialDigest, emptyDigest string
	state, present                                        int
	version                                               uint64
}

type referenceMFAMaterialSnapshot struct {
	rows             []referenceMFAMaterialRow
	authorityVersion uint64
	activeFactors    int
}

func observeReferenceMFAMaterial(t *testing.T, ctx context.Context, q interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
	QueryRow(context.Context, string, ...any) pgx.Row
}, tenant identity.TenantID, user identity.UserID) referenceMFAMaterialSnapshot {
	t.Helper()
	var result referenceMFAMaterialSnapshot
	var authority string
	if err := q.QueryRow(ctx, `SELECT version::text,active_factors FROM identity_mfa.factor_authorities
 WHERE tenant_id=$1 AND user_id=$2`, string(tenant), string(user)).Scan(&authority, &result.activeFactors); err != nil {
		t.Fatal("observe original shared MFA authority", err)
	}
	var err error
	result.authorityVersion, err = strconv.ParseUint(authority, 10, 64)
	if err != nil || result.authorityVersion == 0 {
		t.Fatal("original shared MFA authority is malformed", err)
	}
	// Hash actual material inside PostgreSQL. Only presence, non-secret native
	// identities and comparison hashes leave the fixture's original custody.
	rows, err := q.Query(ctx, `WITH originals AS (
 SELECT 'totp-factor' kind,f.factor_id id,f.state::int state,f.row_version::text version,
 num_nonnulls(f.encrypted_secret,f.last_step)+(COALESCE(to_jsonb(f)->>'label','')<>'')::int present,
 to_jsonb(f)-ARRAY['state','row_version','encrypted_secret','last_step','label'] retained,
 jsonb_build_array(f.encrypted_secret,f.last_step,COALESCE(to_jsonb(f)->>'label','')) material,
 jsonb_build_array(NULL::bytea,NULL::numeric,''::text) empty
 FROM identity_mfa.totp_factors f WHERE f.tenant_id=$1 AND f.user_id=$2
 UNION ALL
 SELECT 'otp-factor',f.factor_id,f.state::int,f.row_version::text,
 num_nonnulls(f.identifier_id,f.identifier_version,f.verification_version)+(COALESCE(to_jsonb(f)->>'label','')<>'')::int,
 to_jsonb(f)-ARRAY['state','row_version','identifier_id','identifier_version','verification_version','label'],
 jsonb_build_array(f.identifier_id,f.identifier_version,f.verification_version,COALESCE(to_jsonb(f)->>'label','')),
 jsonb_build_array(NULL::text,NULL::numeric,NULL::numeric,''::text)
 FROM identity_mfa.otp_factors f WHERE f.tenant_id=$1 AND f.user_id=$2
 UNION ALL
 SELECT 'totp-proof',v.proof_id,0,'0',(v.record IS NOT NULL)::int,to_jsonb(v)-'record',
 to_jsonb(v.record),NULL::jsonb FROM identity_mfa.factor_verifications v WHERE v.tenant_id=$1 AND v.user_id=$2
 UNION ALL
 SELECT 'otp-proof',v.proof_id,0,'0',(v.record IS NOT NULL)::int,to_jsonb(v)-'record',
 to_jsonb(v.record),NULL::jsonb FROM identity_mfa.otp_factor_verifications v WHERE v.tenant_id=$1 AND v.user_id=$2
 UNION ALL
 SELECT 'recovery',s.set_id,s.state::int,s.row_version::text,
 (SELECT count(*)::int FROM identity_mfa.recovery_codes c WHERE c.tenant_id=s.tenant_id AND c.set_id=s.set_id AND c.digest IS NOT NULL),
 jsonb_build_object('set',to_jsonb(s)-ARRAY['state','row_version'],
 'codes',(SELECT jsonb_agg(to_jsonb(c)-'digest' ORDER BY c.code_index) FROM identity_mfa.recovery_codes c WHERE c.tenant_id=s.tenant_id AND c.set_id=s.set_id)),
 (SELECT jsonb_agg(c.digest ORDER BY c.code_index) FROM identity_mfa.recovery_codes c WHERE c.tenant_id=s.tenant_id AND c.set_id=s.set_id),
 (SELECT jsonb_agg(NULL::bytea ORDER BY c.code_index) FROM identity_mfa.recovery_codes c WHERE c.tenant_id=s.tenant_id AND c.set_id=s.set_id)
 FROM identity_mfa.recovery_sets s WHERE s.tenant_id=$1 AND s.user_id=$2
 ) SELECT kind,id,state,version,present,
 encode(sha256(convert_to(retained::text,'UTF8')),'hex'),
 encode(sha256(convert_to(COALESCE(material,'null'::jsonb)::text,'UTF8')),'hex'),
 encode(sha256(convert_to(COALESCE(empty,'null'::jsonb)::text,'UTF8')),'hex')
 FROM originals ORDER BY kind,id LIMIT 65`, string(tenant), string(user))
	if err != nil {
		t.Fatal("observe independent native MFA material custody", err)
	}
	defer rows.Close()
	for rows.Next() {
		var row referenceMFAMaterialRow
		var version string
		if err := rows.Scan(&row.kind, &row.id, &row.state, &version, &row.present,
			&row.retainedDigest, &row.materialDigest, &row.emptyDigest); err != nil {
			t.Fatal("read independent native MFA material custody", err)
		}
		row.version, err = strconv.ParseUint(version, 10, 64)
		if err != nil {
			t.Fatal("original native MFA row version is malformed", err)
		}
		if len(result.rows) == 64 || row.id == "" || len(row.retainedDigest) != 64 || len(row.materialDigest) != 64 || len(row.emptyDigest) != 64 {
			t.Fatal("native MFA witness exceeds its finite fixture or lost original custody")
		}
		result.rows = append(result.rows, row)
	}
	if err := rows.Err(); err != nil {
		t.Fatal("finish independent native MFA material observation", err)
	}
	return result
}
