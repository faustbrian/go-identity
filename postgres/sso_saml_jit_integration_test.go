//go:build integration

package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestSSOSAMLJITIdentitySharesOriginalWork(t *testing.T) {
	ctx, pool, repo := newAccountAuthorityStore(t)
	for _, schema := range []string{identifierRetirementSQL, identifierNormalizationSQL} {
		if _, err := pool.Raw().Exec(ctx, schema); err != nil {
			t.Fatal("existing identifier history", err)
		}
	}
	history, err := (SSOOIDCSubjectAvailabilityMigrationSource{Base: ssoOIDCSubjectMigrationBase(), Version: 13}).Load(ctx)
	if err != nil {
		t.Fatal("existing subject history", err)
	}
	if _, err := pool.Raw().Exec(ctx, history[len(history)-1].UpSQL()); err != nil {
		t.Fatal("shared retired-subject index", err)
	}
	key := [32]byte{11}
	domain, err := NewSSOSAMLJITDomain(repo, SSOSAMLJITDomainConfig{
		ComparisonProfile: "canonical-email-v1", CurrentIdentifierKeyVersion: 1, RetainedIdentifierKeys: map[uint32][32]byte{1: key},
	})
	if err != nil {
		t.Fatal("native SAML JIT composition", err)
	}
	for _, mode := range []string{"commit", "rollback", "own-command-only", "duplicate", "oidc-receipt", "another-work", "foreign-owner", "expired-receipt", "live-subject", "retired-subject", "reused-email", "retired-email", "expired", "past-original-grant", "no-consumption", "missing-intent", "changed-intent", "oidc-field", "wrong-comparison", "oidc-operation"} {
		t.Run(mode, func(t *testing.T) {
			intent := ssoSAMLJITIntentFixture()
			intent.Account.Account.TenantID = "tenant-a"
			intent.Account.Credential.Credential.TenantID = "tenant-a"
			intent.Account.Account.Subject = "saml-subject-" + mode
			intent.Account.Account.ID = identity.AccountID("saml-account-" + mode)
			intent.Account.Credential.Credential.ID = identity.CredentialID("saml-credential-" + mode)
			intent.Account.Account.UserID = identity.UserID("saml-user-" + mode)
			intent.Account.Credential.Credential.UserID = intent.Account.Account.UserID
			intent.Email.ID = identity.IdentifierID("saml-email-" + mode)
			intent.Email.UserID = intent.Account.Account.UserID
			intent.Email.CanonicalValue = mode + "@enterprise.example"
			intent.Email.DisplayValue = intent.Email.CanonicalValue
			intent.Email.NormalizationProfile = "canonical-email"
			intent.Email.NormalizationVersion = 1
			now := time.Now().UTC().Truncate(time.Microsecond)
			intent.ValidUntil = now.Add(15 * time.Second)
			if mode == "expired" {
				intent.ValidUntil = now.Add(-time.Second)
			}
			if mode == "wrong-comparison" {
				intent.ComparisonProfile = "canonical-email-v2"
			}
			spec, _ := samlSigninAccountCommand(t, intent.Account)
			if mode == "oidc-operation" {
				spec, _ = ssoOIDCSigninAccountCommand(t, intent.Account)
			}
			field, err := SSOSAMLJITIntentField(intent)
			if err != nil {
				t.Fatal("freeze native SAML intent", err)
			}
			if mode == "oidc-field" {
				field.Name = ssoOIDCJITIntentField
			}
			if mode != "missing-intent" {
				spec.Fields = append(spec.Fields, field)
			}
			command := ssoOIDCAccountPreAuthCommand(t, spec)
			_, plan := samlSigninPlanFixture(t)
			var owner FeatureExecutionContributor = &samlSigninAccountParticipant{}
			if mode == "oidc-operation" {
				_, plan = ssoOIDCSigninPlanFixture(t)
				owner = &ssoOIDCSigninAccountParticipant{}
			}
			plan.Capability.ExpiresAt = now.Add(30 * time.Second)
			if mode == "past-original-grant" {
				plan.Capability.ExpiresAt = now.Add(10 * time.Second)
			}
			seed := func(sql string, args ...any) {
				t.Helper()
				if _, err := pool.Raw().Exec(ctx, sql, args...); err != nil {
					t.Fatal("existing identity fixture", err)
				}
			}
			switch mode {
			case "reused-email":
				seed(`INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,display_value,verified,is_primary,version,verification_state,verification_version)
VALUES('tenant-a','owner','existing-saml-email','email',$1::text,$1::text,false,false,1,1,1)`, intent.Email.CanonicalValue)
			case "retired-email":
				digest := identifierReuseDigest(key, "tenant-a", identity.IdentifierEmail, intent.Email.CanonicalValue)
				seed(`INSERT INTO identity.identifier_retirements(tenant_id,user_id,identifier_id,kind,record_version,verification_version,removed,command_id,key_version,value_digest,retired_at,reuse_until)
VALUES('tenant-a','owner','retired-saml-email','email',1,1,true,'BAQEBAQEBAQEBAQEBAQEBA',1,$1,$2,$3)`, digest[:], now, now.Add(time.Hour))
			case "live-subject", "retired-subject":
				a := intent.Account.Account
				seed(`INSERT INTO identity.accounts(tenant_id,user_id,account_id,provider,issuer,subject,subject_key,version,social_link_version,linked)
VALUES('tenant-a','owner',$1,$2::text,$3::text,$4::text,sha256(convert_to(octet_length($2::text)::text||':'||$2::text||octet_length($3::text)::text||':'||$3::text||octet_length($4::text)::text||':'||$4::text,'UTF8')),1,1,$5)`, "existing-saml-"+mode, a.Provider, a.Issuer, a.Subject, mode == "live-subject")
			case "changed-intent":
				intent.JITPolicyVersion++
			}
			q := ProviderSigninAccountQuery{TenantID: intent.Account.Account.TenantID, Provider: intent.Account.Account.Provider, Issuer: intent.Account.Account.Issuer, Subject: intent.Account.Account.Subject}
			wantAbsent := mode != "live-subject" && mode != "retired-subject"
			if available, err := repo.SSOSAMLSubjectAvailable(ctx, q); err != nil || available != wantAbsent {
				t.Fatal("SAML subject observation confused live or retired occupancy", err)
			}
			frozen := &admittedKernelPlan{binding: spec.Binding, feature: plan.Feature, lifecycle: plan.Lifecycle,
				capability: plan.Capability, fingerprint: [32]byte{7}, contributors: []registeredContributor{{descriptor: repo.Descriptor(), contributor: repo}}}
			reservation := &reservationState{plan: frozen, journal: journalReservation{generation: 3}}
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(ctx)
			w := Work{state: &workState{tx: tx, ctx: ctx, binding: spec.Binding, generation: 3, feature: plan.Feature,
				lifecycle: &workLifecycle{plan: *plan.Lifecycle}, featureInvocation: owner, featureApplying: true,
				featureApplyCommand: &command, execution: &domainExecution{reservation: reservation}, oauthSigninStage: oauthSigninStateConsumed}}
			if err := configureKernelWork(ctx, w); err != nil {
				t.Fatal("original tenant fence", err)
			}
			if mode == "no-consumption" {
				w.state.oauthSigninStage = oauthSigninStateAbsent
			}
			user, err := domain.Apply(ctx, w, owner, command, intent)
			switch mode {
			case "commit", "rollback", "own-command-only", "duplicate", "oidc-receipt", "another-work", "foreign-owner", "expired-receipt":
				if err != nil || user != (identity.User{TenantID: "tenant-a", ID: intent.Email.UserID, Version: 1, Status: identity.StatusActive}) || w.state.binding != spec.Binding {
					t.Fatal("SAML creation failed or retargeted original command", err)
				}
				if proof, err := w.SSOSAMLJITUser(ctx, owner, command); err != nil || proof != user {
					t.Fatal("same-command SAML creation receipt", err)
				}
			case "reused-email", "retired-email", "live-subject", "retired-subject":
				var conflict identity.ConflictError
				if !errors.As(err, &conflict) || user != (identity.User{}) || w.state.failed == nil {
					t.Fatal("existing or retired identity was not rejected", err)
				}
			default:
				if err == nil || user != (identity.User{}) || w.state.failed == nil {
					t.Fatal("invalid original SAML callback created a user", err)
				}
			}
			switch mode {
			case "own-command-only":
				copy := ssoOIDCAccountPreAuthCommand(t, spec)
				if got, err := w.SSOSAMLJITUser(ctx, owner, copy); err == nil || got != (identity.User{}) || w.state.failed == nil {
					t.Fatal("reconstructed command borrowed original SAML receipt")
				}
			case "duplicate":
				if _, err := domain.Apply(ctx, w, owner, command, intent); err == nil || w.state.failed == nil {
					t.Fatal("duplicate creation did not poison original Work")
				}
			case "oidc-receipt":
				if got, err := w.SSOOIDCJITUser(ctx, owner, command); err == nil || got != (identity.User{}) || w.state.failed == nil {
					t.Fatal("OIDC receipt admitted an SAML creation")
				}
			case "another-work":
				separate := *w.state
				separate.ssoOIDCJITCreation = nil
				other := Work{state: &separate}
				if got, err := other.SSOSAMLJITUser(ctx, owner, command); err == nil || got != (identity.User{}) || other.state.failed == nil {
					t.Fatal("another Work reconstructed the original SAML receipt")
				}
			case "foreign-owner":
				if got, err := w.SSOSAMLJITUser(ctx, &samlSigninAccountParticipant{}, command); err == nil || got != (identity.User{}) || w.state.failed == nil {
					t.Fatal("another invocation borrowed the original SAML receipt")
				}
			case "expired-receipt":
				w.state.ssoOIDCJITCreation.validUntil = now.Add(-time.Second)
				var forbidden identity.ForbiddenError
				if got, err := w.SSOSAMLJITUser(ctx, owner, command); !errors.As(err, &forbidden) || got != (identity.User{}) || w.state.failed == nil {
					t.Fatal("expired original creation receipt was renewed", err)
				}
			}
			if mode == "commit" {
				w.state.featureApplying, w.state.featureApplyCommand, w.state.featureCommitCommand = false, nil, &command
				w.state.oauthSigninStage = oauthSigninStateFinalized
				if got, err := w.SSOSAMLJITUser(ctx, owner, command); err != nil || got != user {
					t.Fatal("final check lost original SAML creation receipt", err)
				}
				if err := tx.Commit(ctx); err != nil {
					t.Fatal("native transaction commit", err)
				}
			} else if err := tx.Rollback(ctx); err != nil {
				t.Fatal("native transaction rollback", err)
			}
			assertSSOSAMLJITIdentityRows(t, repo, ctx, intent, mode == "commit")
			if mode == "commit" {
				if available, err := repo.SSOSAMLSubjectAvailable(ctx, q); err != nil || available {
					t.Fatal("committed SAML subject remained available", err)
				}
			}
		})
	}
}

func assertSSOSAMLJITIdentityRows(t *testing.T, repo *Repository, ctx context.Context, intent SSOSAMLJITIntent, want bool) {
	t.Helper()
	a, i := intent.Account.Account, intent.Email
	var users, identifiers, credentials, accounts, associations int
	err := repo.pool.Raw().QueryRow(ctx, `SELECT
(SELECT count(*) FROM identity.users WHERE tenant_id=$1 AND user_id=$2),
(SELECT count(*) FROM identity.identifiers WHERE tenant_id=$1 AND user_id=$2),
(SELECT count(*) FROM identity.credential_references WHERE tenant_id=$1 AND user_id=$2),
(SELECT count(*) FROM identity.accounts WHERE tenant_id=$1 AND user_id=$2),
(SELECT count(*) FROM identity.account_credentials WHERE tenant_id=$1 AND user_id=$2)`, string(a.TenantID), string(a.UserID)).Scan(&users, &identifiers, &credentials, &accounts, &associations)
	wantCount := 0
	if want {
		wantCount = 1
	}
	if err != nil || users != wantCount || identifiers != wantCount || credentials != wantCount || accounts != wantCount || associations != wantCount {
		t.Fatalf("partial or repeated SAML identity: users=%d identifiers=%d credentials=%d accounts=%d associations=%d want=%d: %v", users, identifiers, credentials, accounts, associations, wantCount, err)
	}
	if !want {
		return
	}
	var exactUser, exactEmail, exactReference bool
	err = repo.pool.Raw().QueryRow(ctx, `SELECT
EXISTS(SELECT 1 FROM identity.users WHERE tenant_id=$1 AND user_id=$2 AND status='active' AND version=1),
EXISTS(SELECT 1 FROM identity.identifiers WHERE tenant_id=$1 AND user_id=$2 AND identifier_id=$3 AND kind='email'
AND canonical_value=$4 AND display_value=$4 AND verified AND NOT is_primary AND version=1 AND verification_state=2
AND verification_version=1 AND verified_at IS NOT NULL AND normalization_profile=$5 AND normalization_version=1),
EXISTS(SELECT 1 FROM identity.credential_references WHERE tenant_id=$1 AND user_id=$2 AND credential_id=$6 AND enabled AND expires_at IS NULL)`,
		string(a.TenantID), string(a.UserID), string(i.ID), i.CanonicalValue, i.NormalizationProfile, string(intent.Account.Credential.Credential.ID)).Scan(&exactUser, &exactEmail, &exactReference)
	if err != nil || !exactUser || !exactEmail || !exactReference {
		t.Fatal("native SAML identity did not retain exact initial state", err)
	}
	got, err := repo.getSSOProviderSigninAccount(ctx, ProviderSigninAccountQuery{TenantID: a.TenantID, Provider: a.Provider, Issuer: a.Issuer, Subject: a.Subject})
	if err != nil || got != intent.Account || !strings.HasPrefix(got.Account.Provider, "sso.saml.v1.") {
		t.Fatal("committed native SAML account cannot use the existing linked-signin lookup", err)
	}
}
