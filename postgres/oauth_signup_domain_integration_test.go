//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
)

func TestOAuthSignupIdentitySharesOriginalWork(t *testing.T) {
	ctx, pool, repo := newAccountAuthorityStore(t)
	for _, schema := range []string{identifierRetirementSQL, identifierNormalizationSQL} {
		if _, err := pool.Raw().Exec(ctx, schema); err != nil {
			t.Fatal("identifier history", err)
		}
	}
	key := [32]byte{11}
	domain, err := NewOAuthSignupDomain(repo, OAuthSignupDomainConfig{
		ComparisonProfile: "canonical-email-v1", CurrentIdentifierKeyVersion: 1, RetainedIdentifierKeys: map[uint32][32]byte{1: key},
	})
	if err != nil {
		t.Fatal("OAuth signup composition", err)
	}
	for _, mode := range []string{"commit", "rollback", "own-command-only", "duplicate", "reused-email", "retired-email", "retired-subject", "raced-email", "raced-subject", "anonymized-user", "expired", "past-original-grant", "no-consumption", "missing-intent", "changed-intent"} {
		t.Run(mode, func(t *testing.T) {
			intent := oauthSignupIntentFixture()
			intent.Account.Account.TenantID = "tenant-a"
			intent.Account.Credential.Credential.TenantID = "tenant-a"
			intent.Account.Account.Subject = "subject-" + mode
			intent.Account.Account.ID = identity.AccountID("account-" + mode)
			intent.Account.Credential.Credential.ID = identity.CredentialID("credential-" + mode)
			intent.Account.Account.UserID = identity.UserID("user-" + mode)
			intent.Account.Credential.Credential.UserID = intent.Account.Account.UserID
			intent.Email.ID = identity.IdentifierID("email-" + mode)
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
			spec, _ := signinAccountCommand(t, intent.Account)
			field, err := OAuthSignupIntentField(intent)
			if err != nil {
				t.Fatal("freeze OAuth signup intent", err)
			}
			if mode != "missing-intent" {
				spec.Fields = append(spec.Fields, field)
			}
			command := oauthSignupPreAuthCommand(t, spec)
			_, plan := oauthSigninConsumptionPlanFixture(t)
			plan.Capability.ExpiresAt = now.Add(30 * time.Second)
			if mode == "past-original-grant" {
				plan.Capability.ExpiresAt = now.Add(10 * time.Second)
			}
			seed := func(sql string, args ...any) {
				t.Helper()
				if _, err := pool.Raw().Exec(ctx, sql, args...); err != nil {
					t.Fatal("existing owner fixture", err)
				}
			}
			switch mode {
			case "anonymized-user":
				// An anonymized user keeps its row with its authority erased;
				// provisioning that ID again must not re-initialize it.
				seed(`INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('tenant-a',$1,'anonymized',3)`, string(intent.Email.UserID))
			case "reused-email":
				seed(`INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,display_value,verified,is_primary,version,verification_state,verification_version)
VALUES('tenant-a','owner','existing-jit-email','email',$1::text,$1::text,false,false,1,1,1)`, intent.Email.CanonicalValue)
			case "retired-email":
				digest := identifierReuseDigest(key, "tenant-a", identity.IdentifierEmail, intent.Email.CanonicalValue)
				seed(`INSERT INTO identity.identifier_retirements(tenant_id,user_id,identifier_id,kind,record_version,verification_version,removed,command_id,key_version,value_digest,retired_at,reuse_until)
VALUES('tenant-a','owner','retired-jit-email','email',1,1,true,'BAQEBAQEBAQEBAQEBAQEBA',1,$1,$2,$3)`, digest[:], now, now.Add(time.Hour))
			case "retired-subject":
				a := intent.Account.Account
				seed(`INSERT INTO identity.accounts(tenant_id,user_id,account_id,provider,issuer,subject,subject_key,version,social_link_version,linked)
VALUES('tenant-a','owner','retired-jit-account',$1::text,$2::text,$3::text,sha256(convert_to(octet_length($1::text)::text||':'||$1::text||octet_length($2::text)::text||':'||$2::text||octet_length($3::text)::text||':'||$3::text,'UTF8')),1,1,false)`, a.Provider, a.Issuer, a.Subject)
			case "changed-intent":
				intent.PolicyVersion++
			}
			owner := &oauthSigninAccountParticipant{}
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
			// A concurrent writer attaches the same mailbox or subject in an
			// uncommitted transaction: the occupancy checks pass, the insert
			// waits on that row, and finds it taken once it commits.
			var waited <-chan bool
			if mode == "raced-email" || mode == "raced-subject" {
				other, err := pool.Raw().Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				a := intent.Account.Account
				if mode == "raced-email" {
					_, err = other.Exec(ctx, `INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,display_value,verified,is_primary,version,verification_state,verification_version)
VALUES('tenant-a','owner','raced-jit-email','email',$1::text,$1::text,false,false,1,1,1)`, intent.Email.CanonicalValue)
				} else {
					_, err = other.Exec(ctx, `INSERT INTO identity.accounts(tenant_id,user_id,account_id,provider,issuer,subject,subject_key,version,social_link_version,linked)
VALUES('tenant-a','owner','raced-jit-account',$1::text,$2::text,$3::text,sha256(convert_to(octet_length($1::text)::text||':'||$1::text||octet_length($2::text)::text||':'||$2::text||octet_length($3::text)::text||':'||$3::text,'UTF8')),1,1,true)`, a.Provider, a.Issuer, a.Subject)
				}
				if err != nil {
					_ = other.Rollback(ctx)
					t.Fatal("stage the concurrent attach", err)
				}
				var backend int
				if err := tx.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&backend); err != nil {
					t.Fatal(err)
				}
				// Commit the concurrent attach only once the signup's backend is
				// seen waiting on a lock it has not been granted, so the insert
				// provably lost the race; give up after five seconds and report
				// it.
				observed := make(chan bool, 1)
				committed := make(chan error, 1)
				go func() {
					seen := false
					for deadline := time.Now().Add(5 * time.Second); !seen && time.Now().Before(deadline); {
						// The fixture pool holds two connections, both taken by the
						// two transactions: observe through the competing one. A
						// transaction caches pg_stat_activity, so read the live
						// lock table instead.
						if err := other.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_locks WHERE pid=$1 AND NOT granted)`, backend).Scan(&seen); err != nil {
							break
						}
						if !seen {
							time.Sleep(10 * time.Millisecond)
						}
					}
					observed <- seen
					committed <- other.Commit(ctx)
				}()
				defer func() {
					if err := <-committed; err != nil {
						t.Error("commit the concurrent attach", err)
					}
				}()
				waited = observed
			}
			user, err := domain.Apply(ctx, w, owner, command, intent)
			if waited != nil && !<-waited {
				t.Fatal("the insert did not wait on the concurrent attach")
			}
			switch mode {
			case "commit", "rollback", "own-command-only", "duplicate":
				if err != nil || user != (identity.User{TenantID: "tenant-a", ID: intent.Email.UserID, Version: 1, Status: identity.StatusActive}) || w.state.binding != spec.Binding {
					t.Fatal("creation failed or retargeted original command", err)
				}
				proof, err := w.OAuthSignupUser(ctx, owner, command)
				if err != nil || proof != user {
					t.Fatal("same-command creation proof", err)
				}
			case "reused-email", "retired-email", "retired-subject", "raced-email", "raced-subject":
				// A definite refusal, never a conflict that would tell the
				// caller an account exists.
				var forbidden identity.ForbiddenError
				if !errors.As(err, &forbidden) || errors.As(err, new(identity.ConflictError)) || user != (identity.User{}) || w.state.failed == nil {
					t.Fatal("existing or retired owner was not refused", err)
				}
			case "anonymized-user":
				// The new user's own ID taken is a structural collision of
				// this command, not an occupied identity: still a conflict.
				var conflict identity.ConflictError
				if !errors.As(err, &conflict) || user != (identity.User{}) || w.state.failed == nil {
					t.Fatal("a taken new user ID was not a conflict", err)
				}
			default:
				if err == nil || user != (identity.User{}) || w.state.failed == nil {
					t.Fatal("invalid original callback created a user", err)
				}
			}
			if mode == "own-command-only" {
				copy := oauthSignupPreAuthCommand(t, spec)
				if got, err := w.OAuthSignupUser(ctx, owner, copy); err == nil || got != (identity.User{}) || w.state.failed == nil {
					t.Fatal("reconstructed command borrowed original proof")
				}
			}
			if mode == "duplicate" {
				if _, err := domain.Apply(ctx, w, owner, command, intent); err == nil || w.state.failed == nil {
					t.Fatal("duplicate creation did not poison Work")
				}
			}
			if mode == "commit" {
				w.state.featureApplying, w.state.featureApplyCommand, w.state.featureCommitCommand = false, nil, &command
				w.state.oauthSigninStage = oauthSigninStateFinalized
				if got, err := w.OAuthSignupUser(ctx, owner, command); err != nil || got != user {
					t.Fatal("final check lost same-command creation proof", err)
				}
				if err := tx.Commit(ctx); err != nil {
					t.Fatal("native transaction commit", err)
				}
			} else if err := tx.Rollback(ctx); err != nil {
				t.Fatal("native transaction rollback", err)
			}
			if mode == "anonymized-user" {
				// The refused provisioning left the anonymized row unchanged;
				// remove the fixture so the identity check sees no new rows.
				var status string
				if err := pool.Raw().QueryRow(ctx, `DELETE FROM identity.users WHERE tenant_id='tenant-a' AND user_id=$1 RETURNING status`, string(intent.Email.UserID)).Scan(&status); err != nil || status != "anonymized" {
					t.Fatal("the anonymized user changed", status, err)
				}
			}
			assertOAuthSignupIdentityRows(t, repo, ctx, intent, mode == "commit")
		})
	}
}

func assertOAuthSignupIdentityRows(t *testing.T, repo *Repository, ctx context.Context, intent OAuthSignupIntent, want bool) {
	t.Helper()
	a, i := intent.Account.Account, intent.Email
	id := string(intent.Account.Credential.Credential.ID)
	var user, email, credential, account, association bool
	err := repo.pool.Raw().QueryRow(ctx, `SELECT
EXISTS(SELECT 1 FROM identity.users WHERE tenant_id=$1 AND user_id=$2),
EXISTS(SELECT 1 FROM identity.identifiers WHERE tenant_id=$1 AND user_id=$2),
EXISTS(SELECT 1 FROM identity.credential_references WHERE tenant_id=$1 AND user_id=$2),
EXISTS(SELECT 1 FROM identity.accounts WHERE tenant_id=$1 AND user_id=$2),
EXISTS(SELECT 1 FROM identity.account_credentials WHERE tenant_id=$1 AND user_id=$2)`, string(a.TenantID), string(a.UserID)).Scan(&user, &email, &credential, &account, &association)
	if err != nil || user != want || email != want || credential != want || account != want || association != want {
		t.Fatalf("partial OAuth signup identity: user=%t email=%t credential=%t account=%t association=%t, want=%t: %v", user, email, credential, account, association, want, err)
	}
	if !want {
		return
	}
	var exactEmail, exactReference bool
	err = repo.pool.Raw().QueryRow(ctx, `SELECT
EXISTS(SELECT 1 FROM identity.identifiers WHERE tenant_id=$1 AND user_id=$2 AND identifier_id=$3 AND kind='email'
AND canonical_value=$4 AND display_value=$4 AND verified AND NOT is_primary AND version=1 AND verification_state=2
AND verification_version=1 AND verified_at IS NOT NULL AND normalization_profile=$5 AND normalization_version=1),
EXISTS(SELECT 1 FROM identity.credential_references WHERE tenant_id=$1 AND user_id=$2 AND credential_id=$6 AND enabled AND expires_at IS NULL)`,
		string(a.TenantID), string(a.UserID), string(i.ID), i.CanonicalValue, i.NormalizationProfile, id).Scan(&exactEmail, &exactReference)
	if err != nil || !exactEmail || !exactReference {
		t.Fatal("verified mailbox or enabled credential did not retain exact initial state", err)
	}
	got, err := repo.GetProviderSigninAccount(ctx, ProviderSigninAccountQuery{TenantID: a.TenantID, Provider: a.Provider, Issuer: a.Issuer, Subject: a.Subject})
	if err != nil || got != intent.Account {
		t.Fatal("committed account cannot be used by the existing linked-signin owner", err)
	}
}

func oauthSignupPreAuthCommand(t *testing.T, spec identity.FeatureCommandSpec) identity.Command {
	t.Helper()
	command, err := identity.NewFeaturePreAuthCommand(spec, auth.NewBearerCredential(base64.RawURLEncoding.EncodeToString(make([]byte, 32))))
	if err != nil {
		t.Fatal(err)
	}
	return command
}
