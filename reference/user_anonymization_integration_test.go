//go:build integration

package reference_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	primitive "github.com/faustbrian/go-password/v2"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-webauthn"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestReferencePostgresUserAnonymization(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true, userAnonymization: true,
	}, true)
}

type referenceUserAnonymizationPolicy struct{ admin, target identity.UserID }

func (p *referenceUserAnonymizationPolicy) Decide(ctx context.Context, dc authorization.DecisionContext) (authorization.Decision, error) {
	if dc.Request.Action != identity.UserAnonymizeOperation {
		return (referenceRegistrationPolicy{}).Decide(ctx, dc)
	}
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	r := dc.Request
	decision := authorization.Decision{Outcome: authorization.Deny, Revision: dc.PolicyRevision}
	if dc.PolicyRevision == 9 && p.admin != "" && p.target != "" && r.Tenant == otpTenant && r.Subject.Kind == authorization.SubjectUser &&
		r.Subject.ID == authorization.SubjectID(p.admin) && r.Resource.Type == "identity.user" && r.Resource.ID == authorization.ResourceID(p.target) {
		decision.Outcome = authorization.Allow
	}
	return decision, nil
}

func configureReferenceUserAnonymization(c *reference.StoreConfiguration) {
	consumers := make(map[string]kernel.StatusConsumerContract)
	for _, owner := range identity.UserAnonymizeConsumers() {
		consumers[owner] = kernel.StatusConsumerContract{Version: 1, Fingerprint: sha256.Sum256([]byte("reference:" + owner))}
	}
	c.UserAnonymization = &reference.UserAnonymizationConfiguration{PolicyID: "reference-administrative-privacy", Audience: "reference-user-anonymization", ProofMaximumAge: time.Minute,
		RetentionPolicyVersion: 11, MaximumCascadeDuration: time.Hour, ConsumerContracts: consumers}
	c.PasswordVerification.Native.Targets = append(c.PasswordVerification.Native.Targets, passwordpg.ReauthenticationTarget{
		Purpose: "identity.password.verify", Action: identity.UserAnonymizeOperation, Audience: c.UserAnonymization.Audience,
	})
}

func installReferenceUserAnonymizationIndex(t *testing.T, ctx context.Context, stores reference.StoreSet, pool *database.Pool) {
	t.Helper()
	request := reference.ReferenceMigrationCheckRequest{Modules: []reference.ModuleID{"passkey/postgres"}}
	check, err := stores.ReferenceMigrationCheck(ctx, request)
	if err != nil || len(check.Statuses) != 1 || check.Statuses[0].Compatibility != reference.MigrationRequired {
		t.Fatal("transactional history must leave the required native Passkey index pending", err)
	}
	source, err := stores.UserAnonymizationPasskeyMigrationSource()
	if err != nil {
		t.Fatal(err)
	}
	db := stdlib.OpenDBFromPool(pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	backend, err = backend.ForNamespace(reference.UserAnonymizationPasskeyMigrationNamespace)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(source, backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("apply the real concurrent Passkey index", err)
	}
	check, err = stores.ReferenceMigrationCheck(ctx, request)
	if err != nil || len(check.Statuses) != 1 || check.Statuses[0].Compatibility != reference.MigrationCompatible {
		t.Fatal("native index did not satisfy the selected graph's readiness", err)
	}
}

func proveReferenceUserAnonymization(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, c reference.StoreConfiguration, policy *referenceUserAnonymizationPolicy, client *http.Client, url, origin string, messages <-chan string) {
	t.Helper()
	owner, err := features.UserAnonymization()
	if err != nil {
		t.Fatal("selected native anonymization handle unavailable", err)
	}
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	transport := *client
	transport.Jar = nil
	actorCookies, actorWire := referenceImpersonationAdmin(t, ctx, &transport, url, origin, features, workers, messages, "anonymization-actor")
	actor := organizationHumanFromSession(t, ctx, sessions, actorCookies, actorWire)
	targetCookies, targetWire := referenceImpersonationAdmin(t, ctx, &transport, url, origin, features, workers, messages, "anonymization-target", func(first organizationTestHuman) {
		// Register the key while its password-only enrollment profile is
		// applicable. The same user then enrolls TOTP and signs in with it.
		proveReferencePasskey(t, ctx, features, c, first.user, first.cookies, first.csrf, true, nil,
			func(webauthn.Credential, *ecdsa.PrivateKey, []byte) {})
	})
	target := organizationHumanFromSession(t, ctx, sessions, targetCookies, targetWire)
	policy.admin, policy.target = actor.user, target.user
	credentials := func(cookies []*http.Cookie, wire string) reference.AdminUserAnonymizeSession {
		t.Helper()
		csrf, err := session.ParseCSRFToken(wire)
		if err != nil || len(cookies) != 1 {
			t.Fatal("original authenticated cookie or synchronizer unavailable", err)
		}
		return reference.AdminUserAnonymizeSession{Cookie: auth.NewBearerCredential(cookies[0].Value), CSRF: csrf}
	}
	admin := credentials(actorCookies, actorWire)
	other := credentials(targetCookies, targetWire)
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=legal_hold_version+1 WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(target.user)); err != nil {
		t.Fatal("set independent legal hold for the enrolled target fixture", err)
	}
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	input := reference.AdminUserAnonymizeIntent{CommandID: id, TenantID: otpTenant, TargetID: target.user, Reason: "retention-expired", CorrelationID: string(id)}
	if rejected, err := owner.Prepare(ctx, input, other); err == nil || rejected != (identity.Command{}) {
		t.Fatal("target session received an administrator's typed intent", err)
	}
	command, err := owner.Prepare(ctx, input, admin)
	spec, ok := command.UserAnonymize()
	if err != nil || !ok || spec.Binding.ActorID != identity.ActorID(actor.user) || spec.Binding.UserID != target.user || spec.ExpectedLegalHoldVersion < 2 {
		t.Fatal("public preparation did not return the exact original administrator and held target", err)
	}
	secret, err := primitive.NewSecret([]byte("synthetic-registration-password"))
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Destroy()
	verified, err := owner.VerifyPassword(ctx, command, password.CookieVerificationRequest{Request: password.VerificationRequest{
		Session: admin.Cookie, Password: secret, Network: "127.0.0.1", Device: "reference-anonymization",
	}, CSRFToken: admin.CSRF})
	if err != nil || verified.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("original administrator password proof did not commit", err)
	}
	type authorityVersions struct{ authorization, factor, passkey uint64 }
	read := func(user identity.UserID) authorityVersions {
		t.Helper()
		var result authorityVersions
		if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT version::bigint FROM authorization_subject_authorities WHERE tenant_id=$1 AND subject_id=$2 AND policy_namespace='identity-self'),
 (SELECT version::bigint FROM identity_mfa.factor_authorities WHERE tenant_id=$1 AND user_id=$2),
 COALESCE((SELECT authority_version::bigint FROM identity_passkey.user_handles WHERE tenant_id=$1 AND user_id=$2 AND rp_namespace=$3),0)`,
			otpTenant, string(user), c.Passkey.RPNamespace).Scan(&result.authorization, &result.factor, &result.passkey); err != nil {
			t.Fatal("observe authoritative target or actor states", err)
		}
		return result
	}
	before, actorBefore := read(target.user), read(actor.user)
	if before.authorization == 0 || before.factor == 0 || before.passkey == 0 {
		t.Fatal("the target lacks an independently enrolled authority dimension")
	}
	result, err := owner.Request(ctx, command, admin, verified.Proof)
	if err != nil || result.Outcome != identity.CommitOutcomeCommitted || result.UserAnonymize == nil || result.UserAnonymize.Status != identity.RevocationPending || !result.UserAnonymize.LegalHold {
		t.Fatal("native request did not commit a held pending receipt", err)
	}
	if read(target.user) != (authorityVersions{before.authorization + 1, before.factor + 1, before.passkey + 1}) || read(actor.user) != actorBefore {
		t.Fatal("native anonymization did not advance exactly the target's authority")
	}
	if denied, err := owner.Recover(ctx, spec.Binding, other); err == nil || denied.UserAnonymize != nil {
		t.Fatal("the target can observe the administrator's original receipt")
	}
	original, err := owner.Recover(ctx, spec.Binding, admin)
	if err != nil || original.AuditEventID != result.AuditEventID || original.UserAnonymize == nil || *original.UserAnonymize != *result.UserAnonymize {
		t.Fatal("current administrator could not recover the exact receipt without old proof", err)
	}
	key, err := base64.RawURLEncoding.Strict().DecodeString(string(id))
	if err != nil {
		t.Fatal(err)
	}
	var consumed, events, audited, pending, owners int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM identity_password.reauthentication_records WHERE tenant_id=$1 AND user_id=$2 AND consumed_command_id=$3 AND consumed_purpose='identity.user.anonymize'),
 (SELECT count(*) FROM public.outbox_messages WHERE topic='identity.anonymization_requested.v1' AND metadata->>'identity.command_id'=$4 AND convert_from(payload,'UTF8')::jsonb->>'cascade_id'=$5 AND convert_from(payload,'UTF8')::jsonb->>'cascade_generation'='1'),
 (SELECT count(*) FROM audit.identity_command_bindings WHERE command_id=$3 AND event_id=$6),
 (SELECT count(*) FROM identity.users WHERE tenant_id=$1 AND user_id=$7 AND status='suspended' AND privacy_disposition='anonymization-pending' AND legal_hold),
 (SELECT count(*) FROM identity.user_anonymize_consumers WHERE tenant_id=$1 AND cascade_id=$5 AND generation=1)`,
		otpTenant, string(actor.user), key, string(id), string(result.UserAnonymize.CascadeID), result.AuditEventID, string(target.user)).Scan(&consumed, &events, &audited, &pending, &owners); err != nil || consumed != 1 || events != 1 || audited != 1 || pending != 1 || owners != 28 {
		t.Fatal("the committed request did not retain the exact proof, audit, event, account fence and owner set", err, consumed, events, audited, pending, owners)
	}
}
