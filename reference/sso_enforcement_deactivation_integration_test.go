//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"reflect"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestReferenceNativeEnforcementDeactivationFromRealPasswordTOTP(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true,
		enforcementAdminAdmission: true, enforcementActivation: true, enforcementDeactivation: true,
	}, true)
}

type referenceEnforcementUpdateReceiptPolicy struct{ user identity.UserID }

func (p referenceEnforcementUpdateReceiptPolicy) Decide(ctx context.Context, dc authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	request := dc.Request
	outcome := authorization.Deny
	if dc.PolicyRevision == 9 && request.Tenant == otpTenant && request.Subject.Kind == authorization.SubjectUser &&
		request.Subject.ID == authorization.SubjectID(p.user) && request.Action == "identity.sso.enforcement.update" &&
		request.Resource.Type == "identity.user" && request.Resource.ID == authorization.ResourceID(p.user) {
		outcome = authorization.Allow
	}
	return authorization.Decision{Outcome: outcome, Revision: 9}, nil
}

// The real verified-domain/provider activation and member sign-in denial
// already ran. Deactivation receives only ordinary administration authority.
func (f *referenceEnforcementAdminFixture) proveOrdinaryEnforcementDeactivation(t *testing.T, ctx context.Context, stores liveStores, admin ssopg.EnforcementAdminRequest) {
	t.Helper()
	var now time.Time
	if err := stores.pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	ordinary := f.admissionConfiguration(t, now.Add(time.Minute))
	coordinator := f.configuration.OTP.Coordinator
	coordinator.QueryPolicy = &kernel.CommandQueryPolicy{Clock: ordinary.Session.Validation.Clock, PolicyVersion: 9,
		Authorization: referenceEnforcementUpdateReceiptPolicy{f.owner}}
	config := ssopg.EnforcementDeactivationConfig{Administration: ordinary, Coordinator: coordinator, PolicyID: "reference-ordinary-deactivation"}
	service, err := ssopg.NewEnforcementDeactivationService(stores.pool, config)
	if err != nil {
		t.Fatal("compose ordinary deactivation without any provider or recovery credential owner", err)
	}
	assertEffects := func(t *testing.T, command identity.CommandID, revision, mode string, effects int) {
		t.Helper()
		id, err := base64.RawURLEncoding.DecodeString(string(command))
		if err != nil {
			t.Fatal(err)
		}
		var actualRevision, actualMode string
		var recoveryEmpty bool
		var audits, events, grants, recoverySessions int
		err = stores.pool.Raw().QueryRow(ctx, `SELECT version::text,mode,
 num_nonnulls(recovery_user_id,recovery_totp_id,recovery_totp_version,recovery_factor_authority_version)=0,
 (SELECT count(*) FROM audit.identity_command_bindings b JOIN audit.records r ON r.record_id=b.event_id
  WHERE b.command_id=$3 AND r.action='identity.sso.enforcement.update' AND r.outcome=1 AND r.actor_id=$4 AND r.subject_type='organization' AND r.subject_id=$2),
 (SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$3),
 (SELECT count(*) FROM public.capability_identity_one_use WHERE tenant_id=$1 AND purpose='identity.sso.break-glass.consume'),
 (SELECT count(*) FROM session_store.sso_recovery_sessions WHERE tenant_id=$1)
 FROM sso_providers.enforcement_policies WHERE tenant_id=$1 AND organization_id=$2`,
			otpTenant, string(f.organization), id, string(f.owner)).Scan(&actualRevision, &actualMode, &recoveryEmpty, &audits, &events, &grants, &recoverySessions)
		if err != nil || actualRevision != revision || actualMode != mode || recoveryEmpty != (mode == "disabled") ||
			audits != effects || events != effects || grants != 0 || recoverySessions != 0 {
			t.Fatalf("policy/effects did not match %s revision %s: audit=%d event=%d grant=%d recovery-session=%d, err=%v", mode, revision, audits, events, grants, recoverySessions, err)
		}
	}
	request := ssopg.EnforcementDeactivationRequest{Authentication: admin, ExpectedVersion: 2, VerifiedDomains: []string{f.activation.domain}}
	f.proveDeclaredDomainConflicts(t, ctx, stores, service, request, "2", func(t *testing.T, command identity.CommandID) {
		assertEffects(t, command, "2", "required", 0)
	})
	for _, name := range []string{"wrong synchronizer", "stale revision", "single factor", "expired policy decision"} {
		t.Run(name, func(t *testing.T) {
			denied := request
			denied.CommandID = commandIDForReference(t)
			selected := service
			switch name {
			case "wrong synchronizer":
				denied.Authentication.CSRF, err = session.NewCSRFToken()
			case "stale revision":
				denied.ExpectedVersion = 1
			case "single factor":
				denied.Authentication.Cookie, denied.Authentication.CSRF = f.singleFactor, f.singleCSRF
			case "expired policy decision":
				expired := config
				expired.Administration = f.admissionConfiguration(t, now.Add(-time.Second))
				selected, err = ssopg.NewEnforcementDeactivationService(stores.pool, expired)
			}
			if err != nil {
				t.Fatal("prepare ordinary deactivation denial", err)
			}
			if result, err := selected.Deactivate(ctx, denied); err == nil || result.Policy != (sso.EnforcementPolicy{}) || result.Receipt.Outcome == identity.CommitOutcomeCommitted {
				t.Fatal("denied ordinary update exposed a committed successor", err)
			}
			assertEffects(t, denied.CommandID, "2", "required", 0)
		})
	}
	t.Run("lifecycle failure rolls back ordinary deactivation", func(t *testing.T) {
		if _, err := stores.pool.Raw().Exec(ctx, `CREATE FUNCTION public.reject_ordinary_deactivation_outbox() RETURNS trigger
 LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'synthetic ordinary deactivation lifecycle failure'; END $$;
 CREATE TRIGGER reject_ordinary_deactivation_outbox BEFORE INSERT ON public.identity_outbox_bindings
 FOR EACH ROW EXECUTE FUNCTION public.reject_ordinary_deactivation_outbox()`); err != nil {
			t.Fatal("install owned rollback fixture", err)
		}
		t.Cleanup(func() {
			bounded, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			if _, err := stores.pool.Raw().Exec(bounded, `DROP TRIGGER reject_ordinary_deactivation_outbox ON public.identity_outbox_bindings;
 DROP FUNCTION public.reject_ordinary_deactivation_outbox()`); err != nil {
				t.Error("remove owned rollback fixture", err)
			}
		})
		failed := request
		failed.CommandID = commandIDForReference(t)
		if result, err := service.Deactivate(ctx, failed); err == nil || result.Receipt.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal("failed lifecycle reported a committed policy successor", err)
		}
		assertEffects(t, failed.CommandID, "2", "required", 0)
	})
	request.CommandID = commandIDForReference(t)
	deactivated, err := service.Deactivate(ctx, request)
	policy, policyErr := deactivated.Policy.Spec()
	if err != nil || policyErr != nil || policy.TenantID != otpTenant || policy.OrganizationID != f.organization || policy.Version != 3 || policy.Mode.Name() != "disabled" ||
		deactivated.Receipt.Outcome != identity.CommitOutcomeCommitted || deactivated.Receipt.AuditEventID == "" || deactivated.Receipt.Feature == nil ||
		deactivated.Receipt.Feature.BeforeVersion != 2 || deactivated.Receipt.Feature.AfterVersion != 3 {
		t.Fatal("ordinary administration did not commit exactly one disabled successor", err, policyErr)
	}
	assertEffects(t, request.CommandID, "3", "disabled", 1)
	query := identity.RecoveryQuery{CommandID: request.CommandID, TenantID: otpTenant, UserID: f.owner,
		ActorID: identity.ActorID(f.owner), ActorKind: authorization.SubjectUser, RecordID: string(f.organization), OperationID: "identity.sso.enforcement.update"}
	caller := authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{Tenant: otpTenant,
		Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(f.owner)}, Action: authorization.Action(query.OperationID),
		Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(f.owner)}}}
	if recovered, err := service.Recover(ctx, query, caller); err != nil || !reflect.DeepEqual(recovered, deactivated.Receipt) {
		t.Fatal("ordinary administrator could not recover the exact original receipt", err)
	}
	caller.Request.Subject.ID = authorization.SubjectID(f.activation.recipient)
	if _, err := service.Recover(ctx, query, caller); err == nil {
		t.Fatal("ordinary member recovered a foreign administration receipt")
	}
	assertEffects(t, request.CommandID, "3", "disabled", 1)
	member, err := f.enforcementNativeBearerSignin(t, ctx, stores, f.activation.features, "enforcement-recipient@example.invalid", "after-ordinary-deactivation", nil)
	bindings, bindingErr := member.Issuance.Session.Bindings()
	if err != nil || bindingErr != nil || member.State != auth.SignInStateAuthenticated || member.Issuance.CommitOutcome != identity.CommitOutcomeCommitted ||
		member.Issuance.Token == (session.Token{}) || bindings.UserID != f.activation.recipient || bindings.SessionID != member.SessionID {
		t.Fatal("fresh ordinary password login was not restored after the committed policy update", err, bindingErr)
	}
}
